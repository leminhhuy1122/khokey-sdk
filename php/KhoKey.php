<?php
declare(strict_types=1);

final class LicenseError extends RuntimeException {}

final class KhoKey
{
    private const API = 'https://api.khokey.xyz/api/v1/licenses/';
    private ?array $session = null;
    private string $product;
    private array $binding;
    private string $secret;
    private string $context;

    public function __construct(array $config, string $device, string $installation, ?string $account = null, ?string $domain = null,
        private ?string $file = null, ?string $secretHex = null)
    {
        $this->product = self::field($config, 'productCode');
        if (!trim($device) || !trim($installation) ||
            (!empty($config['requireAccountId']) && !trim($account ?? '')) ||
            (!empty($config['requireDomainMatch']) && !trim($domain ?? ''))) {
            throw new LicenseError('MISSING_BINDING');
        }
        $this->binding = ['deviceFingerprint'=>$device, 'installationId'=>$installation, 'accountId'=>$account, 'domain'=>$domain];
        $contextBinding = $this->binding;
        if (($config['requireAccountId'] ?? null) === false || $account === null) unset($this->binding['accountId']);
        if (($config['requireDomainMatch'] ?? null) === false || $domain === null) unset($this->binding['domain']);
        if ($file === null) return;
        if (!extension_loaded('sodium') || !preg_match('/^[a-f0-9]{64}$/iD', $secretHex ?? '')
            || !(PHP_OS_FAMILY === 'Windows' ? preg_match('~^[A-Za-z]:[\\\\/]~', $file) : str_starts_with($file,'/')))
            throw new LicenseError('INVALID_SESSION_CONFIG');
        $this->secret = hex2bin($secretHex);
        $this->context = json_encode(['kk-php-v1',self::API,$this->product,$contextBinding], JSON_THROW_ON_ERROR);
        if (!is_readable(dirname($file))) throw new LicenseError('SESSION_READ_FAILED');
        if (!file_exists($file)) return;
        $raw = @file_get_contents($file);
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if (!$raw || strlen($raw) <= $n) throw new LicenseError('INVALID_SESSION');
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($raw,$n),$this->context,substr($raw,0,$n),$this->secret);
        if ($plain === false) throw new LicenseError('INVALID_SESSION');
        $data = json_decode($plain,true,16,JSON_THROW_ON_ERROR);
        foreach (['id','license','access','refresh'] as $name) self::field($data,$name);
        $this->session = $data;
    }

    public function __debugInfo(): array { return ['product'=>$this->product]; }
    public function hasSession(): bool { return $this->session !== null; }

    private function save(array $data): void
    {
        if ($this->file !== null) {
            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
            $raw = $nonce.sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                json_encode($data,JSON_THROW_ON_ERROR),$this->context,$nonce,$this->secret);
            $tmp = $this->file.'.'.bin2hex(random_bytes(16));
            $stream = @fopen($tmp,'xb');
            if (!$stream) throw new LicenseError('SESSION_WRITE_FAILED');
            @chmod($tmp,0600);
            $ok = fwrite($stream,$raw) === strlen($raw) && fflush($stream);
            fclose($stream);
            if (!$ok || !@rename($tmp,$this->file)) {
                @unlink($tmp);
                throw new LicenseError('SESSION_WRITE_FAILED');
            }
        }
        $this->session = $data;
    }

    private function forget(): void
    {
        $this->session = null;
        if ($this->file !== null && !@unlink($this->file)) throw new LicenseError('SESSION_DELETE_FAILED');
    }

    private static function field(array $object, string $field): string
    {
        if (!is_string($object[$field] ?? null) || trim($object[$field]) === '') throw new LicenseError('INVALID_RESPONSE');
        return $object[$field];
    }

    private function verifyOffline(array $session): array
    {
        $offline = $session['offline'] ?? throw new LicenseError('ONLINE_REQUIRED');
        $key = $offline['key'];
        $parts = explode('.', $offline['token']);
        if (count($parts)!==3) throw new LicenseError('ONLINE_REQUIRED');
        [$h,$p,$s] = $parts;
        $decode = static fn(string $part) => sodium_base642bin($part, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $header = json_decode($decode($h),true,16,JSON_THROW_ON_ERROR);
        // Accept only the RFC 8410 Ed25519 SubjectPublicKeyInfo prefix and a 32-byte key.
        $der = base64_decode(str_replace(['-----BEGIN PUBLIC KEY-----','-----END PUBLIC KEY-----'], '', $key['publicKeyPem']),true);
        if (!$der || strlen($der)!==44 || substr($der,0,12)!==hex2bin('302a300506032b6570032100') ||
            ($header['alg']??null)!=='EdDSA' || ($header['typ']??null)!=='KK-OFFLINE+JWT' ||
            self::field($header,'kid')!==self::field($key,'keyId') || !in_array($key['status'],['ACTIVE','VERIFY_ONLY'],true) ||
            !sodium_crypto_sign_verify_detached($decode($s),$h.'.'.$p,substr($der,12))) throw new LicenseError('ONLINE_REQUIRED');
        $c = json_decode($decode($p),true,64,JSON_THROW_ON_ERROR);
        $fp = preg_replace('/\s+/u','',$this->binding['deviceFingerprint']);
        $hash = hash('sha256',function_exists('mb_strtolower') ? mb_strtolower($fp,'UTF-8') : strtolower($fp));
        $now = time();
        foreach (['iat','exp','nbf','maxClockSkewMinutes'] as $name)
            if (!is_int($c[$name]??null)) throw new LicenseError('ONLINE_REQUIRED');
        if ($c['iss']!=='khokey-platform' || $c['activationId']!==$session['id'] || $c['sub']!==$session['id'] ||
            $c['licenseId']!==$session['license'] || $c['productCode']!==$this->product || $hash!==$c['deviceFingerprintHash'] ||
            !in_array($c['licenseStatus'],['ACTIVE','GRACE_PERIOD'],true) || !is_array($c['entitlements']) ||
            $now<$c['nbf'] || $now>=$c['exp'] || $c['offlineValidUntil']!==gmdate('Y-m-d\TH:i:s.000\Z',$c['exp']) ||
            $c['maxClockSkewMinutes']<0 || $now+60*$c['maxClockSkewMinutes']<max($c['iat'],$offline['lastSeen']))
            throw new LicenseError('ONLINE_REQUIRED');
        return $c;
    }

    private function cache(array $session, ?string $token): void
    {
        unset($session['offline']);
        if ($this->file !== null && $token) {
            try {
                $keys = curl_init(substr(self::API,0,-strlen('licenses/')).'security/public-keys');
                curl_setopt_array($keys,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>5,CURLOPT_FOLLOWLOCATION=>false]);
                $json = json_decode(curl_exec($keys),true,32,JSON_THROW_ON_ERROR);
                if (curl_getinfo($keys,CURLINFO_RESPONSE_CODE)!==200 || ($json['success']??false)!==true)
                    throw new LicenseError('KEYS_UNAVAILABLE');
                $header = json_decode(sodium_base642bin(explode('.',$token)[0],SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING),true,16,JSON_THROW_ON_ERROR);
                foreach ($json['data']['keys'] as $key) {
                    if ($key['keyId']!==$header['kid']) continue;
                    $session['offline']=['token'=>$token,'key'=>$key,'lastSeen'=>time()];
                    $this->verifyOffline($session);
                    break;
                }
            } catch (Throwable) { unset($session['offline']); }
        }
        $this->save($session);
    }

    private function call(string $op, string $key = '', bool $allowOffline = false): array
    {
        $previous = $this->session;
        if ($op !== 'activate' && !$previous) throw new LicenseError('ACTIVATION_REQUIRED');
        if ($op === 'activate' && $previous && $this->file !== null) throw new LicenseError('SESSION_EXISTS');
        if ($op === 'activate') $this->session = null;
        if ($op === 'refresh') $this->forget();
        $headers = ['Accept: application/json'];
        if ($op !== 'activate' && $op !== 'refresh') $headers[] = 'Authorization: Bearer '.$previous['access'];
        $curl = curl_init(self::API.$op);
        if ($op !== 'features') {
            $headers[] = 'Content-Type: application/json';
            $body = $this->binding + ['nonce'=>bin2hex(random_bytes(16)), 'clientTimestamp'=>gmdate('c')];
            if ($op === 'activate') $body += ['productCode'=>$this->product,'licenseKey'=>trim($key)];
            if ($op === 'refresh') $body['refreshToken'] = $previous['refresh'];
            curl_setopt($curl, CURLOPT_POSTFIELDS, $op === 'deactivate' ? '{}' : json_encode($body, JSON_THROW_ON_ERROR));
        }
        curl_setopt_array($curl, [CURLOPT_HTTPHEADER=>$headers, CURLOPT_RETURNTRANSFER=>true,
            CURLOPT_TIMEOUT=>10, CURLOPT_FOLLOWLOCATION=>false]);
        $raw = curl_exec($curl);
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        if ($raw === false) {
            if ($allowOffline && $op==='validate' && !$status &&
                in_array(curl_errno($curl),[CURLE_COULDNT_RESOLVE_HOST,CURLE_COULDNT_CONNECT,CURLE_OPERATION_TIMEOUTED,CURLE_GOT_NOTHING,CURLE_RECV_ERROR],true)) {
                try { $c = $this->verifyOffline($previous); }
                catch (Throwable) { throw new LicenseError('ONLINE_REQUIRED'); }
                $previous['offline']['lastSeen']=max(time(),$previous['offline']['lastSeen']);
                $this->save($previous);
                return ['offline'=>true,'entitlements'=>$c['entitlements'],'offlineValidUntil'=>$c['offlineValidUntil'],
                    'license'=>['status'=>$c['licenseStatus']],'inGracePeriod'=>$c['inGracePeriod']===true];
            }
            throw new LicenseError('NETWORK_ERROR');
        }
        if (isset($previous['offline']) && $op!=='refresh' && ($status>=300 || $op==='validate')) {
            unset($previous['offline']);
            $this->save($previous);
        }
        $json = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        if ($status < 200 || $status >= 300 || ($json['success'] ?? false) !== true) {
            $reason = $json['error']['details']['reasonCode'] ?? $json['error']['code'] ?? 'REQUEST_FAILED';
            throw new LicenseError(preg_match('/^[A-Z_0-9]{1,80}$/D', $reason) ? $reason : 'REQUEST_FAILED', $status);
        }
        $data = $json['data'] ?? [];
        $license = $data['license'] ?? [];
        if ($op !== 'deactivate' && self::field($license,'productCode') !== $this->product)
            throw new LicenseError('PRODUCT_MISMATCH');
        if ($op === 'features') {
            if (self::field($license,'licenseId') !== $previous['license'] || !is_array($data['entitlements'] ?? null)
                || !array_is_list($data['entitlements'])) throw new LicenseError('INVALID_RESPONSE');
            return $data['entitlements'];
        }
        $flag = match($op) { 'activate'=>'activated', 'validate'=>'valid', 'refresh'=>'refreshed', 'deactivate'=>'deactivated' };
        $activation = $data['activation'] ?? [];
        $id = self::field($activation,'id');
        $licenseId = self::field($activation,'licenseId');
        if (($data[$flag] ?? null) !== true || self::field($activation,'productCode') !== $this->product ||
            ($op !== 'activate' && ($id !== $previous['id'] || $licenseId !== $previous['license'])))
            throw new LicenseError('INVALID_RESPONSE');
        if ($op === 'deactivate') {
            $this->forget();
            return ['deactivated'=>true];
        }
        if (self::field($license,'licenseId') !== $licenseId) throw new LicenseError('LICENSE_MISMATCH');
        $this->cache($op==='validate' ? $previous : ['id'=>$id, 'license'=>$licenseId,
            'access'=>self::field($data,'activationToken'), 'refresh'=>self::field($data,'refreshToken')],$data['offlineToken']['token']??null);
        return ['license'=>$license,'inGracePeriod'=>($data['inGracePeriod'] ?? false) === true];
    }

    public function activate(string $key): array { return $this->call('activate', $key); }
    public function validate(bool $allowOffline=false): array {
        try { return $this->call('validate','',$allowOffline); }
        catch (LicenseError $e) {
            if ($e->getCode() !== 401) throw $e;
            $this->refresh();
            return $this->call('validate');
        }
    }
    public function refresh(): array { return $this->call('refresh'); }
    public function features(): array { return $this->call('features'); }
    public function deactivate(): array { return $this->call('deactivate'); }
}
