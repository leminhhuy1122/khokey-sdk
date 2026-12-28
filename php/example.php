<?php
if (PHP_SAPI !== 'cli') exit;
require __DIR__.'/KhoKey.php';
try {
    $config = json_decode(file_get_contents(__DIR__.'/config.json'), true, 16, JSON_THROW_ON_ERROR);
    $client = new KhoKey($config, getenv('KHOKEY_DEVICE_ID') ?: '', getenv('KHOKEY_INSTALLATION_ID') ?: '',
        getenv('KHOKEY_ACCOUNT_ID') ?: null, getenv('KHOKEY_DOMAIN') ?: null,
        getenv('KHOKEY_SESSION_FILE') === false ? null : getenv('KHOKEY_SESSION_FILE'), getenv('KHOKEY_SESSION_KEY') ?: null);
    if (!$client->hasSession()) $client->activate(getenv('KHOKEY_LICENSE_KEY') ?: throw new LicenseError('MISSING_LICENSE_KEY'));
    $result = $client->validate(getenv('KHOKEY_ALLOW_OFFLINE') === '1');
    if ($result['offline'] ?? false) echo 'Offline until ', $result['offlineValidUntil'], PHP_EOL;
    else echo $result['license']['status'], PHP_EOL, count($client->features()), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, ($e instanceof LicenseError ? $e->getMessage() : 'CHECK_FAILED').PHP_EOL);
    exit(1);
}
