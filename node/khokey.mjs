import { randomUUID, randomBytes, createCipheriv, createDecipheriv, createPublicKey, verify, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';
import { isAbsolute } from 'node:path';

const api = 'https://api.khokey.xyz/api/v1/licenses/';
const nonempty = s => typeof s === 'string' && s.trim().length > 0;
const networkCodes = new Set(['ECONNREFUSED','ECONNRESET','ENOTFOUND','EAI_AGAIN','ETIMEDOUT','EHOSTUNREACH','ENETUNREACH','UND_ERR_CONNECT_TIMEOUT','UND_ERR_SOCKET']);

function verifyOffline(session, product, fingerprint, now) {
  const {token, key, lastSeen} = session.offline;
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every(p=>/^[A-Za-z0-9_-]+$/.test(p))) throw Error();
  const [h,p,s] = parts;
  const header = JSON.parse(Buffer.from(h,'base64url').toString());
  const pub = createPublicKey(key.publicKeyPem);
  if (header.alg !== 'EdDSA' || header.typ !== 'KK-OFFLINE+JWT' || !nonempty(header.kid) ||
      header.kid !== key.keyId || !['ACTIVE','VERIFY_ONLY'].includes(key.status) ||
      pub.asymmetricKeyType !== 'ed25519' || !verify(null,Buffer.from(h+'.'+p),pub,Buffer.from(s,'base64url'))) throw Error();
  const c = JSON.parse(Buffer.from(p,'base64url').toString());
  const hash = createHash('sha256').update(fingerprint.toLowerCase().replace(/\s/g,'')).digest('hex');
  if (c.iss !== 'khokey-platform' || c.activationId !== session.id || c.sub !== session.id ||
      c.licenseId !== session.licenseId || c.productCode !== product || hash !== c.deviceFingerprintHash ||
      !['ACTIVE','GRACE_PERIOD'].includes(c.licenseStatus) ||
      ![c.iat,c.nbf,c.exp,c.maxClockSkewMinutes,lastSeen].every(Number.isSafeInteger) ||
      c.maxClockSkewMinutes < 0 || now < c.nbf || now >= c.exp || c.exp*1000 !== Date.parse(c.offlineValidUntil) ||
      now + c.maxClockSkewMinutes*60 < Math.max(c.iat,lastSeen) ||
      !c.entitlements || typeof c.entitlements !== 'object' || Array.isArray(c.entitlements)) throw Error();
  return c;
}
export class LicenseError extends Error {
  constructor(code, status = 0, retryAfter = null) {
    super(code);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

// Use one instance per installation and authenticated account, in Node or Electron's main process.
export class KhoKey {
  #binding;
  #product;
  #session;
  #busy = false;
  #file;
  #secret;
  #context;

  constructor(config, { deviceFingerprint, installationId, accountId, domain }, file, secretHex) {
    if (!nonempty(config.productCode) || !nonempty(deviceFingerprint) || !nonempty(installationId)
      || (config.requireAccountId && !nonempty(accountId)) || (config.requireDomainMatch && !nonempty(domain)))
      throw new LicenseError('MISSING_BINDING');
    this.#product = config.productCode;
    this.#binding = { deviceFingerprint, installationId,
      accountId: config.requireAccountId === false ? undefined : accountId,
      domain: config.requireDomainMatch === false ? undefined : domain };
    if (file !== undefined) {
      if (!isAbsolute(file) || !/^[a-f0-9]{64}$/i.test(secretHex)) throw new LicenseError('INVALID_SESSION_CONFIG');
      this.#file = file;
      this.#secret = Buffer.from(secretHex, 'hex');
      this.#context = Buffer.from(JSON.stringify(['kk-node-v1',api,this.#product,{ deviceFingerprint, installationId, accountId, domain }]));
      let bytes;
      try { bytes = readFileSync(file); }
      catch (e) {
        if (e.code === 'ENOENT') return;
        throw new LicenseError('SESSION_READ_FAILED');
      }
      try {
        const cipher = createDecipheriv('aes-256-gcm', this.#secret, bytes.subarray(0,12), {authTagLength:16});
        cipher.setAAD(this.#context);
        cipher.setAuthTag(bytes.subarray(12,28));
        const data = JSON.parse(Buffer.concat([cipher.update(bytes.subarray(28)),cipher.final()]).toString());
        if (![data.id,data.licenseId,data.activationToken,data.refreshToken].every(nonempty)) throw Error();
        this.#session = data;
      } catch { throw new LicenseError('INVALID_SESSION'); }
    }
  }

  // Presence is not authorization. Always call validate() after opening the store.
  get hasSession() { return !!this.#session; }

  #save(data) {
    if (this.#file) {
      const tmp = this.#file + '.' + randomUUID();
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', this.#secret, iv);
      cipher.setAAD(this.#context);
      const encrypted = Buffer.concat([cipher.update(JSON.stringify(data)), cipher.final()]);
      try {
        writeFileSync(tmp, Buffer.concat([iv,cipher.getAuthTag(),encrypted]), {flag:'wx', mode:0o600});
        renameSync(tmp,this.#file);
      } catch {
        try { unlinkSync(tmp); } catch {}
        throw new LicenseError('SESSION_WRITE_FAILED');
      }
    }
    this.#session = data;
  }

  #forget() {
    this.#session = undefined;
    if (this.#file) {
      try { unlinkSync(this.#file); }
      catch { throw new LicenseError('SESSION_DELETE_FAILED'); }
    }
  }

  async #cache(session, token) {
    delete session.offline;
    if (this.#file && nonempty(token)) {
      try {
        const res = await fetch(new URL('/api/v1/security/public-keys',api), {redirect:'error',signal:AbortSignal.timeout(5000)});
        const json = await res.json();
        if (!res.ok || json.success !== true) throw Error();
        const {kid} = JSON.parse(Buffer.from(token.split('.')[0],'base64url').toString());
        const key = json.data.keys.find(k=>k.keyId === kid);
        const lastSeen = Math.floor(Date.now()/1000);
        session.offline = {token,key,lastSeen};
        verifyOffline(session,this.#product,this.#binding.deviceFingerprint,lastSeen);
      } catch { delete session.offline; }
    }
    this.#save(session);
  }

  #offline(session) {
    const now = Math.floor(Date.now()/1000);
    let claims;
    try { claims = verifyOffline(session,this.#product,this.#binding.deviceFingerprint,now); }
    catch { throw new LicenseError('ONLINE_REQUIRED'); }
    session.offline.lastSeen = Math.max(now,session.offline.lastSeen);
    this.#save(session);
    return { offline:true, offlineValidUntil:claims.offlineValidUntil, entitlements:claims.entitlements,
      inGracePeriod:claims.inGracePeriod === true, license:{ status:claims.licenseStatus } };
  }

  async #call(op, key, allowOffline=false) {
    if (this.#busy) throw new LicenseError('REQUEST_IN_PROGRESS');
    const previous = this.#session;
    if (op !== 'activate' && !previous) throw new LicenseError('ACTIVATION_REQUIRED');
    this.#busy = true;
    // A timed-out rotation must never re-use the previous refresh token.
    try {
      if (op === 'activate' && previous && this.#file) throw new LicenseError('SESSION_EXISTS');
      if (op === 'refresh') this.#forget();
      if (op === 'activate') this.#session = undefined;
      const headers = { Accept: 'application/json' };
      if (op !== 'activate' && op !== 'refresh') headers.Authorization = 'Bearer ' + previous.activationToken;
      const init = { method: op === 'features' ? 'GET' : 'POST', redirect: 'error', headers, signal: AbortSignal.timeout(10000) };
      if (op !== 'features') {
        headers['Content-Type'] = 'application/json';
        const body = { ...this.#binding, nonce: randomUUID(), clientTimestamp: new Date().toISOString() };
        if (op === 'activate') Object.assign(body, { productCode: this.#product, licenseKey: key.trim() });
        if (op === 'refresh') body.refreshToken = previous.refreshToken;
        init.body = JSON.stringify(op === 'deactivate' ? {} : body);
      }
      let res;
      try { res = await fetch(api + op, init); }
      catch (e) {
        if (allowOffline === true && op === 'validate' && (e.name === 'TimeoutError' || networkCodes.has(e.cause?.code)))
          return this.#offline(previous);
        throw e;
      }
      if (previous?.offline && op !== 'refresh' && (!res.ok || op === 'validate')) {
        delete previous.offline;
        this.#save(previous);
      }
      const json = await res.json().catch(() => null);
      if (!res.ok || json?.success !== true) {
        const code = json?.error?.details?.reasonCode ?? json?.error?.code;
        throw new LicenseError(/^[A-Z_0-9]{1,80}$/.test(code) ? code : 'REQUEST_FAILED', res.status, res.headers.get('retry-after'));
      }
      const data = json.data;
      const invalid = () => { throw new LicenseError('INVALID_RESPONSE'); };
      if (op !== 'deactivate' && data?.license?.productCode !== this.#product) invalid();
      if (op === 'features') {
        if (!Array.isArray(data.entitlements) || data.license.licenseId !== previous.licenseId) invalid();
        return data.entitlements;
      }
      const activation = data?.activation;
      if (!nonempty(activation?.id) || !nonempty(activation.licenseId) || activation.productCode !== this.#product ||
          (op !== 'activate' && (previous.id !== activation.id || previous.licenseId !== activation.licenseId))) invalid();
      if (op === 'deactivate') {
        if (data.deactivated !== true) invalid();
        this.#forget();
        return true;
      }
      if (data.license.licenseId !== activation.licenseId) invalid();
      if (op === 'validate') {
        if (data.valid !== true) invalid();
        await this.#cache(previous,data.offlineToken?.token);
      } else {
        if (data[op === 'activate' ? 'activated' : 'refreshed'] !== true ||
            !nonempty(data.activationToken) || !nonempty(data.refreshToken)) invalid();
        await this.#cache({ id: activation.id, licenseId: activation.licenseId,
          activationToken: data.activationToken, refreshToken: data.refreshToken },data.offlineToken?.token);
      }
      return { license: data.license, inGracePeriod: data.inGracePeriod === true };
    } finally { this.#busy = false; }
  }

  activate(key) { return this.#call('activate', key); }
  async validate({allowOffline=false}={}) {
    try { return await this.#call('validate', undefined, allowOffline); }
    catch (error) {
      if (error.status !== 401) throw error;
      await this.refresh();
      return this.#call('validate');
    }
  }
  refresh() { return this.#call('refresh'); }
  features() { return this.#call('features'); }
  deactivate() { return this.#call('deactivate'); }
}
