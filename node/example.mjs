import { readFileSync } from 'node:fs';
import { KhoKey, LicenseError } from './khokey.mjs';
const config = JSON.parse(readFileSync(new URL('./config.json', import.meta.url), 'utf8'));
const env = process.env;
try {
  const client = new KhoKey(config, {
    deviceFingerprint: env.KHOKEY_DEVICE_ID, installationId: env.KHOKEY_INSTALLATION_ID,
    accountId: env.KHOKEY_ACCOUNT_ID, domain: env.KHOKEY_DOMAIN
  }, env.KHOKEY_SESSION_FILE, env.KHOKEY_SESSION_KEY);
  if (!client.hasSession) {
    if (!env.KHOKEY_LICENSE_KEY) throw new LicenseError('MISSING_LICENSE_KEY');
    await client.activate(env.KHOKEY_LICENSE_KEY);
  }
  const status = await client.validate({allowOffline:env.KHOKEY_ALLOW_OFFLINE === '1'});
  if (status.offline) console.log('Offline until', status.offlineValidUntil);
  else console.log(status.license.status, status.inGracePeriod, (await client.features()).length);
} catch (e) {
  console.error(e instanceof LicenseError ? e.message : 'CHECK_FAILED');
  process.exitCode = 1;
}
