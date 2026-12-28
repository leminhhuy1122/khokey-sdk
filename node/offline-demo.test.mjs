import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createLicenseGate } from './electron-main.mjs';

test('activate once, validate with a token, then deny access on revocation', async t => {
  const productCode = 'DEMO';
  const license = { productCode, licenseId: 'demo', status: 'ACTIVE' };
  const activation = { id: 'demo-install', productCode, licenseId: license.licenseId };
  const key = randomUUID();
  const activationToken = randomUUID();
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(init.redirect, 'error');
    calls++;
    const body = JSON.parse(init.body);
    if (calls === 1) {
      assert.equal(url, 'https://api.khokey.xyz/api/v1/licenses/activate');
      assert.equal(body.licenseKey, key);
      return Response.json({ success: true, data: {
        activated: true, license, activation, activationToken, refreshToken: randomUUID()
      } });
    }
    assert.equal(url, 'https://api.khokey.xyz/api/v1/licenses/validate');
    assert.equal(init.headers.Authorization, 'Bearer ' + activationToken);
    assert.equal('licenseKey' in body, false);
    if (calls === 2) return Response.json({ success: true, data: { valid: true, license, activation } });
    return Response.json({ success: false, error: { code: 'LICENSE_REVOKED' } }, { status: 403 });
  });
  const client = createLicenseGate({ productCode }, { deviceFingerprint: 'demo-device', installationId: randomUUID() });
  assert.equal(await client.canUseApp(), false);
  await client.activateOnce(key);
  assert.equal(await client.canUseApp(), true);
  assert.equal(await client.canUseApp(), false);
  assert.equal(calls, 3);
});
