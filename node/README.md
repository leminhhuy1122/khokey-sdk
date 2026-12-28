# KHO KEY SDK for Node.js 20+ and Electron

Activate software licenses, verify device access and check feature entitlements.

```sh
npm install khokey-sdk
```

## Upgrading from 0.1.0

Version 0.1.1 updates documentation and packaging. To test this exact version in a separate project, run `npm install --save-exact khokey-sdk@0.1.1`.
Keep your existing product code, installation ID and stored session. An SDK update alone does not require a new activation.

## First activation

Supply your public product code, stable device ID, installation UUID and a test key at runtime. This snippet assumes a project without account or domain binding. Activation uses a device slot.

```js
import { KhoKey } from 'khokey-sdk';
const client = new KhoKey({productCode}, {deviceFingerprint, installationId});
await client.activate(licenseKey);
await client.validate();
```

Keep access locked until validation succeeds. Handle errors and restore the existing session on later launches. Never log keys or tokens. For Electron, import createLicenseGate from khokey-sdk/electron in the main process. Keep credentials away from the renderer.

[Full example](https://github.com/leminhhuy1122/khokey-sdk/blob/main/node/example.mjs) · [API reference](https://khokey.xyz/en/api/docs) · [Try without a key](https://khokey.xyz/en/playground) · [Tiếng Việt](https://github.com/leminhhuy1122/khokey-sdk/blob/main/README.vi.md)

MIT license for the SDK and examples. Hosting and service plans are separate.
