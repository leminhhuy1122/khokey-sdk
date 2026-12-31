# KHO KEY · Software licensing SDKs

[Tiếng Việt](README.vi.md) · [API reference](https://khokey.xyz/en/api/docs) · [Developer dashboard](https://khokey.xyz/dashboard) · [Security](SECURITY.md)

Add license activation, device limits and feature checks to a desktop app, CLI or server. Choose one client below. These examples call the public KHO KEY runtime API. They cannot issue licenses or manage a developer account.

For desktop tools without sign-in, select `INSTALLATION_BINDING`. Show a single License Key input. The app supplies its stable device fingerprint and persisted installation ID. Set `requireAccountId` and `requireDomainMatch` to false for this policy. Omit account and domain on all requests. For projects requiring either, use the signed-in application's account ID or a verified hostname from trusted configuration. Never use a local webview IP.

The [MIT license](LICENSE) covers the SDKs and examples. KHO KEY service terms apply separately.

## 0.1.1 upgrade example

The runtime source is unchanged from 0.1.0. Keep the same product code, device fingerprint, installation ID and secure session store. Validate the existing session after updating. Do not activate again just because the SDK version changed.

Test the installed PHP package without contacting the license API. Run these commands in an empty directory with PHP 8.1+, cURL and Composer.

```sh
composer require khokey/sdk:0.1.1
php -r "require 'vendor/autoload.php'; exit(class_exists('KhoKey') ? 0 : 1);"
```

## Install the official SDK

| SDK | Command |
| --- | --- |
| [Node.js / Electron](https://www.npmjs.com/package/khokey-sdk) | `npm install khokey-sdk` |
| [Python](https://pypi.org/project/khokey-sdk/) | `python -m pip install khokey-sdk` |
| [C#](https://www.nuget.org/packages/KhoKey.Sdk/) | `dotnet add package KhoKey.Sdk` |
| [PHP](https://packagist.org/packages/khokey/sdk) | `composer require khokey/sdk` |

## Try the Electron flow without an account

With Node.js 20 or later, run this from the repository root.

```sh
node --test node/offline-demo.test.mjs
```

The test replaces HTTP calls with simulated responses. It checks that access starts locked, activation is followed by validation, and revocation locks the app again. It makes no network requests and consumes no device slots. This test does not exercise signed offline licenses.

## Choose a client

| Runtime | SDK | Example | Run inside its directory |
| --- | --- | --- | --- |
| Python 3.10+ | [khokey.py](python/khokey.py) | [Python CLI](python/example.py) | `python example.py` |
| C# / .NET SDK 8 | [KhoKey.cs](dotnet/KhoKey.cs) | [Console app](dotnet/Program.cs) | `dotnet run` |
| Node.js 20+ | [khokey.mjs](node/khokey.mjs) | [Node CLI](node/example.mjs) | `node example.mjs` |
| Electron | [Node client](node/khokey.mjs) | [Main-process module](node/electron-main.mjs) | Import in the main process |
| PHP 8.1+ CLI with cURL | [KhoKey.php](php/KhoKey.php) | [PHP CLI](php/example.php) | `php example.php` |

## Connect a test project

**Running a live example activates a device and may rotate tokens. Use a dedicated test license.**

1. [Create an account](https://khokey.xyz/en/register) or open your dashboard. Create a test project, a plan and one test license.
2. Copy [config.example.json](config.example.json) into the chosen directory as `config.json`. Replace `YOUR_PRODUCT_CODE` with the public product code. Match both binding flags to your project. You can also use the config downloaded from the dashboard.
3. Supply the variables below to the process. For Python, enter the license at the hidden prompt. For other CLI examples, inject it using your secret manager. Never put it in a command, source file or AI prompt.
4. Run the example once. Check the activation in the dashboard. Validate the existing session on later launches. Do not automatically reactivate after a failed check.

| Variable | Value |
| --- | --- |
| `KHOKEY_DEVICE_ID` | Stable application-specific device identifier, 6–256 characters |
| `KHOKEY_INSTALLATION_ID` | UUID generated once and retained for this installation |
| `KHOKEY_ACCOUNT_ID` | Authenticated account identifier when required |
| `KHOKEY_DOMAIN` | Verified hostname when required |
| `KHOKEY_LICENSE_KEY` | Dedicated test license for Node, PHP and C# CLI examples |

## Electron main process

```js
import { createLicenseGate } from './node/electron-main.mjs';

// Supply config and binding from your app. Keep one gate per installation and account.
const gate = createLicenseGate(config, { deviceFingerprint, installationId });
await gate.activateOnce(testLicenseFromSecureInput);
if (await gate.canUseApp()) {
  // Perform the protected operation here in the main process.
}
```

The module uses an in-memory session. Keep the client and credentials out of the renderer. Limit IPC to specific actions, validate the sender and enforce access in the main process. A boolean shown in the UI alone cannot protect an operation.

## Sessions and failures

- Default sessions live in memory. For persistence use an absolute `KHOKEY_SESSION_FILE` outside your repository and web root. Use a single process per file. Python and .NET use Windows DPAPI. Node and PHP also need `KHOKEY_SESSION_KEY` supplied separately as 32 random bytes encoded as 64 hexadecimal characters.
- Leave offline fallback disabled until you have configured the project policy and verified the relevant SDK dependencies. Python offline verification requires cryptography. PHP encrypted storage requires Sodium.
- On revocation or expiration deny access. On a device limit, review the [customer portal](https://khokey.xyz/portal). On HTTP 429, respect Retry-After. Never loop on activation.

## Integrate with a coding assistant

The [public MCP server](https://api.khokey.xyz/api/mcp) uses Streamable HTTP without credentials. Ask your assistant to use `khokey_integrate` with public project settings and run the simulated test first. Keep real keys and private MCP tokens outside the conversation.

See the [integration guide](https://khokey.xyz/en/vibe-coding) for more examples.
