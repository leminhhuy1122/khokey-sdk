# KHO KEY SDK for .NET 8

Activate software licenses, verify device access and check feature entitlements.

```sh
dotnet add package KhoKey.Sdk
```

## Upgrading from 0.1.0

Version 0.1.1 updates documentation and packaging. To test this exact version in a separate project, run `dotnet add package KhoKey.Sdk --version 0.1.1`.
Keep your existing product code, installation ID and stored session. An SDK update alone does not require a new activation.

## First activation

Supply your public product code, stable device ID, installation UUID and a test key at runtime. This snippet assumes a project without account or domain binding. Activation uses a device slot.

```csharp
using System.Text.Json.Nodes;
var config = new JsonObject { ["productCode"] = productCode };
using var client = new KhoKey(config, deviceId, installationId);
await client.ActivateAsync(licenseKey);
await client.ValidateAsync();
```

Keep access locked until validation succeeds. Handle errors and restore the existing session on later launches. Never log keys or tokens. Encrypted file-based session persistence requires Windows.

[Full example](https://github.com/leminhhuy1122/khokey-sdk/blob/main/dotnet/Program.cs) · [API reference](https://khokey.xyz/en/api/docs) · [Try without a key](https://khokey.xyz/en/playground) · [Tiếng Việt](https://github.com/leminhhuy1122/khokey-sdk/blob/main/README.vi.md)

MIT license for the SDK and examples. Hosting and service plans are separate.
