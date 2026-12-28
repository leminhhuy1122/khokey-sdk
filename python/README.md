# KHO KEY SDK for Python 3.10+

Activate software licenses, verify device access and check feature entitlements.

```sh
python -m pip install khokey-sdk
```

## Upgrading from 0.1.0

Version 0.1.1 updates documentation and packaging. To test this exact version in a separate project, run `python -m pip install khokey-sdk==0.1.1`.
Keep your existing product code, installation ID and stored session. An SDK update alone does not require a new activation.

## First activation

Supply your public product code, stable device ID, installation UUID and a test key at runtime. This snippet assumes a project without account or domain binding. Activation uses a device slot.

```python
from khokey import BindingConfig, KhoKeyClient
client = KhoKeyClient(product_code=product_code, binding=BindingConfig(
    device_fingerprint=device_id, installation_id=installation_id))
client.activate(license_key)
client.validate()
```

Keep access locked until validation succeeds. Handle errors and restore the existing session on later launches. Never log keys or tokens. For signed offline validation install the optional extra with python -m pip install "khokey-sdk[offline]".

[Full example](https://github.com/leminhhuy1122/khokey-sdk/blob/main/python/example.py) · [API reference](https://khokey.xyz/en/api/docs) · [Try without a key](https://khokey.xyz/en/playground) · [Tiếng Việt](https://github.com/leminhhuy1122/khokey-sdk/blob/main/README.vi.md)

MIT license for the SDK and examples. Hosting and service plans are separate.
