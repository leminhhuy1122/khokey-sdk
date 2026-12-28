# Local release preview

Use Python 3.10+ with pip, setuptools 68+ and wheel, Node.js 20+ with npm, and .NET SDK 8.
Run `python release.py` from the repository root. NuGet restore may use the network.
The script stages only the listed files in a temporary directory and writes five artifacts
and SHA256SUMS under artifacts/0.1.0-rc.1. Move an existing preview before rebuilding.

Check both example clients and the package contents before distribution. The PHP archive
is for local Composer installs. Packagist needs a dedicated repository or subtree split
with composer.json at its root. Confirm package names, registry access and distribution
license before publishing. No release or registry upload is performed by this script.
