# Release KHO KEY SDKs

The workflow filename remains `publish-pypi.yml` for the existing PyPI trusted publisher.
Pushes to main and manual runs only verify and build. Only a new stable tag pushed
from a commit in main can run the three publishing jobs. Packagist tracks Git tags
independently via its push webhook, so finish verification **before** pushing the tag.

## One-time configuration

Use GitHub repository `leminhhuy1122/khokey-sdk`, workflow `publish-pypi.yml`.
Set the trusted publisher on npm (khokey-sdk, environment npm), PyPI
(khokey-sdk, pypi), and NuGet (HuyHunter, nuget). Restrict the corresponding
GitHub environments to tags matching `v*.*.*`. Do not store static API tokens.
Keep Packagist's GitHub webhook enabled for khokey/sdk.

## Release

1. Update node/package.json, python/pyproject.toml and dotnet/package/KhoKey.Sdk.csproj
   to the same new X.Y.Z version. Review PHP compatibility and all public files.
2. For a local preview use Python 3.12 with pip, setuptools>=77, wheel, build and twine,
   Node.js 24 with npm and .NET SDK 8. Run `python release.py`. Inspect artifacts/X.Y.Z
   and SHA256SUMS. Use a clean checkout for repeat builds.
3. Merge to main, wait for the build to pass, and verify all trusted publishers.
   Tag that tested commit with vX.Y.Z and push only that tag. Never move an existing tag.
4. Check each registry and install in clean projects. For a partial failure fix the
   publishing configuration and re-run only failed jobs on the same workflow run.
   Do not upload an existing version again.

Keep private application code, credentials, customer data and real product configs out of this repository.
