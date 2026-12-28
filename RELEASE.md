# SDK release checklist

Run python release.py with Python 3.10+, pip, setuptools 77+, wheel, Node.js 20+, npm and .NET SDK 8.
It builds only reviewed files into artifacts/0.1.0. Check SHA256SUMS and test installs in an empty project.
An existing output directory is never overwritten. NuGet restore may need network access.

- npm uses the verified tarball from artifacts. Check npm whoami before publishing.
- NuGet accepts the .nupkg via the signed-in web portal.
- PyPI uses publish-pypi.yml with the pypi environment, triggered manually from main. The workflow builds both a wheel and a source distribution. Configure the trusted publisher before running it.
- Packagist indexes composer.json at the repository root and reads the Git tag. The separate PHP zip is for local installs.

Do not publish tokens, project configs, application data or private server code.
