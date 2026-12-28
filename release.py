"""Build local preview packages from reviewed public files. Never uploads artifacts."""
from hashlib import sha256
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
import re
import xml.etree.ElementTree as ET

VERSION = json.loads((ROOT / "node/package.json").read_text())["version"]
if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", VERSION):
    raise ValueError("Expected a stable X.Y.Z version")
if ET.parse(ROOT / "dotnet/package/KhoKey.Sdk.csproj").findtext(".//Version") != VERSION:
    raise ValueError("NuGet version mismatch")
if f'version = "{VERSION}"' not in (ROOT / "python/pyproject.toml").read_text().splitlines():
    raise ValueError("Python version mismatch")
FILES = """
LICENSE composer.json node/LICENSE python/LICENSE node/README.md python/README.md dotnet/package/README.md
README.md README.vi.md SECURITY.md config.example.json
node/package.json node/khokey.mjs node/electron-main.mjs node/example.mjs node/offline-demo.test.mjs
python/khokey.py python/example.py python/pyproject.toml
dotnet/KhoKey.cs dotnet/Program.cs dotnet/Example.csproj dotnet/package/KhoKey.Sdk.csproj
php/KhoKey.php php/composer.json php/example.php
""".split()


def build(stage, out):
    for name in FILES:
        source = ROOT / name
        if source.resolve() != source or not source.is_file():
            raise ValueError(name)
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    for language in ("node", "python"):
        if (stage / language / "LICENSE").read_bytes() != (stage / "LICENSE").read_bytes():
            raise ValueError("Mismatched SDK license")
    if json.loads((stage / "config.example.json").read_text()) != dict(
        productCode="YOUR_PRODUCT_CODE", requireAccountId=False, requireDomainMatch=False
    ):
        raise ValueError("Unexpected configuration in demo")
    with zipfile.ZipFile(out / f"khokey-examples-{VERSION}.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for name in FILES:
            archive.write(stage / name, name)
    with zipfile.ZipFile(out / f"khokey-php-{VERSION}.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(stage / "LICENSE", "LICENSE")
        for name in ("KhoKey.php", "composer.json"):
            archive.write(stage / "php" / name, name)
    subprocess.run(["node", "--test", "node/offline-demo.test.mjs"], cwd=stage, check=True)
    subprocess.run([shutil.which("npm") or "npm", "pack", "--ignore-scripts", "--pack-destination", out],
                   cwd=stage / "node", check=True)
    subprocess.run([sys.executable, "-m", "pip", "wheel", "./python", "--no-build-isolation",
                    "--no-deps", "--no-index", "--wheel-dir", out], cwd=stage, check=True)
    subprocess.run([sys.executable, "-m", "build", "--sdist", "--no-isolation",
                    "--outdir", out, "python"], cwd=stage, check=True)
    subprocess.run(["dotnet", "pack", "dotnet/package/KhoKey.Sdk.csproj", "-o", out], cwd=stage, check=True)
    with tarfile.open(out / f"khokey-sdk-{VERSION}.tgz") as package:
        if sorted(package.getnames()) != ["package/LICENSE", "package/README.md", "package/electron-main.mjs", "package/khokey.mjs", "package/package.json"]:
            raise ValueError("Unexpected npm contents")
    with zipfile.ZipFile(out / f"khokey_sdk-{VERSION}-py3-none-any.whl") as wheel:
        if [n for n in wheel.namelist() if ".dist-info/" not in n] != ["khokey.py"]:
            raise ValueError("Unexpected wheel contents")
    with zipfile.ZipFile(out / f"KhoKey.Sdk.{VERSION}.nupkg") as nuget:
        if [n for n in nuget.namelist() if n.startswith("lib/")] != ["lib/net8.0/KhoKey.Sdk.dll"]:
            raise ValueError("Unexpected NuGet contents")
    (out / "SHA256SUMS").write_text("".join(
        f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(out.iterdir())
    ), encoding="ascii")


if __name__ == "__main__":
    dest = ROOT / "artifacts" / VERSION
    if dest.exists():
        sys.exit(f"Review or move the existing preview first: {dest}")
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        output = Path(folder) / "output"
        output.mkdir()
        build(Path(folder) / "source", output)
        dest.parent.mkdir(exist_ok=True)
        output.rename(dest)
    print(dest)
