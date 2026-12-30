import stat
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from releasekit.bundle import BOM_NAME
from releasekit.core import digest, read, require, token


def regular(path):
    require(stat.S_ISREG(path.lstat().st_mode), f"not a regular file: {path.name!r}")
    return path


def subject(candidate):
    bundle, private = candidate / "bundle", candidate / "private"
    for folder in (candidate, bundle, private):
        require(stat.S_ISDIR(folder.lstat().st_mode), f"not a directory: {folder.name!r}")
    receipt = read(regular(private / "receipt.json"))
    sbom = regular(bundle / BOM_NAME)
    product = read(sbom)["metadata"]["component"]
    token(product["name"], "release name")
    token(product["version"], "release version")
    require(product["version"] == receipt["version"], "candidate version differs from the receipt")
    name = f"{product['name']}-{product['version']}-candidate.zip"
    require({p.name for p in bundle.iterdir()} == {name, name + ".sha256", BOM_NAME},
            "expected only the candidate ZIP, its checksum and its SBOM")
    archive = regular(bundle / name)
    sha256 = digest(archive)
    require(receipt["zip_sha256"] == sha256, "private receipt records another ZIP")
    require(regular(bundle / (name + ".sha256")).read_bytes() == f"{sha256}  {name}\n".encode(),
            "checksum file does not match the ZIP")
    with ZipFile(archive) as z:
        require(z.read(BOM_NAME) == sbom.read_bytes(), "SBOM differs from the one inside the ZIP")
    return name, sha256


if __name__ == "__main__":
    try:
        name, sha256 = subject(Path(sys.argv[1]))
    except (ValueError, KeyError, TypeError, OSError, BadZipFile) as err:
        sys.exit(f"STOP: {err}")
    print(f"bundle_name={name}\nbundle_sha256={sha256}")
