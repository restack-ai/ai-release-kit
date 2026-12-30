"""Render only reviewed public fields and verify ZIP members without extraction."""
import hashlib
import shutil
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from . import __version__
from .core import digest, encode, require, sha
from .pins import weight_path

BOM_NAME = "sbom.cdx.json"


def hashes(value):
    return [{"alg": "SHA-256", "content": value}]


def licensed(item):
    return {"name": item.get("name", item.get("id")), "version": item["version"],
            "licenses": [{"license": {"id": item["license"]}}]}


def properties(values):
    return [{"name": "releasekit:" + k, "value": v} for k, v in sorted(values.items())]


def make_bom(manifest, mode):
    product = {"type": "application", "bom-ref": "product", **licensed(manifest),
               "supplier": {"name": manifest["supplier"]},
               "properties": properties({"mode": mode})}
    components = []
    edges = [{"ref": "product", "dependsOn": []}]
    for c in manifest["components"]:
        ref = "component:" + c["id"]
        edges[0]["dependsOn"].append(ref)
        comp = {"type": c["type"], "bom-ref": ref, **licensed(c),
                "supplier": {"name": c["supplier"]}, "components": []}
        if "model" in c:
            comp["hashes"] = hashes(c["files"][c["model"]["weights"]])
            comp["properties"] = properties(c["model"])
        if "image" in c:
            comp["properties"] = properties(c["image"])
            comp["hashes"] = hashes(c["files"][c["image"]["archive"]])
        for name, value in sorted(c["files"].items()):
            path = f"payload/{c['id']}/{name}"
            comp["components"].append({"type": "file", "name": path,
                                       "bom-ref": "file:" + path, "hashes": hashes(value)})
        components.append(comp)
        deps = ["component:" + target for target in c["depends_on"]]
        for pkg in sorted(c["packages"], key=lambda p: p["purl"]):
            key = ref + ":package:" + pkg["purl"]
            components.append({"type": "library", "bom-ref": key,
                               **licensed(pkg), "purl": pkg["purl"]})
            deps.append(key)
        edges.append({"ref": ref, "dependsOn": deps})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": product, "tools": {"components": [
                {"type": "application", "name": "ai-release-kit", "version": __version__}]}},
            "components": components, "dependencies": edges}


def expected(manifest, mode):
    bom = encode(make_bom(manifest, mode))
    entries = {f"payload/{c['id']}/{name}": value for c in manifest["components"]
               for name, value in c["files"].items()}
    entries[BOM_NAME] = sha(bom)
    sums = "".join(f"{v}  {k}\n" for k, v in sorted(entries.items())).encode()
    entries["SHA256SUMS"] = sha(sums)
    return entries, {BOM_NAME: bom, "SHA256SUMS": sums}


def payload_paths(project, manifest, pins):
    """Map each payload entry to the local file or stored blob that holds its bytes."""
    paths = {}
    for c in manifest["components"]:
        folder = project / "payload" / c["id"]
        found = {name: folder / name for name in c["files"]}
        if "model" in c:
            found[c["model"]["weights"]] = weight_path(folder, c, pins)
        paths.update((f"payload/{c['id']}/{name}", path) for name, path in found.items())
    return paths


def verify(path, project, manifest, mode, pins=None):
    entries, generated = expected(manifest, mode)
    paths = payload_paths(project, manifest, pins)
    with ZipFile(path) as bundle:
        require(sorted(bundle.namelist()) == sorted(entries), "missing, duplicate or extra ZIP entry")
        for info in bundle.infolist():
            key = info.filename
            size = len(generated[key]) if key in generated else paths[key].stat().st_size
            require(info.file_size == size and info.orig_filename == key and
                    (info.external_attr >> 16) & 0o170000 in (0, 0o100000),
                    f"invalid ZIP member: {key}")
            with bundle.open(info) as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            require(actual == entries[key], f"integrity mismatch: {key}")
    return digest(path)


def build(dest, project, manifest, mode, pins=None):
    require(mode in {"demo", "candidate"}, "invalid build mode")
    entries, generated = expected(manifest, mode)
    paths = payload_paths(project, manifest, pins)
    dest.mkdir(parents=True, exist_ok=False)
    name = f"{manifest['name']}-{manifest['version']}-{mode}.zip"
    path = dest / name
    with ZipFile(path, "x") as bundle:
        for key in sorted(entries):
            info = ZipInfo(key, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            if key in generated:
                bundle.writestr(info, generated[key])
            else:
                with paths[key].open("rb") as src, bundle.open(info, "w", force_zip64=True) as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
    checksum = verify(path, project, manifest, mode, pins)
    (dest / (name + ".sha256")).write_bytes(f"{checksum}  {name}\n".encode())
    (dest / BOM_NAME).write_bytes(generated[BOM_NAME])
    return path, checksum
