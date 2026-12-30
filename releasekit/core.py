"""Small, strict release profile. Only local, regular files may enter a bundle."""
import hashlib
import json
import re
from datetime import date, datetime, timezone

SOFTWARE = {"application", "library", "container"}
SEVERITIES = ("Negligible", "Low", "Medium", "High", "Critical")
TOKEN = r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}"
DIGEST = r"[0-9a-f]{64}"
FORMATS = {"json", "safetensors", "onnx", "gguf"}


class GateError(ValueError):
    """Input does not meet the release policy."""


def require(condition, message):
    if not condition:
        raise GateError(message)


def exact(obj, fields, where):
    require(isinstance(obj, dict) and set(obj) == set(fields.split()),
            f"{where} expects exactly these keys: {fields}")


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)


def encode(obj, *, ensure_ascii=True):
    text = json.dumps(obj, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=ensure_ascii)
    return (text + "\n").encode()


def start_evidence(folder, source_map, pin_files=None):
    folder.mkdir(parents=True, exist_ok=False)
    if source_map is not None:
        (folder / "source-map.json").write_bytes(encode(source_map))
    for name, data in (pin_files or {}).items():
        (folder / name).write_bytes(data)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def token(value, name):
    require(isinstance(value, str) and re.fullmatch(TOKEN, value) and
            not value.endswith("."), f"invalid {name}: {value!r}")


def segment(value):
    token(value, "path segment")
    require(not re.fullmatch(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])",
                             value.split(".")[0], re.I), f"reserved name: {value}")


def label(value, name):
    require(isinstance(value, str) and value.strip() == value and
            0 < len(value) <= 160 and value.isprintable(), f"invalid {name}")


def files_under(root):
    require(root.is_dir() and not root.is_symlink(), f"missing or linked directory: {root}")
    result = {}
    seen = set()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        segment(path.name)
        require(not path.is_symlink() and rel.casefold() not in seen,
                f"link or ambiguous path: {rel}")
        seen.add(rel.casefold())
        if path.is_dir():
            continue
        require(path.is_file(), f"not a regular file: {rel}")
        result[rel] = digest(path)
    require(result, f"no artifacts in {root}")
    return result


def identity(component):
    return sha(encode(component["files"]))


def exception_expiry(policy):
    today = datetime.now(timezone.utc).date()
    count = sum(date.fromisoformat(ex["expires"]) <= today for ex in policy["exceptions"])
    return today, count


def validate_policy(policy, components, *, allow_expired=False):
    exact(policy, "allowed_licenses block_at exceptions", "policy")
    require(policy["block_at"] in SEVERITIES, "invalid severity threshold")
    allowed = policy["allowed_licenses"]
    require(isinstance(allowed, list) and allowed, "license allowlist required")
    for item in allowed:
        token(item, "SPDX identifier")
        require(item not in ("NONE", "NOASSERTION", "UNKNOWN") and
                not item.startswith("LicenseRef-"), "use a reviewed SPDX identifier")
    require(isinstance(policy["exceptions"], list), "exceptions must be a list")
    seen = set()
    for ex in policy["exceptions"]:
        exact(ex, "component version files_sha256 purl advisory expires reviewer reason record",
              "exception")
        for key in ex:
            label(ex[key], key)
        target = components.get(ex["component"])
        require(target and ex["version"] == target["version"] and
                ex["files_sha256"] == identity(target) and
                ex["purl"] in [p["purl"] for p in target["packages"]],
                "exception does not match the reviewed component")
        key = (ex["component"], ex["advisory"], ex["purl"])
        require(key not in seen, "duplicate exception")
        seen.add(key)
    _, expired = exception_expiry(policy)
    require(not expired or allow_expired, "expired exception")


def check_license(item, policy):
    token(item["license"], "SPDX identifier")
    require(item["license"] in policy["allowed_licenses"],
            f"license needs review: {item['license']}")


def package_key(pkg):
    return (pkg["purl"], pkg["name"], pkg["version"], pkg["license"])


def check_component(c, ids, policy):
    kind = c["type"]
    require(kind in SOFTWARE | {"machine-learning-model", "data"}, "unknown component type")
    extra = {"machine-learning-model": " model", "container": " image"}.get(kind, "")
    exact(c, "id type version supplier license owner depends_on packages files" + extra, c["id"])
    token(c["version"], "component version")
    label(c["supplier"], "supplier")
    label(c["owner"], "owner")
    check_license(c, policy)
    deps = c["depends_on"]
    require(isinstance(deps, list) and len(deps) == len(set(deps)) and
            set(deps) <= ids - {c["id"]}, "invalid dependency reference")
    require(isinstance(c["files"], dict) and c["files"], "file hashes required")
    for value in c["files"].values():
        require(re.fullmatch(DIGEST, value), "invalid file hash")
    packages = c["packages"]
    require(isinstance(packages, list), "packages must be a list")
    if kind in SOFTWARE:
        require(packages, "empty software inventory requires investigation")
    else:
        require(not packages, "data and weights must be separate from code")
    purls = set()
    for p in packages:
        exact(p, "name version purl license", "package")
        for key in ("name", "version"):
            label(p[key], key)
        require(re.fullmatch(r"pkg:[a-z][a-z0-9.+-]*/[^\s?#]+@[^\s?#]+(?:[?#]\S+)?",
                             p["purl"]), "expected versioned package URL")
        require(p["purl"] not in purls, "duplicate package URL")
        purls.add(p["purl"])
        check_license(p, policy)
    if kind == "machine-learning-model":
        m = c["model"]
        exact(m, "weights card format revision training_source", "model")
        for key in m:
            label(m[key], key)
        require(m["format"] in FORMATS and m["weights"].endswith("." + m["format"]),
                "unsupported weight format")
        require({m["weights"], m["card"]} <= c["files"].keys() and
                m["card"].lower().endswith(".md"), "weights and Markdown card required")
        require(all(f in {m["weights"], m["card"], "LICENSE", "NOTICE"} for f in c["files"]),
                "unexpected model sidecar, review code and data separately")
    if kind == "container":
        image = c["image"]
        exact(image, "archive registry_digest", "image")
        require(set(c["files"]) == {image["archive"]} and image["archive"].endswith(".tar")
                and re.fullmatch("sha256:" + DIGEST, image["registry_digest"]),
                "expected one Docker tar and an immutable registry digest")


def validate_manifest(manifest, policy, *, allow_expired=False, payload=None, refresh=False, pins=None):
    from .pins import inventory_at, pin_id
    exact(manifest, "name version supplier license components", "release")
    token(manifest["name"], "release name")
    token(manifest["version"], "release version")
    label(manifest["supplier"], "supplier")
    items = manifest["components"]
    require(isinstance(items, list) and items, "components required")
    for c in items:
        token(c["id"], "component id")
    ids = {c["id"] for c in items}
    require(len({i.casefold() for i in ids}) == len(items), "duplicate component id")
    if payload is not None:
        require(payload.is_dir() and not payload.is_symlink() and
                {p.name for p in payload.iterdir()} == ids, "payload does not match component IDs")
    for c in items:
        if payload is not None:
            actual = inventory_at(payload / c["id"], c, pins)
            if refresh:
                c["files"] = actual
            require(actual == c["files"], f"{c['id']}: file set or SHA-256 changed")
        check_component(c, ids, policy)
        if c["type"] == "machine-learning-model":
            pin_id(c)
            for key in ("weights", "card"):
                require(c["files"][c["model"][key]] != sha(b""), f"empty {key}")
    components = {c["id"]: c for c in items}
    validate_policy(policy, components, allow_expired=allow_expired)
    check_license(manifest, policy)
    return components


def load_project(project, refresh=False, *, verify_only=False, pins=None):
    manifest = read(project / "release.json")
    policy = read(project / "policy.json")
    validate_manifest(manifest, policy, allow_expired=verify_only, payload=project / "payload",
                      refresh=refresh, pins=pins)
    return manifest, policy
