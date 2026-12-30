import json
import os
import re
from pathlib import PurePosixPath

from .core import (DIGEST, FORMATS, GateError, digest, exact, files_under, label, require,
                   segment, sha, unique_keys)

PREFIX = "pin-sha256:"
MAX_PIN_BYTES = 64 * 1024
FIELDS = "nonce ref origin_sha256 tracking_sha256 source_id path weights size sha256 license digest_basis"
HUB_NAME = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,95}"
HUB_REPO = rf"{HUB_NAME}/{HUB_NAME}"
HUB_REF = rf"hf://{HUB_REPO}@[0-9a-f]{{40}}"
MLFLOW_NAME = r"[^/@:?#\\]+"
VERSION = r"[1-9][0-9]{0,9}"
MLFLOW_REF = rf"models:/({MLFLOW_NAME})/{VERSION}"
SOURCE_ID = r"(?:m-)?[0-9a-f]{32}"
PATTERNS = {"nonce": DIGEST, "origin_sha256": DIGEST, "sha256": DIGEST,
            "ref": f"{HUB_REF}|{MLFLOW_REF}", "digest_basis": "registry|reviewer|first-download"}
NO_CLAIM = {"", "none", "noassertion", "other", "unknown"}


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def weight_format(path):
    require(isinstance(path, str), "invalid model path")
    for part in path.split("/"):
        segment(part)
    suffix = PurePosixPath(path).suffix.removeprefix(".")
    require(suffix in FORMATS, "unsupported weight format")
    name = PurePosixPath(path).name.casefold()
    index = suffix == "json" and re.search(r"(?:^|[._-])index\.", name)
    shard = re.search(r"[0-9]+[-_]of[-_][0-9]+", name)
    require(not index and not shard, "select one complete weight file, not a shard or index")
    return suffix


def _pinned_weights(component):
    name, files = component["model"].get("weights"), component.get("files")
    weight_format(name)
    require(isinstance(files, dict) and _matches(DIGEST, files.get(name)),
            "pinned weights need a SHA-256 in files")
    return name, files[name]


def pin_id(component):
    model = component.get("model")
    revision = model.get("revision") if isinstance(model, dict) else None
    if not isinstance(revision, str) or not revision.casefold().startswith(PREFIX):
        return None
    require(re.fullmatch(PREFIX + DIGEST, revision), "malformed registry pin in model.revision")
    return revision.removeprefix(PREFIX)


def check_claim(claim, license_id):
    require(claim is None or isinstance(claim, str), "invalid registry license")
    claim = (claim or "").strip().casefold()
    if claim in NO_CLAIM:
        return False
    require(claim == license_id.casefold(),
            f"registry license claim differs from the reviewed license {license_id}")
    return True


def validate_pin(pin, component=None):
    exact(pin, FIELDS, "registry pin")
    for key, pattern in PATTERNS.items():
        require(_matches(pattern, pin[key]), f"invalid registry pin {key}")
    mlflow = re.fullmatch(MLFLOW_REF, pin["ref"])
    if mlflow:
        label(mlflow[1], "MLflow model name")
    require(_matches(DIGEST, pin["tracking_sha256"]) if mlflow else pin["tracking_sha256"] is None,
            "invalid registry pin tracking_sha256")
    unsupported = "registry" if mlflow else "first-download"
    require(pin["digest_basis"] != unsupported, "inconsistent registry digest basis")
    require(pin["source_id"] is None or mlflow and _matches(SOURCE_ID, pin["source_id"]),
            "invalid registry pin source_id")
    require(type(pin["size"]) is int and pin["size"] > 0, "invalid registry pin size")
    if pin["license"] is not None:
        label(pin["license"], "registry license claim")
    suffix = weight_format(pin["path"])
    require(weight_format(pin["weights"]) == suffix, "registry pin mixes weight formats")
    if component is not None:
        require((pin["weights"], pin["sha256"]) == _pinned_weights(component) and
                component["model"].get("format") == suffix, "registry pin describes other weights")
        check_claim(pin["license"], component["license"])
    return pin


def read_pin(path, component):
    key = component["id"]
    require(not path.parent.is_symlink() and not path.is_symlink() and path.is_file(),
            f"{key}: missing or linked registry pin")
    with path.open("rb") as stream:
        data = stream.read(MAX_PIN_BYTES + 1)
    require(len(data) <= MAX_PIN_BYTES, f"{key}: registry pin exceeds 64 KiB")
    require(sha(data) == pin_id(component), f"{key}: registry pin differs from model.revision")
    try:
        pin = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise GateError(f"{key}: invalid registry pin JSON") from None
    return validate_pin(pin, component), data


def blob_path(pins, digest):
    require(_matches(DIGEST, digest), "invalid blob digest")
    require(pins is not None, "set --pins or KIT_PINS to the store with the pinned model bytes")
    blobs = pins / "blobs"
    for folder in (pins, blobs):
        require(folder.is_dir() and not folder.is_symlink(), f"missing or linked directory: {folder}")
    path = blobs / digest
    require(path.is_file() and not path.is_symlink(), f"missing or linked model blob: {digest}")
    return path


def weight_path(folder, component, pins):
    if pin_id(component) is None:
        return folder / component["model"]["weights"]
    name, value = _pinned_weights(component)
    path = folder / name
    names = {name, *map(str, PurePosixPath(name).parents)}
    names |= {p.relative_to(folder).as_posix() for p in folder.rglob("*")}
    require(len({n.casefold() for n in names}) == len(names), f"ambiguous path near {name}")
    for parent in path.parents[:name.count("/") + 1]:
        require(not os.path.lexists(parent) or parent.is_dir() and not parent.is_symlink(),
                f"linked or irregular directory: {parent}")
    if not os.path.lexists(path):
        return blob_path(pins, value)
    require(path.is_file() and not path.is_symlink(), f"linked or irregular weights: {name}")
    return path


def inventory_at(folder, component, pins=None):
    result = files_under(folder)
    if pin_id(component) is None:
        return result
    key, card = component["id"], component["model"].get("card")
    name, value = _pinned_weights(component)
    place = "payload" if name in result else "pin store"
    if name not in result:
        result[name] = digest(weight_path(folder, component, pins))
    require(result[name] == value, f"{key}: pinned weights changed in the {place}: {name}")
    require({name, card} <= result.keys() <= {name, card, "LICENSE", "NOTICE"},
            f"{key}: a pinned model needs its card and allows only LICENSE and NOTICE beside it")
    return {path: result[path] for path in sorted(result, key=PurePosixPath)}
