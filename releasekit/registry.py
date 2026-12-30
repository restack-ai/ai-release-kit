"""Pin registry weights for review and restore the pinned bytes later."""
import json
import os
import re
import secrets
import shutil
import tempfile
from pathlib import Path

from .core import (DIGEST, digest, encode, files_under, read, require, segment, sha,
                   validate_manifest)
from .pins import (PREFIX, blob_path, check_claim, inventory_at, pin_id, read_pin, validate_pin,
                   weight_format)
from .registries import mlflow_file_size, resolve
from .registry_http import download


def _inputs(project):
    paths = [project / "release.json", project / "policy.json"]
    for path in paths:
        require(path.is_file() and not path.is_symlink(), f"regular {path.name} required")
    return [digest(path) for path in paths]


def _token(ref, auth):
    if not auth:
        return None
    name = "HF_TOKEN" if ref.startswith("hf://") else "MLFLOW_TRACKING_TOKEN"
    value = os.getenv(name)
    require(value, f"set {name} or leave out --auth")
    return value


def _folder(store, name):
    path = store / name
    require(not store.is_symlink() and not path.is_symlink(), "the pin store cannot be a link")
    for part in reversed((path, *path.parents)):
        part.mkdir(mode=0o700, exist_ok=True)
    return path


def _publish(staged, target):
    """Add a finished file to the store. A file that is already there must hold the same bytes."""
    staged.chmod(0o400)
    try:
        os.link(staged, target)
    except FileExistsError:
        require(target.is_file() and not target.is_symlink() and digest(target) == digest(staged),
                f"stored file changed, move it aside first: {target.name}")


def _transfer(snapshot, path, target, token, size, sha256):
    remote, hub = snapshot.files[path], snapshot.ref.startswith("hf://")
    result = download(remote.url, target, token=token, hub=hub, size=size, sha256=sha256,
                      blob=remote.blob,
                      lookup_size=None if hub else lambda: mlflow_file_size(remote.url, token))
    require(size in (None, result[0]) and sha256 in (None, result[1]),
            "registry bytes differ from the expected size or SHA-256")
    # A deleted and recreated MLflow version can reuse its number. A Hub commit cannot change.
    require(hub or resolve(snapshot.ref, [path], token) == snapshot,
            "model version changed during the download")
    return result


def pin_model(project, component_id, reference, remote_path, store, *, sha256=None, auth=False):
    """Store one resolved weight file with a private pin, then propose it in release.json."""
    suffix = weight_format(remote_path)
    require(sha256 is None or re.fullmatch(DIGEST, sha256), "expected a lowercase SHA-256")
    config, payload = project / "release.json", project / "payload"
    require(not payload.is_symlink(), "linked payload directory")
    require(not store.resolve().is_relative_to(payload.resolve()),
            "keep the pin store outside the payload")
    inputs = _inputs(project)
    manifest, policy = read(config), read(project / "policy.json")
    component = validate_manifest(manifest, policy).get(component_id)
    require(component and component["type"] == "machine-learning-model", "select a model component")
    segment(component_id)

    model, files = component["model"], dict(component["files"])
    weights = model["weights"].removesuffix(model["format"]) + suffix
    weight_format(weights)
    files.pop(model["weights"])
    folder = payload / component_id
    local = files_under(folder)
    present = local.pop(weights, None)
    conflict = f"payload/{component_id} holds other weights, move them aside first"
    require(model["weights"] not in local, conflict)
    require(local == files,
            f"payload/{component_id} differs from the reviewed card, LICENSE or NOTICE")

    token = _token(reference, auth)
    snapshot = resolve(reference, [remote_path], token)
    remote = snapshot.files[remote_path]
    check_claim(snapshot.license, component["license"])
    known = sha256 or remote.sha256
    require(remote.sha256 in (None, known), "registry lists another SHA-256")
    require(present is None or known in (None, present), conflict)
    provider = "registry" if snapshot.ref.startswith("hf://") else "first-download"

    blobs, pins = _folder(store, "blobs"), _folder(store, "pins")
    with tempfile.TemporaryDirectory(dir=blobs) as temp:
        staged = Path(temp) / "weights"
        size, value = _transfer(snapshot, remote_path, staged, token, remote.size, known)
        require(present in (None, value), conflict)
        model.update(weights=weights, format=suffix)
        component["files"] = files | {weights: value}
        pin = validate_pin({
            "nonce": secrets.token_hex(32), "ref": snapshot.ref, "source_id": snapshot.source_id,
            "origin_sha256": snapshot.origin_sha256, "license": snapshot.license,
            "path": remote_path, "weights": weights, "size": size, "sha256": value,
            "digest_basis": "reviewer" if sha256 else provider}, component)
        _publish(staged, blobs / value)
    data = encode(pin)
    model["revision"] = PREFIX + sha(data)
    with tempfile.TemporaryDirectory(dir=pins) as temp:
        staged = Path(temp) / "pin"
        staged.write_bytes(data)
        _publish(staged, pins / (sha(data) + ".json"))
    inventory = inventory_at(folder, component, store)
    require(inventory == component["files"], f"payload/{component_id} changed during the download")
    component["files"] = inventory

    with tempfile.TemporaryDirectory(dir=project) as temp:
        staged = Path(temp) / config.name
        staged.write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
        shutil.copymode(config, staged)
        require(_inputs(project) == inputs, "release.json or policy.json changed, run pin-model again")
        os.replace(staged, config)
    return pin, model["revision"]


def fetch_model(component, store, *, auth=False):
    """Restore pinned weights. Return False without a request when the store already has them."""
    key, name = pin_id(component), component["id"]
    require(key, f"{name}: no registry pin in model.revision")
    pin, _ = read_pin(store / "pins" / (key + ".json"), component)
    blobs, path, value = _folder(store, "blobs"), pin["path"], pin["sha256"]
    if os.path.lexists(blobs / value):
        blob = blob_path(store, value)
        require(blob.stat().st_size == pin["size"], f"{name}: stored weights have another size")
        require(digest(blob) == value,
                f"{name}: stored weights changed, move them aside first: {value}")
        return False

    token = _token(pin["ref"], auth)
    snapshot = resolve(pin["ref"], [path], token)
    for field in ("ref", "origin_sha256", "source_id", "license"):
        require(getattr(snapshot, field) == pin[field], f"{name}: registry {field} differs from the pin")
    remote = snapshot.files[path]
    require(remote.size in (None, pin["size"]) and remote.sha256 in (None, value),
            f"{name}: registry file differs from the pin")
    with tempfile.TemporaryDirectory(dir=blobs) as temp:
        staged = Path(temp) / "weights"
        _transfer(snapshot, path, staged, token, pin["size"], value)
        _publish(staged, blobs / value)
    return True
