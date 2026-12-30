import os
import re
from typing import NamedTuple
from urllib.parse import quote, unquote, urlencode

from .core import DIGEST, TOKEN, GateError, encode, label, require, sha
from .pins import HUB_REPO, MLFLOW_NAME, VERSION
from .registry_http import metadata
from .sources import COMMIT, safe_path

HUB = "https://huggingface.co"
HUB_REF = rf"hf://({HUB_REPO})@({TOKEN})"
MLFLOW_REF = rf"models:/({MLFLOW_NAME})(?:/({VERSION})|@([A-Za-z0-9_-]{{1,255}}))"
TRACKING = r"https://[a-z0-9._-]+(?::[1-9][0-9]{0,4})?|http://127\.0\.0\.1:[1-9][0-9]{0,4}"
RUN = r"[0-9a-f]{32}"


class RemoteFile(NamedTuple):
    url: str
    size: int | None = None
    sha256: str | None = None
    blob: str | None = None


class Snapshot(NamedTuple):
    ref: str
    origin_sha256: str
    license: str | None
    files: dict[str, RemoteFile]
    source_id: str | None = None
    tracking_sha256: str | None = None


def _field(obj, name, kind):
    value = obj.get(name) if isinstance(obj, dict) else None
    require(type(value) is kind, f"registry metadata has no valid {name}")
    return value


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def _license(claim):
    try:
        label(claim, "license claim")
    except GateError:
        return None
    return claim


def _hub_file(row, url):
    size = _field(row, "size", int)
    require(size > 0, "Hub file is empty")
    if row.get("lfs") is None:
        require(_matches(COMMIT, row.get("blobId")), "Hub file has no valid Git blob ID")
        return RemoteFile(url, size, blob=row["blobId"])
    lfs = _field(row, "lfs", dict)
    require(_matches(DIGEST, lfs.get("sha256")) and _field(lfs, "size", int) == size,
            "Hub file has inconsistent LFS metadata")
    return RemoteFile(url, size, sha256=lfs["sha256"])


def _huggingface(name, revision, paths, token):
    info = metadata(f"{HUB}/api/models/{name}/revision/{quote(revision, safe='')}?blobs=true", token)
    require(info.get("id") == name, "Hub returned another repository, use its exact current name")
    require(info.get("hashAlgorithm", "sha1") == "sha1", "unsupported Hub Git object format")
    commit = info.get("sha")
    require(_matches(COMMIT, commit), "Hub returned no full commit SHA")
    if re.fullmatch(COMMIT, revision.lower()):
        require(revision.lower() == commit, "Hub returned another commit")
    card = info.get("cardData")
    claim = card.get("license") if isinstance(card, dict) else None
    siblings = _field(info, "siblings", list)
    files = {}
    for path in paths:
        rows = [row for row in siblings if isinstance(row, dict) and row.get("rfilename") == path]
        require(len(rows) == 1, "expected exactly one matching file at the selected Hub revision")
        files[path] = _hub_file(rows[0], f"{HUB}/{name}/resolve/{commit}/{quote(path)}")
    origin = {"hub": HUB, "repository": name, "commit": commit}
    return Snapshot(f"hf://{name}@{commit}", sha(encode(origin)), _license(claim), files)


def _tracking():
    tracking = os.getenv("MLFLOW_TRACKING_URI", "").removesuffix("/").lower()
    require(re.fullmatch(TRACKING, tracking), "set MLFLOW_TRACKING_URI to https://HOST[:PORT] or "
            "http://127.0.0.1:PORT, without credentials or a path")
    return tracking


def mlflow_file_size(url, token):
    # MLflow 3.0 streams artifacts without Content-Length but lists their sizes.
    base = _tracking() + "/api/2.0/mlflow-artifacts/artifacts"
    require(url.startswith(base + "/"), "unexpected MLflow artifact origin")
    directory, name = unquote(url[len(base) + 1:]).rsplit("/", 1)
    listing = metadata(base + "?" + urlencode({"path": directory}), token)
    rows = [r for r in _field(listing, "files", list) if _field(r, "path", str) == name]
    require(len(rows) == 1 and rows[0].get("is_dir", False) is False,
            "expected exactly one matching MLflow artifact")
    size = _field(rows[0], "file_size", int)
    require(size > 0, "empty MLflow artifact")
    return size


def _mlflow(name, version, alias, paths, token, expected_tracking):
    tracking = _tracking()
    server = sha(tracking.encode())
    require(expected_tracking in (None, server), "MLflow tracking server differs from the pin")

    def call(method, **query):
        return metadata(f"{tracking}/api/2.0/mlflow/{method}?{urlencode(query)}", token)

    reply = (call("registered-models/alias", name=name, alias=alias) if alias else
             call("model-versions/get", name=name, version=version))
    record = _field(reply, "model_version", dict)
    require(record.get("name") == name and _matches(VERSION, record.get("version")) and
            version in (None, record["version"]), "MLflow returned another model version")
    require(record.get("status") == "READY", "MLflow model version is not ready")
    version, run_id = record["version"], record.get("run_id")
    if run_id == "":
        run_id = None
    require(run_id is None or _matches(RUN, run_id), "MLflow returned an invalid run ID")
    source = _field(record, "source", str)
    named = re.fullmatch(rf"runs:/({RUN})/.+|models:/(m-{RUN})", source)
    source_run, model_id = named.groups() if named else (None, None)
    require(not run_id or not source_run or run_id == source_run,
            "MLflow model version names another run")
    location = _field(call("model-versions/get-download-uri", name=name, version=version),
                      "artifact_uri", str)
    if run := re.fullmatch(rf"runs:/({RUN})/(.+)", location):
        info = _field(_field(call("runs/get", run_id=run[1]), "run", dict), "info", dict)
        require(source_run == run[1] == info.get("run_id"), "MLflow returned another run")
        location = _field(info, "artifact_uri", str) + "/" + run[2]
    scheme, _, root = location.removesuffix("/").partition(":/")
    require(scheme == "mlflow-artifacts" and root.isprintable() and not set(root) & set("\\%?#") and
            not {"", ".", ".."} & set(root.split("/")),
            "model files must be served by the configured MLflow artifact proxy")
    tags = _field(record, "tags", list) if "tags" in record else []
    claims = [tag.get("value") for tag in tags if _field(tag, "key", str) == "license"]
    origin = {"tracking": tracking, "name": name, "version": version, "run_id": run_id,
              "creation_timestamp": _field(record, "creation_timestamp", int),
              "source": source, "artifact_path": root}
    base = f"{tracking}/api/2.0/mlflow-artifacts/artifacts/"
    files = {path: RemoteFile(base + quote(f"{root}/{path}")) for path in paths}
    return Snapshot(f"models:/{name}/{version}", sha(encode(origin)),
                    _license(claims[0] if len(claims) == 1 else None), files,
                    source_run or model_id or run_id, server)


def resolve(ref, paths, token=None, *, expected_tracking=None):
    require(isinstance(paths, list) and paths, "name at least one model file")
    for path in paths:
        safe_path(path)
    require(len({path.casefold() for path in paths}) == len(paths), "duplicate model file")
    if match := _matches(HUB_REF, ref):
        return _huggingface(*match.groups(), paths, token)
    if match := _matches(MLFLOW_REF, ref):
        label(match[1], "MLflow model name")
        return _mlflow(*match.groups(), paths, token, expected_tracking)
    raise GateError("use hf://OWNER/MODEL@REVISION, models:/NAME/VERSION or models:/NAME@ALIAS")
