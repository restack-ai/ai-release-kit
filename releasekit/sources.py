"""Assemble per-component Git snapshots without executing their build scripts."""
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .core import (digest, encode, exact, files_under, identity, label, load_project,
                   read, require, segment, token, unique_keys)
from .pins import inventory_at, pin_id

REPOSITORY = r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_][a-zA-Z0-9._-]{0,99}"
COMMIT = r"[a-f0-9]{40}"
LFS = b"version https://git-lfs.github.com/spec/v1"


def repository_slug(value):
    require(re.fullmatch(REPOSITORY, value) and not value.lower().endswith((".git", ".")),
            "use a GitHub OWNER/REPOSITORY slug without a URL or .git suffix")
    return value


def safe_path(path):
    """Reject ambiguous segments before creating anything in the staging directory."""
    require(isinstance(path, str) and "\\" not in path, "invalid source path")
    for part in path.split("/"):
        segment(part)


def plan(path):
    require(path.is_file() and not path.is_symlink(), "expected a regular sources file")
    doc = read(path)
    exact(doc, "name version supplier license sources", "product")
    for key in ("name", "version", "license"):
        token(doc[key], key)
    label(doc["supplier"], "supplier")
    items = doc["sources"]
    require(isinstance(items, list) and items, "at least one pinned source is required")
    seen = set()
    for item in items:
        exact(item, "id repository commit path version review", "source")
        segment(item["id"])
        key = item["id"].casefold()
        require(key not in seen, "duplicate component id")
        seen.add(key)
        repository_slug(item["repository"])
        require(re.fullmatch(COMMIT, item["commit"]), "expected a full lowercase commit SHA")
        if item["path"] != ".":
            safe_path(item["path"])
        token(item["version"], "component version")
        label(item["review"], "component review reference")
    return doc


def _git(repo, *args, stream=None):
    # Public source fetches need no secrets, global URL rewrites, hooks or submodules.
    env = {k: v for k, v in os.environ.items() if k in {
        "PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR", "LANG",
        "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE"}}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https",
               GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
    cmd = ["git", "--literal-pathspecs", "-C", str(repo),
           "-c", "core.hooksPath=" + os.devnull, "-c", "credential.helper=",
           "-c", "http.followRedirects=false", *args]
    return subprocess.run(cmd, env=env, stdout=stream or subprocess.PIPE,
                          check=True, timeout=600).stdout


def _origin(item):
    return "https://github.com/" + item["repository"] + ".git"


def _validate_repo(repo, item):
    require(repo.is_dir() and not repo.is_symlink() and (repo / ".git").is_dir()
            and not (repo / ".git").is_symlink(), f"{item['id']}: ordinary Git clone required")
    origin = _git(repo, "config", "--local", "--get-all", "remote.origin.url").decode().splitlines()
    url = _origin(item)
    require(origin in ([url], [url[:-4]]), f"{item['id']}: origin differs from the plan")
    require(_git(repo, "cat-file", "-t", item["commit"]).strip() == b"commit",
            "pin a commit object, not a tree, annotated tag or blob")


def _committed_descriptor(repo, item):
    _validate_repo(repo, item)
    name = "component.json" if item["path"] == "." else item["path"] + "/component.json"
    entry = re.match(rb"100(?:644|755) blob ([0-9a-f]{40})\t",
                     _git(repo, "ls-tree", "-z", item["commit"], "--", name))
    require(entry, f"{item['id']}: regular component.json required at the pinned path")
    data = _git(repo, "cat-file", "blob", entry[1].decode("ascii"))
    component = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
    require(component["id"] == item["id"] and component["version"] == item["version"],
            f"{item['id']}: component ID or version differs from the plan")
    return component


def committed_project(path, repos):
    """Read the pinned descriptors and product policy without needing any component files."""
    require(repos is not None and repos.is_dir(), "supply --repos or KIT_REPOS with pinned clones")
    policy = path.parent / "policy.json"
    require(policy.is_file() and not policy.is_symlink(), "regular product policy.json required")
    manifest = plan(path)
    manifest["components"] = [_committed_descriptor(repos / item["id"], item)
                              for item in manifest.pop("sources")]
    return manifest, read(policy)


def fetch_sources(path, dest):
    """Fetch only public GitHub repositories into a previously unused location."""
    doc = plan(path)
    require(not dest.exists() and not dest.is_symlink(), "choose a fresh fetch destination")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        staged = Path(tmp) / "repos"
        for src in doc["sources"]:
            repo = staged / src["id"]
            repo.mkdir(parents=True)
            _git(repo, "init", "--quiet", "--template=", "--object-format=sha1")
            _git(repo, "remote", "add", "origin", _origin(src))
            _git(repo, "fetch", "--quiet", "--depth=1", "--no-tags",
                 "--no-recurse-submodules", "origin", src["commit"])
            _validate_repo(repo, src)
        staged.rename(dest)


def _copy_tree(repo, item, root, metadata):
    """Read regular Git blobs. Never run a checkout, a filter or a source hook."""
    prefix = "" if item["path"] == "." else item["path"] + "/"
    descriptor, folder = prefix + "component.json", prefix + "files/"
    listing = _git(repo, "ls-tree", "-r", "-z", item["commit"], "--", descriptor, folder)
    seen = set()
    for row in listing.split(b"\0"):
        if not row:
            continue
        header, name = row.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        require(mode in ("100644", "100755") and kind == "blob",
                "symlinks and submodules are not supported release inputs")
        name = name.decode("utf-8")
        if name == descriptor:
            target = metadata
        else:
            require(name.startswith(folder), "unexpected source tree entry")
            rel = name[len(folder):]
            safe_path(rel)
            require(rel.casefold() not in seen, "case-insensitive path collision")
            seen.add(rel.casefold())
            target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            _git(repo, "cat-file", "blob", oid, stream=stream)
        with target.open("rb") as stream:
            require(stream.read(len(LFS)) != LFS, "Git LFS pointer found, materialized bytes required")
    require(metadata.is_file() and seen, f"{item['id']}: component.json and files/ required")


def assemble(path, repos, staging, pins=None):
    """Build a temporary single-project view and a separate, private source map."""
    require(repos is not None and repos.is_dir(), "supply --repos or KIT_REPOS with pinned clones")
    policy = path.parent / "policy.json"
    require(policy.is_file() and not policy.is_symlink(), "regular product policy.json required")
    source_map = {"sources_sha256": digest(path), "policy_sha256": digest(policy), "components": []}
    doc = plan(path)
    manifest = {k: v for k, v in doc.items() if k != "sources"}
    manifest["components"] = []
    shutil.copyfile(policy, staging / "policy.json")
    for item in doc["sources"]:
        key = item["id"]
        repo = repos / key
        _validate_repo(repo, item)
        root = staging / "payload" / key
        descriptor = staging / "inputs" / key / "component.json"
        _copy_tree(repo, item, root, descriptor)
        component = read(descriptor)
        require(component["id"] == key and component["version"] == item["version"],
                f"{key}: component ID or version differs from the plan")
        require(component["files"] == inventory_at(root, component, pins),
                f"{key}: pinned file inventory mismatch")
        manifest["components"].append(component)
        source_map["components"].append({**item, "component_sha256": digest(descriptor),
                                         "files_sha256": identity(component)})
    require(digest(path) == source_map["sources_sha256"] and
            digest(staging / "policy.json") == source_map["policy_sha256"],
            "product inputs changed during assembly")
    (staging / "release.json").write_bytes(encode(manifest))
    return source_map


def export_component(project, component_id, dest, pins=None):
    """Prepare a source contract from a known project. This does not grant approval."""
    manifest, _ = load_project(project, pins=pins)
    item = next((c for c in manifest["components"] if c["id"] == component_id), None)
    require(item, "unknown component id")
    require(not dest.exists() and not dest.is_symlink(), "choose a new destination")
    require(not dest.resolve().is_relative_to((project / "payload").resolve()),
            "export outside the payload")
    source = project / "payload" / component_id
    omitted = source / item["model"]["weights"] if pin_id(item) else None
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        staged = Path(tmp) / "component"
        folder = staged / "files"
        shutil.copytree(source, folder, symlinks=True,
                        ignore=lambda parent, names: [n for n in names if Path(parent, n) == omitted])
        kept = {name: value for name, value in item["files"].items() if source / name != omitted}
        require(files_under(folder) == kept, "component changed during export")
        (staged / "component.json").write_bytes(encode(item))
        staged.rename(dest)
    return omitted
