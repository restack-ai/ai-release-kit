"""Run single-project and pinned multi-repository releases through the same gate."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile

from .bundle import build, verify
from .core import SEVERITIES, digest, encode, identity, load_project, read, require, start_evidence
from .scanners import discover, monitor, review
from .sources import assemble, export_component, fetch_sources


def git(directory, *args):
    return subprocess.check_output(["git", "-C", str(directory), *args], text=True).strip()


def warn(message):
    prefix = "::warning::" if os.getenv("GITHUB_ACTIONS") == "true" else "WARNING: "
    print(prefix + message, file=sys.stderr)


def source(config, manifest):
    """Verify the product checkout and its committed policy and input manifest."""
    require(not config.is_symlink(), "linked product manifest")
    config = config.absolute()
    root = Path(git(config.parent, "rev-parse", "--show-toplevel")).resolve()
    version = manifest["version"]
    commit = git(root, "rev-parse", "HEAD")
    require(git(root, "rev-parse", "--verify", f"refs/tags/{version}^{{commit}}") == commit,
            "version tag does not resolve to HEAD")
    if os.getenv("GITHUB_ACTIONS") == "true":
        require(root == Path.cwd().resolve() and os.getenv("GITHUB_REF") == "refs/tags/" + version
                and os.getenv("GITHUB_SHA") == commit, "CI tag or commit mismatch")
    require(not git(root, "status", "--porcelain", "--untracked-files=all"), "dirty working tree")
    for path in (config, config.with_name("policy.json")):
        relative = path.resolve().relative_to(root)
        require(not path.is_symlink() and
                git(root, "rev-parse", "HEAD:" + relative.as_posix()) ==
                git(root, "hash-object", "--no-filters", str(path)), f"uncommitted {path.name}")
    return commit


def arguments(argv):
    parser = argparse.ArgumentParser(prog="python -m releasekit")
    parser.add_argument("--project", type=Path, default=os.getenv("KIT_PROJECT") or "examples/linear")
    parser.add_argument("--sources", type=Path, default=os.getenv("KIT_SOURCES") or None,
                        help="product sources.json for multi-repository mode")
    parser.add_argument("--repos", type=Path, default=os.getenv("KIT_REPOS") or None,
                        help="directory of pinned component clones")
    parser.add_argument("--out", type=Path, default="out")
    sub = parser.add_subparsers(dest="command", required=True)
    commands = {
        "check": "validate files, model metadata and policy offline",
        "lock": "refresh file hashes in a single-project manifest for review",
        "demo": "assemble a demo ZIP without a vulnerability scan",
        "scan": "run live inventory and vulnerability checks",
        "candidate": "gate a clean tagged checkout and build a review bundle",
    }
    for name, description in commands.items():
        sub.add_parser(name, help=description)
    recheck = sub.add_parser("monitor", help="rescan enrolled public release SBOMs")
    recheck.add_argument("--require-enrolled", action="store_true",
                         help="fail if the support index is empty")
    inspect = sub.add_parser("inventory", help="propose packages for an unreviewed build")
    inspect.add_argument("target", type=Path)
    inspect.add_argument("--archive", action="store_true", help="inspect a Docker archive")
    export = sub.add_parser("export-component", help="write one component descriptor and its files")
    export.add_argument("component")
    export.add_argument("--dest", type=Path, required=True)
    fetch = sub.add_parser("fetch-sources", help="fetch public GitHub commits into a fresh directory")
    fetch.add_argument("--dest", type=Path, required=True)
    check = sub.add_parser("verify", help="compare a ZIP with the trusted local project")
    check.add_argument("archive", type=Path)
    check.add_argument("--demo", action="store_true")
    return parser.parse_args(argv)


def process(args, project, source_map=None):
    command = args.command
    output = args.out / command
    config = args.sources or project / "release.json"
    manifest, policy = load_project(project, refresh=command == "lock")
    if command == "lock":
        require(not config.is_symlink(), "refusing to write through a link")
        config.write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
        print("Updated file hashes only. Review the diff before committing.")
        return
    if command == "check":
        for c in manifest["components"]:
            print(c["id"], c["version"], "files_sha256", identity(c))
        print("Local inventory matches. Vulnerabilities have not been scanned.")
        return
    if command == "verify":
        value = verify(args.archive, project, manifest, "demo" if args.demo else "candidate")
        print("Verified members against the selected inventory. ZIP SHA-256", value)
        return
    require(not output.exists() and not output.is_symlink(),
            f"{output} already exists, archive previous evidence or choose a new --out")
    require(not output.resolve().is_relative_to((project / "payload").resolve()),
            "output cannot be inside the payload")
    if command == "candidate":
        commit = source(config, manifest)
        approved = os.getenv("KIT_APPROVED_SOURCES_SHA256")
        if approved:
            require(source_map and approved == source_map["sources_sha256"],
                    "expected the approved sources.json digest, check KIT_APPROVED_SOURCES_SHA256")
        elif source_map:
            warn("No approved sources.json digest supplied. Check review references before release.")
    output.mkdir(parents=True)
    private = output / "private"
    if command in ("scan", "candidate"):
        review(project, manifest, policy, private, source_map=source_map)
        require(load_project(project) == (manifest, policy), "inputs changed during scan")
    elif source_map:
        start_evidence(private, source_map)
    if source_map:
        require(digest(config) == source_map["sources_sha256"] and
                digest(config.with_name("policy.json")) == source_map["policy_sha256"],
                "product inputs changed after assembly")
        recorded = private / "source-map.json"
        require(not recorded.is_symlink() and recorded.is_file() and
                recorded.read_bytes() == encode(source_map), "private source map changed")
    if command == "scan":
        print("Live scan passed policy. Human review still required.")
        return
    if command == "candidate":
        require(source(config, manifest) == commit, "source changed during scan")
    else:
        print("DEMO ONLY. No scanner ran. Do not publish.")
    with tempfile.TemporaryDirectory(dir=output) as temp:
        staging = Path(temp) / "bundle"
        path, checksum = build(staging, project, manifest, command)
        if command == "candidate":
            receipt = {"commit": commit, "version": manifest["version"],
                       "created_utc": datetime.now(timezone.utc).isoformat(),
                       "release_sha256": digest(project / "release.json"),
                       "policy_sha256": digest(project / "policy.json"),
                       "reviews_sha256": digest(private / "reviews.json"),
                       "zip_sha256": checksum, "run_id": os.getenv("GITHUB_RUN_ID"),
                       "status": "candidate awaiting human approval"}
            if source_map:
                receipt["source_map_sha256"] = digest(private / "source-map.json")
                receipt["sources_sha256"] = source_map["sources_sha256"]
                receipt["sources_pin_verified"] = bool(approved)
            (private / "receipt.json").write_bytes(encode(receipt))
        staging.rename(output / "bundle")
    print(output / "bundle" / path.name, checksum)


def cli(argv=None):
    args = arguments(argv)
    command = args.command
    output = args.out / command
    if command == "inventory":
        require(not output.resolve().is_relative_to(args.target.resolve()),
                "write inventory outside the scan target")
        discover(args.target, output, args.archive)
        print("Review proposed inventory:", output / "packages.json")
    elif command == "monitor":
        folder = args.sources.parent if args.sources else args.project
        if args.sources:
            require(args.sources.is_file(), "missing sources file")
        policy = read(folder / "policy.json")
        require(policy["block_at"] in SEVERITIES, "invalid monitor threshold")
        scanned = monitor(Path("supported"), output, policy["block_at"])
        if scanned:
            print("Supported releases scanned:", scanned)
        else:
            message = "No supported releases enrolled. No historical releases scanned."
            require(not args.require_enrolled, message)
            warn(message)
    elif command == "fetch-sources":
        require(args.sources, "select a product with --sources")
        fetch_sources(args.sources, args.dest)
        print("Fetched pinned public commits into", args.dest)
    elif command == "export-component":
        require(not args.sources, "export from a single project")
        export_component(args.project, args.component, args.dest)
        print("Review exported files and descriptor in", args.dest)
    elif args.sources:
        require(command != "lock", "change component hashes in the source repository")
        with tempfile.TemporaryDirectory() as folder:
            staging = Path(folder)
            source_map = assemble(args.sources, args.repos, staging)
            process(args, staging, source_map)
    else:
        require(not args.repos, "--repos requires --sources")
        process(args, args.project)


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, KeyError, TypeError, OSError, BadZipFile, subprocess.SubprocessError) as err:
        sys.exit(f"STOP: {err}")
