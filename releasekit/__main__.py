"""Run single-project and pinned multi-repository releases through the same gate."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from zipfile import BadZipFile

from . import provenance
from .bundle import build, verify
from .core import (SEVERITIES, digest, encode, exception_expiry, identity, load_project,
                   read, require, start_evidence)
from .pins import pin_id
from .scanners import check_pin, check_review_evidence, discover, monitor, review
from .sources import assemble, export_component, fetch_sources, repository_slug

SECRETS = {"COSIGN_PASSWORD", "HF_TOKEN", "MLFLOW_TRACKING_TOKEN"}


def git(directory, *args):
    # Git can start configured helpers, so keep the kit's secrets out of its environment.
    env = {key: value for key, value in os.environ.items() if key not in SECRETS}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return subprocess.check_output(["git", "-C", str(directory), *args], env=env, text=True).strip()


def warn(message):
    prefix = "::warning::" if os.getenv("GITHUB_ACTIONS") == "true" else "WARNING: "
    print(prefix + message, file=sys.stderr)


def source(config, manifest, *, verify_only=False):
    """Verify the product checkout and its committed policy and input manifest."""
    require(not config.is_symlink(), "linked product manifest")
    config = config.absolute()
    root = Path(git(config.parent, "rev-parse", "--show-toplevel")).resolve()
    version = manifest["version"]
    commit = git(root, "rev-parse", "HEAD")
    require(git(root, "rev-parse", "--verify", f"refs/tags/{version}^{{commit}}") == commit,
            "version tag does not resolve to HEAD")
    if not verify_only and os.getenv("GITHUB_ACTIONS") == "true":
        require(root == Path.cwd().resolve() and os.getenv("GITHUB_REF") == "refs/tags/" + version
                and os.getenv("GITHUB_SHA") == commit, "CI tag or commit mismatch")
    require(not git(root, "status", "--porcelain", "--untracked-files=all"), "dirty working tree")
    for path in (config, config.with_name("policy.json")):
        relative = path.resolve().relative_to(root)
        require(not path.is_symlink() and
                git(root, "rev-parse", "HEAD:" + relative.as_posix()) ==
                git(root, "hash-object", "--no-filters", str(path)), f"uncommitted {path.name}")
    return commit


def pinned_inputs(config, source_map):
    require(digest(config) == source_map["sources_sha256"] and
            digest(config.with_name("policy.json")) == source_map["policy_sha256"],
            "product inputs changed after assembly")


def private_pins(command, project, manifest, store):
    """Return the exact registry pins that a review must retain, by evidence file name."""
    pinned = [c for c in manifest["components"] if pin_id(c)]
    if not pinned or command not in ("check", "scan", "candidate"):
        return {}
    if store is None:
        require(command != "candidate", "supply --pins or KIT_PINS with the private registry pins")
        warn("Private registry pins were not checked. Supply --pins or KIT_PINS.")
        return {}
    return {f"{c['id']}.pin.json": check_pin(store / "pins" / f"{pin_id(c)}.json", c, project, store)
            for c in pinned}


def unchanged(path, data, name):
    require(not path.is_symlink() and path.is_file() and path.read_bytes() == data,
            f"private {name} changed")


def check_plan_pin(source_map):
    approved = os.getenv("KIT_APPROVED_SOURCES_SHA256")
    if approved:
        require(source_map and approved == source_map["sources_sha256"],
                "expected the approved sources.json digest, check KIT_APPROVED_SOURCES_SHA256")
    return bool(approved)


def attestation(args, config, project, loaded, source_map):
    from . import cosign
    manifest, _ = loaded
    verify_only = args.command == "verify-attestation"
    if not check_plan_pin(source_map) and source_map and not verify_only:
        warn("No approved sources.json digest supplied. Check review references before signing.")
    repository, builder = repository_slug(args.repository), provenance.parse_builder(args.builder)
    archive = args.archive
    bundle = args.bundle or archive.with_name(archive.name + ".sigstore.json")

    def inspect():
        commit = source(config, manifest, verify_only=verify_only)
        require(load_project(project, verify_only=verify_only, pins=args.pins) == loaded,
                "inputs changed after loading")
        if source_map:
            pinned_inputs(config, source_map)
        checksum = verify(archive, project, manifest, "candidate", args.pins)
        release = provenance.describe(project, manifest, commit, checksum, source_map)
        require(archive.name == release.archive, f"expected an archive named {release.archive}")
        return release

    if verify_only:
        authenticated = cosign.verify(archive, bundle.read_bytes(), args.public_key)
        release = inspect()
        run = provenance.check_statement(authenticated, release, repository, builder)
        print("Verified signed provenance. ZIP SHA-256", release.zip_sha256)
        if run:
            print("Signer recorded", run)
        return
    require(bundle.parent.is_dir(), "missing directory for the bundle")
    require(not bundle.exists() and not bundle.is_symlink(), f"{bundle} already exists")
    release = inspect()
    run = provenance.check_receipt(release, args.evidence, repository, builder)
    check_review_evidence(project, manifest, args.evidence, args.pins)
    statement = provenance.statement(release, repository, builder, run)
    signed = cosign.sign(archive, statement, args.key, args.public_key)
    require(inspect() == release, "release changed while signing")
    with tempfile.TemporaryDirectory(dir=bundle.parent) as temp:
        staged = Path(temp) / "bundle"
        staged.write_bytes(signed)
        os.link(staged, bundle)
    print("Signed provenance. Human approval still required. ZIP SHA-256", release.zip_sha256)
    print("Claimed source", provenance.GITHUB + repository, release.version, release.commit)
    print(bundle)


def arguments(argv):
    parser = argparse.ArgumentParser(prog="python -m releasekit")
    parser.add_argument("--project", type=Path, default=os.getenv("KIT_PROJECT") or "examples/linear")
    parser.add_argument("--sources", type=Path, default=os.getenv("KIT_SOURCES") or None,
                        help="product sources.json for multi-repository mode")
    parser.add_argument("--repos", type=Path, default=os.getenv("KIT_REPOS") or None,
                        help="directory of pinned component clones")
    parser.add_argument("--pins", type=Path, default=os.getenv("KIT_PINS") or None,
                        help="private store of registry pins and model bytes")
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
    for name, description in (
            ("attest", "sign the provenance of a verified candidate with an offline key"),
            ("verify-attestation", "check signed provenance against the trusted checkout")):
        signed = sub.add_parser(name, help=description)
        signed.add_argument("archive", type=Path)
        signed.add_argument("--repository", required=True, metavar="OWNER/PRODUCT")
        signed.add_argument("--builder", required=True, metavar="local|OWNER/KIT@COMMIT")
        signed.add_argument("--public-key", type=Path, required=True)
        signed.add_argument("--bundle", type=Path, help="defaults to ARCHIVE.sigstore.json")
        if name == "attest":
            signed.add_argument("--key", type=Path, required=True)
            signed.add_argument("--evidence", type=Path, required=True,
                                help="private directory of the candidate")
    return parser.parse_args(argv)


def process(args, project, source_map=None):
    command = args.command
    output = args.out / command
    config = args.sources or project / "release.json"
    verify_only = command in ("verify", "verify-attestation")
    manifest, policy = load_project(project, refresh=command == "lock", verify_only=verify_only,
                                    pins=args.pins)
    if verify_only and policy["exceptions"]:
        today, expired = exception_expiry(policy)
        if expired:
            noun = "exception" if expired == 1 else "exceptions"
            warn(f"{expired} expired policy {noun} as of {today} UTC. Review before reuse.")
    pin_files = private_pins(command, project, manifest, args.pins)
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
        value = verify(args.archive, project, manifest, "demo" if args.demo else "candidate", args.pins)
        print("Verified members against the selected inventory. ZIP SHA-256", value)
        return
    if command in ("attest", "verify-attestation"):
        attestation(args, config, project, (manifest, policy), source_map)
        return
    require(not output.exists() and not output.is_symlink(),
            f"{output} already exists, archive previous evidence or choose a new --out")
    require(not output.resolve().is_relative_to((project / "payload").resolve()),
            "output cannot be inside the payload")
    if command == "candidate":
        commit = source(config, manifest)
        approved = check_plan_pin(source_map)
        if source_map and not approved:
            warn("No approved sources.json digest supplied. Check review references before release.")
    output.mkdir(parents=True)
    private = output / "private"
    if command in ("scan", "candidate"):
        review(project, manifest, policy, private, source_map=source_map, pin_files=pin_files)
        require(load_project(project, pins=args.pins) == (manifest, policy), "inputs changed during scan")
    elif source_map:
        start_evidence(private, source_map)
    if source_map:
        pinned_inputs(config, source_map)
        unchanged(private / "source-map.json", encode(source_map), "source map")
    for name, data in pin_files.items():
        unchanged(private / name, data, name)
    if command == "scan":
        print("Live scan passed policy. Human review still required.")
        return
    if command == "candidate":
        require(source(config, manifest) == commit, "source changed during scan")
    else:
        print("DEMO ONLY. No scanner ran. Do not publish.")
    with tempfile.TemporaryDirectory(dir=output) as temp:
        staging = Path(temp) / "bundle"
        path, checksum = build(staging, project, manifest, command, args.pins)
        if command == "candidate":
            release = provenance.describe(project, manifest, commit, checksum, source_map)
            receipt = provenance.make_receipt(release, private, approved)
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
        omitted = export_component(args.project, args.component, args.dest, args.pins)
        print("Review exported files and descriptor in", args.dest)
        if omitted:
            print("Registry weights stay out of the export:", omitted.name)
    elif args.sources:
        require(command != "lock", "change component hashes in the source repository")
        with tempfile.TemporaryDirectory() as folder:
            staging = Path(folder)
            source_map = assemble(args.sources, args.repos, staging, args.pins)
            process(args, staging, source_map)
    else:
        require(not args.repos, "--repos requires --sources")
        process(args, args.project)


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, BadZipFile, zlib.error,
            subprocess.SubprocessError) as err:
        sys.exit(f"STOP: {err}")
