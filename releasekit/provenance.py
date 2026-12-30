"""Bind a candidate to its private receipt and recreate its public SLSA provenance."""
import os
import platform
import re
from datetime import datetime, timezone
from typing import NamedTuple

from . import __version__
from .core import digest, encode, exact, label, read, require, sha
from .sources import COMMIT, REPOSITORY, repository_slug

GITHUB = "https://github.com/"
DOCS = GITHUB + "restack-ai/ai-release-kit/blob/main/docs/provenance.md"
WORKFLOW = "/.github/workflows/reusable-assurance.yml@"
STATUS = "candidate awaiting human approval"
NUMBER = r"[1-9][0-9]{0,19}"
CLAIMS = {"repository": ("GITHUB_REPOSITORY", REPOSITORY),
          "workflow_repository": ("KIT_WORKFLOW_REPOSITORY", REPOSITORY),
          "workflow_sha": ("KIT_WORKFLOW_SHA", COMMIT),
          "run_id": ("GITHUB_RUN_ID", NUMBER),
          "run_attempt": ("GITHUB_RUN_ATTEMPT", NUMBER)}


class Release(NamedTuple):
    """Facts from a trusted checkout and its verified archive. No private record is needed."""
    archive: str
    zip_sha256: str
    version: str
    commit: str
    release_sha256: str
    policy_sha256: str
    source_map: dict | None


class Builder(NamedTuple):
    """The kit repository and commit that ran on GitHub. A local build has None instead."""
    repository: str
    commit: str


def describe(project, manifest, commit, checksum, source_map):
    return Release(f"{manifest['name']}-{manifest['version']}-candidate.zip", checksum,
                   manifest["version"], commit, digest(project / "release.json"),
                   digest(project / "policy.json"), source_map)


def parse_builder(value):
    if value == "local":
        return None
    repository, _, commit = value.partition("@")
    require(re.fullmatch(COMMIT, commit),
            "name the builder as local or OWNER/KIT@ followed by a full lowercase commit SHA")
    return Builder(repository_slug(repository), commit)


def environment():
    """Describe this build. A missing or malformed GitHub claim stays visible as null."""
    claims = {key: os.getenv(name) for key, (name, _) in CLAIMS.items()}
    github = None
    if os.getenv("GITHUB_ACTIONS") == "true" or any(claims.values()):
        github = {key: value if value and re.fullmatch(CLAIMS[key][1], value) else None
                  for key, value in claims.items()}
    return {"kit_version": __version__, "os": platform.system(), "arch": platform.machine(),
            "python": platform.python_version(), "github": github}


def bindings(release, private):
    """List the values that a receipt must repeat for this release and its private records."""
    result = {"commit": release.commit, "version": release.version,
              "release_sha256": release.release_sha256, "policy_sha256": release.policy_sha256,
              "reviews_sha256": digest(private / "reviews.json"),
              "zip_sha256": release.zip_sha256, "status": STATUS}
    if release.source_map:
        result["source_map_sha256"] = digest(private / "source-map.json")
        result["sources_sha256"] = release.source_map["sources_sha256"]
    return result


def make_receipt(release, private, pinned):
    build = environment()
    receipt = {**bindings(release, private), "builder": build,
               "created_utc": datetime.now(timezone.utc).isoformat(),
               "run_id": build["github"] and build["github"]["run_id"]}
    if release.source_map:
        receipt["sources_pin_verified"] = pinned
    return receipt


def check_receipt(release, private, repository, builder):
    """Match the private records to the signer's release and builder. Return the run link."""
    records, fields = ["receipt.json", "reviews.json"], "builder created_utc run_id"
    if release.source_map:
        records.append("source-map.json")
        fields += " sources_pin_verified"
    for name in records:
        path = private / name
        require(path.is_file() and not path.is_symlink(), f"missing or linked private {name}")
    expected = bindings(release, private)
    if release.source_map:
        require(expected["source_map_sha256"] == sha(encode(release.source_map)),
                "private source map differs from the pinned sources")
    receipt = read(private / "receipt.json")
    exact(receipt, " ".join([*expected, fields]), "receipt")
    for key, value in expected.items():
        require(receipt[key] == value, f"receipt {key} does not match this candidate")
    if release.source_map:
        require(isinstance(receipt["sources_pin_verified"], bool), "invalid source pin status")
    build = receipt["builder"]
    exact(build, "kit_version os arch python github", "receipt builder")
    require(build["kit_version"] == __version__, "another kit version built this candidate")
    for field in ("os", "arch", "python"):
        label(build[field], f"receipt builder {field}")
    github = build["github"]
    if builder is None:
        require(github is None, "GitHub Actions metadata found, do not sign this build as local")
        require(receipt["run_id"] is None, "unexpected run ID in a local receipt")
        return None
    require(github is not None, "this candidate was built locally, not by GitHub Actions")
    exact(github, " ".join(CLAIMS), "receipt GitHub build")
    for key, (_, pattern) in CLAIMS.items():
        require(isinstance(github[key], str) and re.fullmatch(pattern, github[key]),
                f"incomplete GitHub Actions metadata for {key}")
    require(receipt["run_id"] == github["run_id"], "receipt and builder run IDs differ")
    require(github["repository"] == repository, "receipt names another product repository")
    require((github["workflow_repository"], github["workflow_sha"]) == builder,
            "receipt names another kit repository or commit")
    return f"{GITHUB}{repository}/actions/runs/{github['run_id']}/attempts/{github['run_attempt']}"


def statement(release, repository, builder, invocation):
    """Own every public claim. Signing emits exactly this value and verification expects it."""
    source = GITHUB + repository
    ref = "refs/tags/" + release.version
    details = {"builder": {"id": DOCS + "#local", "version": {"ai-release-kit": __version__}}}
    if builder is not None:
        run = re.escape(source) + f"/actions/runs/{NUMBER}/attempts/{NUMBER}"
        require(isinstance(invocation, str) and re.fullmatch(run, invocation),
                "expected a GitHub Actions run link for the product repository")
        details["builder"]["id"] = GITHUB + builder.repository + WORKFLOW + builder.commit
        details["metadata"] = {"invocationId": invocation}
    files = {"policy.json": release.policy_sha256}
    components = []
    if release.source_map:
        files["sources.json"] = release.source_map["sources_sha256"]
        components = release.source_map["components"]
    else:
        files["release.json"] = release.release_sha256
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": release.archive, "digest": {"sha256": release.zip_sha256}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": DOCS + "#candidate-v1",
                "externalParameters": {"repository": source, "ref": ref},
                "internalParameters": {"releaseManifest": {"sha256": release.release_sha256}},
                "resolvedDependencies": [
                    {"uri": f"git+{source}@{ref}", "digest": {"gitCommit": release.commit}},
                    *({"name": name, "digest": {"sha256": value}} for name, value in files.items()),
                    *({"name": "component:" + item["id"], "digest": {"gitCommit": item["commit"]}}
                      for item in components)]},
            "runDetails": details}}


def check_statement(authenticated, release, repository, builder):
    """Require exactly the expected claims. Only the run link comes from the signer."""
    try:
        invocation = authenticated["predicate"]["runDetails"]["metadata"]["invocationId"]
    except (KeyError, TypeError):
        invocation = None
    require(authenticated == statement(release, repository, builder, invocation),
            "signed provenance does not match this checkout, repository, builder and kit version")
    return invocation
