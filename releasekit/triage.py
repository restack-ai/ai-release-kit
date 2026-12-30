"""Replay one trusted monitor folder. Its contents still need validation."""
import re
from contextlib import contextmanager

from .core import DIGEST, SEVERITIES, GateError, exact, label, read, require
from .scanners import check_sbom_name, findings, validate_report
from .vex import check_key, moment, utc

BLOCKED = "blocking findings"
# Other recorded failures can quote local paths or scanner arguments.
SAFE_FAILURES = {"support digest mismatch", "expected a candidate SBOM"}
MALFORMED = (OSError, ValueError, LookupError, TypeError, AttributeError, OverflowError,
             RecursionError)


@contextmanager
def _reason(text):
    try:
        yield
    except MALFORMED:
        raise GateError(text) from None


def _load(path):
    require(path.is_file() and not path.is_symlink(), "missing or linked evidence")
    return read(path)


def _optional(obj, key, kind):
    value = obj.get(key)
    require(value is None or isinstance(value, kind), "malformed optional field")
    return kind() if value is None else value


def _time(value):
    return None if value is None else utc(moment(value).replace(microsecond=0))


def _fix_versions(match):
    versions = _optional(_optional(match["vulnerability"], "fix", dict), "versions", list)
    for version in versions:
        label(version, "fix version")
    return versions


def _observe(evidence, name, threshold, failure):
    require(failure in (None, BLOCKED), failure if failure in SAFE_FAILURES else
            "monitoring failed, inspect the private summary")
    with _reason("missing or invalid Grype report"):
        report = _load(evidence / (name + ".grype.json"))
        validate_report("grype", [], report)
        rows = findings(report, threshold)
    with _reason("Grype report names another SBOM"):
        if "source" in report:
            require(re.split(r"[/\\]", report["source"]["target"])[-1] == name, "swapped report")
    with _reason("missing or changed review"):
        require(_load(evidence / (name + ".review.json")) == rows, "changed review")
    blocked = any(row["decision"] == "block" for row in rows)
    require(blocked == (failure == BLOCKED), "recorded outcome does not match the findings")
    with _reason("invalid finding identity in Grype report"):
        for row in rows:
            check_key(row["id"], row["purl"])
    with _reason("malformed Grype report details"):
        scanner = report["descriptor"]
        status = _optional(_optional(scanner, "db", dict), "status", dict)
        return {"result": "blocking" if blocked else "review" if rows else "clean",
                "scanned_at": _time(scanner.get("timestamp")), "db_built": _time(status.get("built")),
                "grype": scanner["version"],
                "findings": [{"id": row["id"], "purl": row["purl"], "severity": row["severity"],
                              "decision": row["decision"], "fix_versions": _fix_versions(match)}
                             for row, match in zip(rows, report["matches"])]}


def read_snapshot(evidence):
    """Return the threshold and every enrolled release, including unusable ones."""
    with _reason("missing or malformed monitor summary"):
        require(evidence.is_dir() and not evidence.is_symlink(), "expected a monitor folder")
        summary = _load(evidence / "summary.json")
        exact(summary, "block_at releases failures", "summary")
        threshold, enrolled, failures = summary["block_at"], summary["releases"], summary["failures"]
        require(threshold in SEVERITIES, "invalid severity threshold")
        require(isinstance(enrolled, dict) and enrolled, "no enrolled releases")
        for name, digest in enrolled.items():
            check_sbom_name(name)
            require(re.fullmatch(DIGEST, digest), "invalid SBOM digest")
        require(isinstance(failures, dict) and failures.keys() <= enrolled.keys() and
                all(isinstance(text, str) and text.strip() for text in failures.values()),
                "invalid failures")
    releases = []
    for name, digest in sorted(enrolled.items()):
        release = {"name": name, "sbom_sha256": digest, "result": "error", "error": None,
                   "scanned_at": None, "db_built": None, "grype": None, "findings": []}
        try:
            release.update(_observe(evidence, name, threshold, failures.get(name)))
        except GateError as err:
            release["error"] = str(err)
        releases.append(release)
    return threshold, releases
