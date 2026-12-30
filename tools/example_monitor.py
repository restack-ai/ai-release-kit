"""Create fictional monitor evidence and a partial review for an offline dashboard."""
import argparse
import shlex
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from releasekit.core import encode, require, sha
from releasekit.scanners import BLOCKED, findings
from releasekit.triage import read_snapshot
from releasekit.vex import NIH, assess, utc

THRESHOLD = "High"
ADVISORIES = {  # advisory: (package, severity, fix versions)
    "DEMO-2026-001": ("pkg:pypi/demo-tokenizer@1.4.0", "Critical", ["1.4.2"]),
    "DEMO-2026-002": ("pkg:pypi/demo-tensor-io@0.9.1", "High", ["0.9.3", "1.0.1"]),
    "DEMO-2026-003": ("pkg:npm/demo-chat-widget@5.2.0", "Medium", ["5.2.1"]),
    "DEMO-2026-004": ("pkg:pypi/demo-audio-codec@2.3.0", "High", ["2.3.4"]),
    "DEMO-2026-005": ("pkg:pypi/demo-http@3.1.0", "Low", ["3.1.1"]),
    "DEMO-2026-006": ("pkg:pypi/demo-voice-filter@0.4.0", "Unknown", []),
    "DEMO-2026-007": ("pkg:pypi/demo-index@7.0.0", "Negligible", ["7.0.1"]),
}
RELEASES = {  # release: {advisory: (review age in days, claim) or None if unreviewed}
    "fernwick-chat-2.0": {
        "DEMO-2026-001": (6, {
            "status": "affected",
            "status_notes": "A long prompt crashes the tokenizer. Reproduced in staging, DEMO-REVIEW-01.",
            "action_statement": "Upgrade demo-tokenizer to 1.4.2 or move to fernwick-chat 2.1."}),
        "DEMO-2026-002": (20, {
            "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
            "status_notes": "Traced the model loader with the runtime owners, DEMO-REVIEW-02.",
            "impact_statement": "The server loads safetensors only and never calls the legacy reader."}),
        "DEMO-2026-003": (6, {
            "status": "affected",
            "status_notes": "The widget renders unescaped link titles, DEMO-REVIEW-03.",
            "action_statement": "Upgrade demo-chat-widget to 5.2.1. Until then, disable link previews."}),
        "DEMO-2026-005": None,
    },
    "fernwick-chat-2.1": {
        "DEMO-2026-001": (5, {
            "status": "fixed",
            "status_notes": "The 1.4.2 patch is backported to this build. The package version is "
                            "unchanged, so the scanner still reports it. DEMO-REVIEW-04."}),
        "DEMO-2026-002": (20, {
            "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
            "status_notes": "Same model loader as 2.0, checked again for this build, DEMO-REVIEW-05."}),
        "DEMO-2026-005": None,
    },
    "pebblecast-speech-1.4": {
        "DEMO-2026-001": None,
        "DEMO-2026-004": (2, {
            "status": "affected",
            "status_notes": "Uploaded audio reaches the vulnerable decoder, DEMO-REVIEW-06.",
            "action_statement": "Upgrade demo-audio-codec to 2.3.4 and rebuild the release."}),
        "DEMO-2026-006": (1, {
            "status": "under_investigation",
            "status_notes": "No severity or fix is published. Asked the maintainers, DEMO-REVIEW-07."}),
    },
    "quillmoor-search-3.2": {
        "DEMO-2026-003": (12, {
            "status": "not_affected", "justification": "inline_mitigations_already_exist",
            "status_notes": "The search page escapes titles before rendering, DEMO-REVIEW-08."}),
        "DEMO-2026-005": None,
        "DEMO-2026-007": None,
    },
    "tidewren-vision-0.9": {},
}


def scan_report(name, advisories, now):
    matches = []
    for advisory in advisories:
        purl, severity, fixes = ADVISORIES[advisory]
        matches.append({"vulnerability": {"id": advisory, "severity": severity,
                                          "fix": {"versions": fixes}},
                        "artifact": {"purl": purl}})
    return {"matches": matches, "source": {"target": name},
            "descriptor": {"name": "grype", "version": "demo",
                           "timestamp": utc(now - timedelta(hours=3)),
                           "db": {"status": {"built": utc(now - timedelta(hours=9))}}}}


def create(dest):
    if ".." in dest.parts:
        dest = dest.parent.resolve() / dest.name
    require(not dest.resolve().is_relative_to(ROOT / "supported"),
            "choose a directory outside supported")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    dest.mkdir(parents=True, exist_ok=False)
    evidence, review = dest / "evidence", dest / "review.openvex.json"
    evidence.mkdir()
    enrolled, failures, claims = {}, {}, {}
    for release, decisions in RELEASES.items():
        name = release + ".cdx.json"
        enrolled[name] = sha(f"fictional SBOM {name}".encode())
        report = scan_report(name, decisions, now)
        rows = findings(report, THRESHOLD)
        (evidence / (name + ".grype.json")).write_bytes(encode(report))
        (evidence / (name + ".review.json")).write_bytes(encode(rows))
        if any(row["decision"] == "block" for row in rows):
            failures[name] = BLOCKED
        for advisory, decision in decisions.items():
            claims[NIH + enrolled[name], advisory] = decision
    (evidence / "summary.json").write_bytes(encode({
        "block_at": THRESHOLD, "releases": enrolled, "failures": failures}))

    _, doc, _ = assess(read_snapshot(evidence)[1], None, now)
    statements = []
    for item in doc["statements"]:
        decision = claims[item["products"][0]["@id"], item["vulnerability"]["name"]]
        if decision:
            days, claim = decision
            statements.append({**item, **claim, "timestamp": utc(now - timedelta(days=days))})
    doc.update(author="Fictional demo reviewer", statements=statements)
    review.write_bytes(encode(doc))

    print("DEMO ONLY. Fictional products, packages, advisories and reviews. Nothing was scanned.")
    print("\nFrom the kit root, run this offline command in a POSIX shell.")
    print(shlex.join(["python3", "-m", "releasekit", "--out", str(dest), "dashboard",
                      str(evidence), "--vex", str(review)]))
    print("\nThen open", dest / "dashboard" / "dashboard.html")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path, help="new directory for the evidence and review")
    try:
        create(parser.parse_args().dest)
    except (OSError, ValueError) as exc:
        sys.exit(f"STOP: {exc}")
