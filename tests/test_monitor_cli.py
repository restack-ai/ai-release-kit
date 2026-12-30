"""Run the real monitor and dashboard commands with a fake scanner and synthetic reports."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from releasekit.core import digest, encode, read
from test_release import syft

ROOT = Path(__file__).resolve().parents[1]
PURL = "pkg:pypi/kit-linear@1.1"
BOM = {"bomFormat": "CycloneDX", "components": [{"purl": PURL}], "metadata": {"component": {
    "properties": [{"name": "releasekit:mode", "value": "candidate"}]}}}
# A missing report makes the scanner fail. A .changed file makes it edit the SBOM during the scan.
GRYPE = """#!/bin/sh
sbom=${1#sbom:}
report="${0%/*}/reports/${sbom##*/}"
[ ! -e "$report.changed" ] || echo >> "$sbom"
cat "$report" 2>/dev/null
"""
CANNOT_APPROVE = "A dashboard cannot approve a release. VEX never waives a finding."


def match(severity, advisory="TEST-1"):
    return {"vulnerability": {"id": advisory, "severity": severity, "description": "PRIVATE text"},
            "artifact": {"purl": PURL}}


def scan(*matches):
    return encode({"descriptor": {"name": "grype", "version": "fixture"}, "matches": matches})


def approve(draft):
    for item in draft["statements"]:
        item.update(status="not_affected", status_notes="PRIVATE review record",
                    justification="vulnerable_code_not_present")
    return draft | {"author": "Security team"}


@unittest.skipUnless(os.name == "posix", "POSIX executable fixture")
class MonitorCliTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.caller = self.root / "caller"
        self.supported = self.caller / "supported"
        for folder in (self.supported, self.caller / "project", self.root / "reports", self.root / "empty"):
            folder.mkdir(parents=True)
        (self.caller / "project/policy.json").write_bytes(encode({"block_at": "High"}))
        tool = self.root / "grype"
        tool.write_text(GRYPE)
        tool.chmod(0o700)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("KIT_", "GRYPE_", "GITHUB_"))}
        self.env |= {"PYTHONPATH": str(ROOT), "KIT_GRYPE": str(tool)}

    def enroll(self, reports):
        """None simulates a scanner failure."""
        for name, report in reports.items():
            (self.supported / f"{name}.cdx.json").write_bytes(encode(dict(BOM, serialNumber=name)))
            if report is not None:
                (self.root / "reports" / f"{name}.cdx.json").write_bytes(report)
        self.index = {p.name: digest(p) for p in self.supported.glob("*.cdx.json")}
        (self.supported / "index.json").write_bytes(encode(self.index))

    def kit(self, *args, code=0, cwd=None, **env):
        done = subprocess.run([sys.executable, "-P", "-B", "-m", "releasekit", *map(str, args)],
                              cwd=cwd or self.caller, env=self.env | env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60)
        log = done.stdout + done.stderr
        self.assertEqual(done.returncode, code, log)
        for private in (str(self.root), "PRIVATE", "Traceback"):
            self.assertNotIn(private, log)
        return done

    def monitor(self, *options, out="out", **kwargs):
        return self.kit("--project", "project", "--out", out, "monitor", *options, **kwargs)

    def written(self, folder):
        return {p.name for p in folder.iterdir()} - {
            "summary.json", *(name + end for name in self.index for end in (".grype.json", ".review.json"))}

    def outcomes(self, folder):
        return {r["name"].removesuffix(".cdx.json"): (r["result"], r["error"])
                for r in read(folder / "report.json")["releases"]}

    def archive(self, reports, code=0):
        self.enroll(reports)
        self.monitor(code=code)
        evidence = self.root / "evidence"
        shutil.move(self.caller / "out/monitor", evidence)
        return evidence

    def review_file(self, document):
        path = self.root / "review.json"
        path.write_bytes(encode(document))
        return path

    def test_every_release_is_reported_before_monitoring_fails(self):
        self.enroll({"blocking": scan(match("High"), match("High"), match("Low", "TEST-2")), "clean": scan(),
                     "crashed": None, "drifted": scan(), "low": scan(match("Low")), "nested": b"[" * 200_000,
                     "text": scan({"vulnerability": "PRIVATE", "artifact": {"purl": PURL}})})
        (self.supported / "drifted.cdx.json").write_text("{}")
        done = self.monitor(code=1)
        failed = "scan failed, see the private summary.json"
        self.assertEqual(done.stdout.splitlines()[:7], [
            "blocking.cdx.json: blocking findings", "clean.cdx.json: 0 Grype matches",
            f"crashed.cdx.json: {failed}", "drifted.cdx.json: support digest mismatch",
            "low.cdx.json: 1 Grype match", f"nested.cdx.json: {failed}", f"text.cdx.json: {failed}"])
        self.assertIn("1 blocking, 4 incomplete, 1 below the threshold, 1 without findings", done.stdout)
        self.assertIn(CANNOT_APPROVE, done.stdout)
        self.assertIn("The draft omits unchecked releases", done.stdout)
        self.assertNotIn("Supported releases scanned", done.stdout)
        self.assertEqual(done.stderr, "STOP: follow up on 5 supported release(s); "
                                      "incomplete coverage of 4 release(s)\n")

        evidence = self.caller / "out/monitor"
        summary = read(evidence / "summary.json")
        self.assertEqual((summary["block_at"], summary["releases"]), ("High", self.index))
        self.assertEqual(set(summary["failures"]), {f"{name}.cdx.json" for name in (
            "blocking", "crashed", "drifted", "nested", "text")})
        self.assertIn(str(self.root), summary["failures"]["crashed.cdx.json"])
        self.assertEqual(self.written(evidence), {"report.json", "dashboard.html", "draft.openvex.json"})
        unknown = ("error", "monitoring failed, inspect the private summary")
        self.assertEqual(self.outcomes(evidence), {
            "blocking": ("blocking", None), "clean": ("clean", None), "crashed": unknown,
            "drifted": ("error", "support digest mismatch"), "low": ("review", None),
            "nested": unknown, "text": unknown})
        report = read(evidence / "report.json")
        self.assertEqual([(f["id"], f["decision"], f["status"]) for f in report["releases"][0]["findings"]], [
            ("TEST-1", "block", "unreviewed"), ("TEST-1", "block", "unreviewed"),
            ("TEST-2", "review", "unreviewed")])
        self.assertRegex(report["as_of"], r"^[0-9-]{10}T[0-9:]{8}Z$")
        self.assertIn(report["as_of"], (evidence / "dashboard.html").read_text(encoding="utf-8"))

    def test_ordinary_scan_preserves_grype_diagnostics(self):
        (self.root / "syft.json").write_bytes(encode(syft()))
        tool = self.root / "syft"
        tool.write_text('#!/bin/sh\ncat "${0%/*}/syft.json"\n')
        tool.chmod(0o700)
        (self.root / "grype").write_text("#!/bin/sh\necho 'database update failed' >&2\nexit 19\n")
        done = subprocess.run([sys.executable, "-P", "-B", "-m", "releasekit", "--project",
                               ROOT / "examples/linear", "scan"], cwd=self.caller,
                              env=self.env | {"KIT_SYFT": str(tool)}, capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(done.returncode, 1)
        self.assertIn("database update failed", done.stderr)
        self.assertFalse((self.caller / "out/scan/private/runtime.grype.stderr").exists())

    def test_scan_diagnostics_stay_in_private_evidence(self):
        self.enroll({"ok": scan(), "crash": None, "bad": b'{"PRIVATE":1,"PRIVATE":2}'})
        tool = self.root / "grype"
        tool.write_text(GRYPE.replace("cat ", 'echo "PRIVATE scanner diagnostic" >&2\ncat '))
        done = self.monitor(code=1)
        evidence = self.caller / "out/monitor"
        self.assertIn("2 incomplete", done.stdout)
        for name in self.index:
            diagnostic = evidence / (name + ".grype.stderr")
            self.assertEqual(diagnostic.read_text(), "PRIVATE scanner diagnostic\n")
        for name in ("report.json", "dashboard.html"):
            self.assertNotIn("PRIVATE", (evidence / name).read_text())
        failures = read(evidence / "summary.json")["failures"]
        self.assertIn("duplicate JSON key", failures["bad.cdx.json"])
        self.assertIn("crash.cdx.json.grype.stderr", failures["crash.cdx.json"])

    def test_reviewed_vex_passes_but_never_waives(self):
        self.enroll({"clean": scan(), "low": scan(match("Low"))})
        done = self.monitor(out="first")
        self.assertEqual(done.stdout.splitlines()[-1], "Supported releases scanned: 2")
        draft = read(self.caller / "first/monitor/draft.openvex.json")
        path = self.review_file(approve(draft))

        done = self.monitor("--vex", path, out="second")
        self.assertEqual(done.stdout.splitlines()[-1], "Supported releases scanned: 2")
        self.assertEqual(self.written(self.caller / "second/monitor"),
                         {"report.json", "dashboard.html", "reviewed.openvex.json"})
        self.assertEqual(read(self.caller / "second/monitor/reviewed.openvex.json"), read(path))

        product = self.caller / "product"
        product.mkdir()
        (product / "sources.json").write_text("{}")
        (product / "policy.json").write_bytes(encode({"block_at": "Low"}))
        done = self.kit("--sources", "product/sources.json", "monitor", "--vex", path, code=1)
        self.assertEqual(done.stderr, "STOP: follow up on 1 supported release(s)\n")
        finding, = read(self.caller / "out/monitor/report.json")["releases"][1]["findings"]
        self.assertEqual((finding["decision"], finding["status"]), ("block", "not_affected"))

    def test_dashboard_replays_archived_evidence_offline(self):
        evidence = self.archive({"blocking": scan(match("Critical")), "clean": scan()}, code=1)

        def contents():
            return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in evidence.iterdir()}

        before, empty = contents(), self.root / "empty"
        absent = str(self.root / "absent")
        offline = {"cwd": empty, "KIT_GRYPE": absent, "KIT_SOURCES": absent, "KIT_REPOS": absent,
                   "KIT_PROJECT": absent, "KIT_PINS": absent}
        done = self.kit("dashboard", evidence, **offline)
        self.assertIn("1 blocking, 0 incomplete", done.stdout)
        self.assertIn(CANNOT_APPROVE, done.stdout)
        output = empty / "out/dashboard"
        self.assertEqual({p.name for p in output.iterdir()},
                         {"report.json", "dashboard.html", "draft.openvex.json"})
        live, replayed = read(evidence / "report.json"), read(output / "report.json")
        self.assertLessEqual(live.pop("as_of"), replayed.pop("as_of"))
        self.assertEqual(live, replayed)

        saved = (output / "report.json").read_bytes()
        done = self.kit("dashboard", evidence, code=1, **offline)
        self.assertEqual(done.stderr, "STOP: dashboard output already exists, choose a new --out\n")
        self.assertEqual((output / "report.json").read_bytes(), saved)
        self.assertEqual(contents(), before)

    def test_dashboard_fails_on_incomplete_coverage_but_keeps_the_report(self):
        evidence = self.archive({"crashed": None, "low": scan(match("Low"))}, code=1)
        (evidence / "low.cdx.json.review.json").write_text("[]")
        done = self.kit("dashboard", evidence, code=1)
        self.assertEqual(done.stderr, "STOP: incomplete coverage of 2 release(s)\n")
        output = self.caller / "out/dashboard"
        self.assertEqual({p.name for p in output.iterdir()}, {"report.json", "dashboard.html"})
        self.assertEqual(self.outcomes(output)["low"], ("error", "missing or changed review"))

    def test_unusable_vex_fails_both_commands_with_every_reason(self):
        evidence = self.archive({"low": scan(match("Low"), match("Low", "TEST-2"))})
        draft = read(evidence / "draft.openvex.json")
        valid = approve(read(evidence / "draft.openvex.json"))
        old = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
        first, second = valid["statements"]
        stale = dict(first, timestamp=old)
        unmatched = dict(second, vulnerability={"name": "TEST-3"})
        rejected = "VEX file rejected: "
        cases = {
            "unedited draft": (draft, rejected + "author still marks an unreviewed draft", set()),
            "bad field": (valid | {"statements": [first, dict(second, status="PRIVATE")]},
                          rejected + "statements[1]: invalid status", set()),
            "not JSON": (None, rejected + "expected a regular UTF-8 JSON file without duplicate keys", set()),
            "stale and unmatched": (
                valid | {"statements": [stale, unmatched]},
                "stale VEX review of 1 finding(s); 1 VEX statement(s) without a current finding",
                {"draft.openvex.json"}),
        }
        for number, (name, (document, reason, extra)) in enumerate(cases.items()):
            with self.subTest(name):
                path = self.review_file(document)
                if document is None:
                    path.write_text("PRIVATE")
                for command, args in (("monitor", ()), ("dashboard", (evidence,))):
                    out = f"{command}-{number}"
                    done = self.kit("--project", "project", "--out", out, command, *args, f"--vex={path}", code=1)
                    self.assertEqual(done.stderr, f"STOP: {reason}\n")
                    self.assertNotIn("Supported releases scanned", done.stdout)
                    self.assertEqual(self.written(self.caller / out / command),
                                     {"report.json", "dashboard.html"} | extra)

    def test_missing_review_keeps_the_scan_and_explains_the_failure_last(self):
        self.enroll({"low": scan(match("Low"))})
        done = subprocess.run(
            [sys.executable, "-P", "-B", "-m", "releasekit", "--project", "project",
             "monitor", "--vex", "PRIVATE-missing.json"],
            cwd=self.caller, env=self.env | {"PYTHONUNBUFFERED": ""}, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertEqual(done.returncode, 1)
        self.assertNotIn("PRIVATE", done.stdout)
        self.assertEqual(done.stdout.splitlines()[-1],
                         "STOP: VEX file rejected: file is missing, unreadable or not a regular file")
        evidence = self.caller / "out/monitor"
        self.assertEqual(self.written(evidence), {"report.json", "dashboard.html"})
        self.kit("--out", "retry", "dashboard", evidence)

    def test_review_error_survives_closed_stdout(self):
        evidence = self.archive({"low": scan(match("Low"))})
        done = subprocess.run(
            ["bash", "-c", 'exec "$@" >&-', "bash", sys.executable, "-P", "-B", "-m",
             "releasekit", "dashboard", evidence, "--vex", "missing.json"],
            cwd=self.caller, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 1)
        self.assertTrue(done.stderr.startswith("STOP: VEX file rejected:"), done.stderr)
        self.assertNotIn("Traceback", done.stderr)

    def test_review_notes_remain_readable_in_the_next_draft(self):
        evidence = self.archive({"low": scan(match("Low"), match("Low", "TEST-2"))})
        review = approve(read(evidence / "draft.openvex.json"))
        review["statements"].pop()
        review["author"] = "제품 보안팀"
        note = "배포된 파일에서 해당 코드 경로를 확인했습니다."
        review["statements"][0]["status_notes"] = note
        self.kit("dashboard", evidence, "--vex", self.review_file(review))
        output = self.caller / "out/dashboard"
        for name in ("draft.openvex.json", "reviewed.openvex.json", "report.json"):
            self.assertIn(note, (output / name).read_text(encoding="utf-8"), name)
        self.assertEqual(read(output / "reviewed.openvex.json"), review)

    def test_dashboard_destination_and_evidence_checks(self):
        evidence = self.archive({"clean": scan()})
        before = {p.name for p in evidence.iterdir()}
        inside = "STOP: write the dashboard outside the monitor evidence\n"
        self.assertEqual(self.kit("--out", evidence, "dashboard", evidence, code=1).stderr, inside)
        (self.caller / "alias").symlink_to(evidence)
        self.assertEqual(self.kit("--out", "alias/new", "dashboard", evidence, code=1).stderr, inside)
        self.assertEqual({p.name for p in evidence.iterdir()}, before)

        (self.caller / "out/dashboard").symlink_to("absent")
        self.assertIn("already exists", self.kit("dashboard", evidence, code=1).stderr)
        (evidence / "summary.json").write_text('{"PRIVATE": 1}')
        for folder in (evidence, "alias", "absent"):
            done = self.kit("--out", "new", "dashboard", folder, code=1)
            self.assertEqual(done.stderr, "STOP: missing or malformed monitor summary\n")
        self.assertFalse((self.caller / "new").exists())

    def test_resolving_output_never_creates_intermediate_paths_in_evidence(self):
        evidence = self.archive({"clean": scan()})
        destination = evidence / "unused/../../result"
        self.kit("--out", destination, "dashboard", evidence)
        self.assertFalse((evidence / "unused").exists())
        self.assertTrue((self.root / "result/dashboard/dashboard.html").is_file())

    def test_empty_index_cannot_check_a_vex_file(self):
        self.enroll({})
        message = "No supported releases enrolled. No historical releases scanned."
        self.assertEqual(self.monitor().stderr, f"WARNING: {message}\n")
        self.assertEqual(self.monitor("--require-enrolled", code=1).stderr, f"STOP: {message}\n")
        self.assertEqual(self.monitor("--vex", "review.json", code=1).stderr,
                         f"STOP: {message} The VEX file was not checked.\n")
        self.assertFalse((self.caller / "out").exists())

    def test_unsafe_support_index_stops_before_scanning(self):
        self.enroll({"clean": scan()})
        (name, value), = self.index.items()
        index, moved = self.supported / "index.json", self.root / "moved"

        def link(path):
            path.rename(moved)
            path.symlink_to(moved)

        def rename(new):
            (self.supported / name).rename(self.supported / new)
            index.write_bytes(encode({new: value}))

        for reason, change in {
            "linked support folder or index": lambda: link(self.supported),
            "linked support folder or index ": lambda: link(index),
            "invalid SBOM filename": lambda: rename("a\n::error::PRIVATE.cdx.json"),
            "support index mismatch": lambda: index.write_bytes(encode({})),
            f"{name}: expected a lowercase SHA-256 digest": lambda: index.write_bytes(encode({name: value.upper()})),
        }.items():
            with self.subTest(reason):
                shutil.copytree(self.supported, self.root / "saved")
                change()
                self.assertEqual(self.monitor(code=1).stderr, f"STOP: {reason.strip()}\n")
                self.assertFalse((self.caller / "out").exists())
                for path in (self.supported, moved):
                    path.unlink() if path.is_symlink() or path.is_file() else shutil.rmtree(path, True)
                (self.root / "saved").rename(self.supported)

    def test_sbom_changed_during_its_scan_is_not_reviewed(self):
        self.enroll({"changed": scan(match("Low")), "clean": scan()})
        (self.root / "reports/changed.cdx.json.changed").touch()
        done = self.monitor(code=1)
        self.assertIn("changed.cdx.json: support digest mismatch\n", done.stdout)
        evidence = self.caller / "out/monitor"
        self.assertFalse((evidence / "changed.cdx.json.review.json").exists())
        self.assertEqual(self.outcomes(evidence), {
            "changed": ("error", "support digest mismatch"), "clean": ("clean", None)})

    def test_monitor_never_reuses_an_output_folder(self):
        self.enroll({"clean": scan()})
        self.monitor()
        evidence = self.caller / "out/monitor"
        before = {p.name: p.read_bytes() for p in evidence.iterdir()}
        done = self.monitor(out=self.caller / "out", code=1)
        self.assertEqual(done.stderr, "STOP: monitor output already exists, choose a new --out\n")
        self.assertEqual({p.name: p.read_bytes() for p in evidence.iterdir()}, before)


if __name__ == "__main__":
    unittest.main()
