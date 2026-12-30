import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from releasekit.core import GateError, digest, encode, read
from releasekit.scanners import check_sbom_name, monitor
from releasekit.triage import read_snapshot

PURL = "pkg:pypi/kit-linear@1.1"
BLOCKING, CLEAN, CRASHED, DRIFTED, LOW = (
    name + ".cdx.json" for name in ("blocking", "clean", "crashed", "drifted", "low risk"))


def match(severity, versions=("1.2.0",), advisory="GHSA-demo-test-0001"):
    return {"vulnerability": {"id": advisory, "severity": severity, "description": "PRIVATE text",
                              "fix": {"versions": list(versions), "state": "fixed"}},
            "relatedVulnerabilities": [{"id": "CVE-2026-0001", "severity": "Critical"}],
            "artifact": {"purl": PURL}}


MATCHES = {BLOCKING: [match("High"), match("High"), match("Low", [], "GHSA-demo-test-0002")],
           LOW: [match("Low")], CLEAN: []}


BAD_NAMES = ("../clean.cdx.json", "/clean.cdx.json", "a/../clean.cdx.json", "..\\clean.cdx.json",
             "C:clean.cdx.json", "summary.json", "clean.cdx.json.grype.json", ".cdx.json",
             " .cdx.json", "", "clean.cdx.json\n", "a\x00.cdx.json", "a\x1b[2J.cdx.json",
             "a\u202e.cdx.json", "a\ud800.cdx.json")


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        folder = self.root / "supported"
        folder.mkdir()
        bom = {"bomFormat": "CycloneDX", "components": [{"purl": PURL}], "metadata": {"component": {
            "properties": [{"name": "releasekit:mode", "value": "candidate"}]}}}
        for name in (BLOCKING, CLEAN, CRASHED, DRIFTED, LOW):
            (folder / name).write_bytes(encode(dict(bom, serialNumber=name)))
        self.index = {p.name: digest(p) for p in folder.glob("*.cdx.json")}
        (folder / "index.json").write_bytes(encode(self.index))
        (folder / DRIFTED).write_text("{}")
        self.evidence = self.root / "monitor"
        with patch("subprocess.run", side_effect=self.scan), redirect_stdout(io.StringIO()), \
             self.assertRaises(GateError):
            monitor(folder, self.evidence, "High")

    def scan(self, argv, *, stdout, **kwargs):
        target = argv[1].removeprefix("sbom:")
        name = Path(target).name
        if name == CRASHED:
            raise subprocess.CalledProcessError(1, argv)
        stdout.write(encode({
            "matches": MATCHES[name], "source": {"type": "sbom-file", "target": target},
            "descriptor": {"name": "grype", "version": "0.124.0",
                           "timestamp": "2026-12-20T10:20:15.79773172+09:00",
                           "configuration": {"only-fixed": False, "exclude": []},
                           "db": {"status": {"built": "2026-12-19T21:50:00Z",
                                             "path": str(self.root / "vulnerability.db")}}}}))

    def edit(self, filename, change):
        path = self.evidence / filename
        data = read(path)
        change(data)
        path.write_bytes(encode(data))

    def edit_report(self, change, name=BLOCKING):
        self.edit(name + ".grype.json", change)

    def releases(self):
        _, releases = read_snapshot(self.evidence)
        text = json.dumps(releases)
        self.assertNotIn(str(self.root), text)
        self.assertNotIn("PRIVATE", text)
        return {release["name"]: release for release in releases}

    def assert_only_failure(self, name, reason, before):
        after = self.releases()
        self.assertEqual(after.pop(name), {
            "name": name, "sbom_sha256": self.index[name], "result": "error", "error": reason,
            "scanned_at": None, "db_built": None, "grype": None, "findings": []})
        before = dict(before)
        del before[name]
        self.assertEqual(after, before)

    def test_replays_every_enrolled_release(self):
        before = {p.name: p.read_bytes() for p in self.evidence.iterdir()}
        threshold, releases = read_snapshot(self.evidence)
        self.assertEqual(threshold, "High")
        self.assertEqual([(r["name"], r["result"], r["error"]) for r in releases], [
            (BLOCKING, "blocking", None), (CLEAN, "clean", None),
            (CRASHED, "error", "monitoring failed, inspect the private summary"),
            (DRIFTED, "error", "support digest mismatch"), (LOW, "review", None)])
        hit = {"id": "GHSA-demo-test-0001", "purl": PURL, "severity": "High",
               "decision": "block", "fix_versions": ["1.2.0"]}
        self.assertEqual(releases[0], {
            "name": BLOCKING, "sbom_sha256": self.index[BLOCKING], "result": "blocking",
            "error": None, "scanned_at": "2026-12-20T01:20:15Z", "db_built": "2026-12-19T21:50:00Z",
            "grype": "0.124.0", "findings": [hit, hit, {
                "id": "GHSA-demo-test-0002", "purl": PURL, "severity": "Low",
                "decision": "review", "fix_versions": []}]})
        self.assertIn(str(self.root), (self.evidence / "summary.json").read_text())
        self.releases()
        self.assertEqual({p.name: p.read_bytes() for p in self.evidence.iterdir()}, before)

    def test_scanner_details_are_optional(self):
        def strip(report):
            for key in ("timestamp", "db", "configuration"):
                del report["descriptor"][key]
            del report["source"]
            report["matches"][0]["vulnerability"]["fix"] = None
            del report["matches"][1]["vulnerability"]["fix"]
            report["matches"][2]["vulnerability"]["fix"]["versions"] = None

        self.edit_report(strip)
        release = self.releases()[BLOCKING]
        self.assertEqual(release["result"], "blocking")
        self.assertEqual((release["scanned_at"], release["db_built"]), (None, None))
        self.assertEqual([f["fix_versions"] for f in release["findings"]], [[], [], []])

    def test_missing_truncated_or_linked_files_fail_one_release(self):
        before = self.releases()
        outside = self.root / "outside.json"
        for suffix, reason in ((".grype.json", "missing or invalid Grype report"),
                               (".review.json", "missing or changed review")):
            path = self.evidence / (BLOCKING + suffix)
            data = path.read_bytes()
            for damaged in (data[:-20], b"", b"\xff", b"[" * 200_000, b'{"x": 1, "x": 1}', b"[]"):
                with self.subTest(suffix=suffix, damaged=damaged[:20]):
                    path.write_bytes(damaged)
                    self.assert_only_failure(BLOCKING, reason, before)
            path.unlink()
            with self.subTest(suffix=suffix, damaged="missing"):
                self.assert_only_failure(BLOCKING, reason, before)
            outside.write_bytes(data)
            path.symlink_to(outside)
            with self.subTest(suffix=suffix, damaged="link"):
                self.assert_only_failure(BLOCKING, reason, before)
            path.unlink()
            path.write_bytes(data)
        self.assertEqual(self.releases(), before)

    def test_swapped_reports(self):
        before = self.releases()
        for suffix in (".grype.json", ".review.json"):
            shutil.copyfile(self.evidence / (LOW + suffix), self.evidence / (CLEAN + suffix))
        self.assert_only_failure(CLEAN, "Grype report names another SBOM", before)

    def test_dropped_match_or_changed_review(self):
        before = self.releases()
        path = self.evidence / (BLOCKING + ".review.json")
        review = path.read_bytes()
        for change in (lambda rows: rows.pop(), lambda rows: rows.reverse(),
                       lambda rows: rows[0].update(decision="review"),
                       lambda rows: rows[0].update(exception="RISK-1"),
                       lambda rows: rows[0].update(note="PRIVATE")):
            self.edit(path.name, change)
            self.assert_only_failure(BLOCKING, "missing or changed review", before)
            path.write_bytes(review)
        self.edit_report(lambda report: report["matches"].pop())
        self.assert_only_failure(BLOCKING, "missing or changed review", before)

    def test_unusable_scanner_settings(self):
        before = self.releases()
        path = self.evidence / (BLOCKING + ".grype.json")
        original = path.read_bytes()
        for change in (lambda r: r["descriptor"].update(name="syft"),
                       lambda r: r["descriptor"].update(version=""),
                       lambda r: r["descriptor"].update(configuration=[]),
                       lambda r: r["descriptor"]["configuration"].update({"only-fixed": True}),
                       lambda r: r["descriptor"]["configuration"].update(exclude=["**"]),
                       lambda r: r.update(ignoredMatches=[{}]),
                       lambda r: r.update(matches=None),
                       lambda r: r.update(matches=[{"vulnerability": []}]),
                       lambda r: r.update(descriptor=None)):
            self.edit_report(change)
            self.assert_only_failure(BLOCKING, "missing or invalid Grype report", before)
            path.write_bytes(original)

    def test_malformed_details(self):
        before = self.releases()
        path = self.evidence / (BLOCKING + ".grype.json")
        original = path.read_bytes()

        def time(value):
            return lambda r: r["descriptor"].update(timestamp=value)

        def fix(value):
            return lambda r: r["matches"][0]["vulnerability"].update(fix=value)

        for change in (time(1), time("yesterday"), time("2026-12-20"), time("2026-12-20T01:20:15"),
                       time("2026-13-20T01:20:15Z"), time("0001-01-01T00:00:00+09:00"),
                       time("2026-12-20T01:20:15+24:00"), time("2026-12-20T01:20:15+09:60"),
                       time("2026-12-20T01:20:15+0900"), time(""), time(False),
                       lambda r: r["descriptor"].update(db="PRIVATE"),
                       lambda r: r["descriptor"].update(db={"status": []}),
                       lambda r: r["descriptor"]["db"]["status"].update(built=0),
                       fix("1.2"), fix(False), fix([]), *(fix({"versions": value}) for value in (
                           "1.2", "", False, 0, {}, [1], [None], [""], ["1.2\n"]))):
            self.edit_report(change)
            self.assert_only_failure(BLOCKING, "malformed Grype report details", before)
            path.write_bytes(original)
        for target in (None, 1, ""):
            self.edit_report(lambda r: r["source"].update(target=target))
            self.assert_only_failure(BLOCKING, "Grype report names another SBOM", before)
            path.write_bytes(original)

    def test_unversioned_package(self):
        before = self.releases()
        for purl in ("", "pkg:pypi/kit-linear"):
            self.edit_report(lambda r: r["matches"][0]["artifact"].update(purl=purl))
            self.edit(BLOCKING + ".review.json", lambda rows: rows[0].update(purl=purl))
            self.assert_only_failure(BLOCKING, "invalid finding identity in Grype report", before)

    def test_wildcard_advisory_is_not_a_finding_identity(self):
        before = self.releases()
        self.edit_report(lambda r: r["matches"][0]["vulnerability"].update(id="GHSA-*"))
        self.edit(BLOCKING + ".review.json", lambda rows: rows[0].update(id="GHSA-*"))
        self.assert_only_failure(BLOCKING, "invalid finding identity in Grype report", before)

    def test_outcome_must_match_the_findings(self):
        before = self.releases()
        summary = (self.evidence / "summary.json").read_bytes()
        reason = "recorded outcome does not match the findings"
        self.edit("summary.json", lambda s: s["failures"].pop(BLOCKING))
        self.assert_only_failure(BLOCKING, reason, before)
        (self.evidence / "summary.json").write_bytes(summary)
        self.edit("summary.json", lambda s: s["failures"].update({LOW: "blocking findings"}))
        self.assert_only_failure(LOW, reason, before)

    def test_changed_threshold_invalidates_reviews(self):
        self.edit("summary.json", lambda s: s.update(block_at="Low"))
        releases = self.releases()
        self.assertEqual({releases[name]["error"] for name in (BLOCKING, LOW)},
                         {"missing or changed review"})
        self.assertEqual(releases[CLEAN]["result"], "clean")

    def assert_rejected(self, evidence=None):
        with self.assertRaises(GateError) as caught:
            read_snapshot(evidence or self.evidence)
        self.assertEqual(str(caught.exception), "missing or malformed monitor summary")

    def test_malformed_summary(self):
        path = self.evidence / "summary.json"
        original = path.read_bytes()

        def releases(value):
            return lambda s: s.update(releases=value, failures={})

        hex_digest = self.index[CLEAN]
        changes = [lambda s: s.pop("failures"), lambda s: s.update(note="PRIVATE"),
                   lambda s: s.update(block_at="high"), lambda s: s.update(block_at=["High"]),
                   releases({}), releases([CLEAN]), lambda s: s.update(failures=[]),
                   lambda s: s.update(failures={"other.cdx.json": "blocking findings"})]
        changes += [lambda s, text=text: s["failures"].update({CLEAN: text})
                    for text in ("", " ", None, 1)]
        changes += [releases({CLEAN: value})
                    for value in (None, 1, "", hex_digest.upper(), hex_digest[:-1], hex_digest + "\n")]
        changes += [releases({name: hex_digest}) for name in BAD_NAMES]
        for number, change in enumerate(changes):
            with self.subTest(change=number):
                self.edit("summary.json", change)
                self.assert_rejected()
                path.write_bytes(original)
        for damaged in (b"", original[:-9], b"[]", b"\xff", b"[" * 200_000,
                        original.replace(b'"block_at"', b'"block_at": "Low", "block_at"')):
            with self.subTest(damaged=damaged[:20]):
                path.write_bytes(damaged)
                self.assert_rejected()

    def test_flat_sbom_names(self):
        for name in ("atlas v2.0 (LTS).cdx.json", "제품-v1.cdx.json", "v1..2.cdx.json"):
            check_sbom_name(name)
        for name in (*BAD_NAMES, None, 1):
            with self.subTest(name=ascii(name)), self.assertRaises(GateError) as caught:
                check_sbom_name(name)
            self.assertEqual(str(caught.exception), "invalid SBOM filename")

    def test_missing_or_linked_evidence_folder(self):
        self.assert_rejected(self.root / "absent")
        linked = self.root / "linked"
        linked.symlink_to(self.evidence, target_is_directory=True)
        self.assert_rejected(linked)
        path = self.evidence / "summary.json"
        path.rename(self.root / "summary.json")
        self.assert_rejected()
        path.symlink_to(self.root / "summary.json")
        self.assert_rejected()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes unavailable")
    def test_named_pipe_does_not_block(self):
        before = self.releases()
        path = self.evidence / (CLEAN + ".grype.json")
        path.unlink()
        os.mkfifo(path)
        self.assert_only_failure(CLEAN, "missing or invalid Grype report", before)


if __name__ == "__main__":
    unittest.main()
