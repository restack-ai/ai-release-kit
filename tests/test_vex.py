import copy
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from releasekit.core import GateError, encode
from releasekit.vex import assess, check_purl, moment, utc

AS_OF = datetime(2026, 12, 30, 11, 15, tzinfo=timezone.utc)
SBOM, OTHER = "a" * 64, "b" * 64
ID, PURL = "GHSA-demo-test-0001", "pkg:pypi/kit-linear@1.1"
MARK = "do-not-repeat"
CLAIMS = {
    "affected": {"action_statement": "Upgrade to 1.2.0."},
    "not_affected": {"justification": "vulnerable_code_not_present", "impact_statement": "Not shipped."},
    "fixed": {},
    "under_investigation": {},
}


def hit(advisory=ID, purl=PURL, severity="High", fixes=("1.2.0",)):
    return {"id": advisory, "purl": purl, "severity": severity,
            "decision": "block" if severity == "High" else "review", "fix_versions": list(fixes)}


def release(*rows, sbom=SBOM, name="atlas-v2.0.cdx.json"):
    return {"name": name, "sbom_sha256": sbom, "result": "blocking" if rows else "clean", "error": None,
            "scanned_at": None, "db_built": None, "grype": "0.124.0", "findings": list(rows)}


def approve(draft, *statuses, timestamp=None):
    doc = copy.deepcopy(draft)
    doc["author"] = "Security team"
    for index, item in enumerate(doc["statements"]):
        status = statuses[index] if index < len(statuses) else "fixed"
        item.update(CLAIMS[status], status=status, status_notes="Record SEC-7.")
        item["timestamp"] = timestamp or item["timestamp"]
    return doc


class VexTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.path = self.root / "reviewed.openvex.json"

    def assess(self, releases, doc=None, as_of=AS_OF):
        if doc is None:
            return assess(releases, None, as_of)
        self.path.write_bytes(encode(doc))
        return assess(releases, self.path, as_of)

    def draft(self, *releases):
        return self.assess(list(releases))[1]

    def rejected(self, path, releases=None):
        releases = releases or [release(hit())]
        vex, draft, reviewed = assess(releases, path, AS_OF)
        self.assertEqual((vex["state"], vex["author"], vex["version"], vex["unmatched"]),
                         ("rejected", None, None, []))
        self.assertIsNone(draft)
        self.assertIsNone(reviewed)
        for row in releases[0]["findings"]:
            self.assertEqual((row["status"], row["review"]), ("unreviewed", None))
        for private in (MARK, str(self.root), path.name):
            self.assertNotIn(private, vex["error"])
        return vex["error"]

    def test_first_draft_lists_every_exact_key_once(self):
        releases = [release(hit("GHSA-b"), hit("GHSA-a"), hit("GHSA-a"), sbom=OTHER), release(hit())]
        vex, draft, reviewed = self.assess(releases)
        self.assertEqual(vex, {"state": "absent", "author": None, "version": None, "error": None,
                               "unmatched": []})
        self.assertIsNone(reviewed)
        self.assertEqual({k: v for k, v in draft.items() if k not in ("@id", "statements")},
                         {"@context": "https://openvex.dev/ns/v0.2.0", "author": "REVIEW-REQUIRED",
                          "timestamp": "2026-12-30T11:15:00Z", "version": 1})
        self.assertRegex(draft["@id"], r"\Aurn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[0-9a-f-]{17}\Z")
        self.assertEqual([(s["products"], s["vulnerability"], s["status"], s["status_notes"],
                           s["timestamp"]) for s in draft["statements"]],
                         [([{"@id": "nih:sha-256;" + sbom, "subcomponents": [{"@id": PURL}]}],
                           {"name": advisory}, "under_investigation", "", "2026-12-30T11:15:00Z")
                          for sbom, advisory in ((SBOM, ID), (OTHER, "GHSA-a"), (OTHER, "GHSA-b"))])
        self.assertEqual([len(r["findings"]) for r in releases], [3, 1])
        self.assertEqual(self.draft(*reversed(releases)), draft)
        self.assertNotEqual(self.draft(release(hit("GHSA-c")))["@id"], draft["@id"])

    def test_no_hits_make_no_draft(self):
        self.assertIsNone(self.draft(release()))
        self.assertIsNone(self.draft())

    def test_all_statuses_apply_without_changing_the_scanner_decision(self):
        rows = [hit(f"GHSA-{n}") for n in range(4)]
        before = copy.deepcopy(rows)
        doc = approve(self.draft(release(*rows)), *CLAIMS)
        releases = [release(*rows)]
        vex, draft, reviewed = self.assess(releases, doc)
        self.assertEqual((vex["state"], vex["author"], vex["version"], vex["unmatched"]),
                         ("accepted", "Security team", 1, []))
        self.assertIsNone(draft)
        self.assertEqual(reviewed, doc)
        self.assertEqual(releases[0]["result"], "blocking")
        for row, old, (status, extra) in zip(rows, before, CLAIMS.items()):
            self.assertEqual({k: row[k] for k in old}, old)
            self.assertEqual(row["status"], status)
            self.assertEqual(row["review"], {
                "status": status, "timestamp": "2026-12-30T11:15:00Z", "expires": "2027-03-30T11:15:00Z",
                "status_notes": "Record SEC-7.", "justification": None, "action_statement": None,
                "impact_statement": None, **extra})
        self.assertEqual(self.path.read_bytes(), encode(doc))

    def test_repeated_hits_share_one_observation(self):
        rows = [hit(fixes=["2.0.0", "1.2.0", "2.0.0"]), hit(severity="Medium", fixes=[]), hit(severity="Medium", fixes=[])]
        draft = self.draft(release(*rows))
        self.assertEqual([s["@id"] for s in draft["statements"]],
                         ["nih:sha-256;d7f492e942b29b8a57b0ce284ff455dff18b18c0c324be1dc498226fc46ba854"])
        releases = [release(*reversed(rows))]
        _, draft, reviewed = self.assess(releases, approve(draft, "not_affected"))
        self.assertIsNone(draft)
        self.assertIsNotNone(reviewed)
        self.assertEqual([r["status"] for r in releases[0]["findings"]], ["not_affected"] * 3)

    def test_changed_observation_makes_every_repeat_stale(self):
        doc = approve(self.draft(release(hit(), hit())), "not_affected")
        doc["version"] = 7
        for name, rows in {
            "severity": [hit(severity="Critical"), hit(severity="Critical")],
            "one severity": [hit(), hit(severity="Low")],
            "new fix": [hit(fixes=["1.2.0", "1.1.1"]), hit()],
            "fix withdrawn": [hit(fixes=[]), hit(fixes=[])],
        }.items():
            with self.subTest(name):
                vex, draft, reviewed = self.assess([release(*rows)], doc)
                self.assertEqual(vex["state"], "accepted")
                self.assertIsNone(reviewed)
                for row in rows:
                    self.assertEqual((row["status"], row["review"]["status"]), ("stale", "not_affected"))
                self.assertEqual((draft["@id"], draft["version"]), (doc["@id"], 8))
                item, = draft["statements"]
                self.assertNotEqual(item["@id"], doc["statements"][0]["@id"])
                self.assertEqual((item["status"], item["status_notes"]), ("under_investigation", ""))
                self.assertFalse(item.keys() & {"justification", "impact_statement"})
                again = approve(draft, "affected")
                vex, draft, reviewed = self.assess([release(*rows)], again)
                self.assertEqual((vex["version"], draft, reviewed), (8, None, again))
                self.assertEqual({row["status"] for row in rows}, {"affected"})

    def test_review_ends_exactly_ninety_days_after_its_own_timestamp(self):
        draft = self.draft(release(hit()))
        for timestamp, end in (("2026-11-02T10:00:00Z", datetime(2027, 1, 31, 10, tzinfo=timezone.utc)),
                               ("2026-11-02T10:00:00+09:00", datetime(2027, 1, 31, 1, tzinfo=timezone.utc))):
            doc = approve(draft, "not_affected", timestamp=timestamp)
            for as_of, status in ((end - timedelta(seconds=1), "not_affected"), (end, "stale"),
                                  (end + timedelta(days=1), "stale")):
                with self.subTest(timestamp=timestamp, as_of=as_of):
                    row = hit()
                    _, draft_next, reviewed = self.assess([release(row)], doc, as_of)
                    self.assertEqual(row["status"], status)
                    self.assertEqual(row["review"]["timestamp"], timestamp)
                    self.assertEqual(datetime.fromisoformat(row["review"]["expires"]), end)
                    self.assertEqual((draft_next is None, reviewed is None),
                                     (status != "stale", status == "stale"))

    def test_only_the_exact_key_matches(self):
        qualified = PURL + "?arch=amd64"
        doc = approve(self.draft(release(hit(), hit(ID, qualified), hit("GHSA-old")),
                                 release(hit(), sbom=OTHER, name="failed.cdx.json")))
        failed = dict(release(sbom=OTHER), result="error", error="support digest mismatch")
        rows = [hit(), hit(ID, "pkg:pypi/Kit-Linear@1.1"), hit(ID.lower())]
        vex, draft, reviewed = self.assess([release(*rows), failed], doc)
        self.assertEqual([r["status"] for r in rows], ["fixed", "unreviewed", "unreviewed"])
        self.assertEqual(vex["unmatched"], [
            {"sbom_sha256": SBOM, "id": ID, "purl": qualified},
            {"sbom_sha256": SBOM, "id": "GHSA-old", "purl": PURL},
            {"sbom_sha256": OTHER, "id": ID, "purl": PURL}])
        self.assertIsNone(reviewed)
        self.assertEqual(len(draft["statements"]), 3)
        self.assertEqual([s for s in draft["statements"] if s["status"] == "fixed"], [doc["statements"][0]])
        self.assertEqual(self.path.read_bytes(), encode(doc))

    def test_unmatched_claim_alone_withholds_the_review_without_a_draft(self):
        doc = approve(self.draft(release(hit(), hit("GHSA-old"))))
        vex, draft, reviewed = self.assess([release(hit())], doc)
        self.assertEqual((vex["state"], len(vex["unmatched"])), ("accepted", 1))
        self.assertIsNone(draft)
        self.assertIsNone(reviewed)

    def test_new_hit_keeps_current_review_and_extends_the_draft(self):
        doc = approve(self.draft(release(hit())), "affected")
        rows = [hit(), hit("GHSA-new")]
        _, draft, reviewed = self.assess([release(*rows)], doc)
        self.assertEqual(reviewed, doc)
        self.assertEqual([r["status"] for r in rows], ["affected", "unreviewed"])
        self.assertEqual((draft["@id"], draft["version"]), (doc["@id"], 2))
        self.assertEqual(draft["statements"][0], doc["statements"][0])
        self.assertEqual(draft["statements"][1]["status"], "under_investigation")

    def test_draft_needs_an_author_and_every_note(self):
        draft = self.draft(release(hit(), hit("GHSA-new")))
        self.path.write_bytes(encode(draft))
        self.assertIn("author", self.rejected(self.path))
        half = approve(draft)
        half["statements"][1]["status_notes"] = ""
        self.path.write_bytes(encode(half))
        self.assertIn("statements[1]: status_notes", self.rejected(self.path))
        self.assertEqual(self.assess([release(hit(), hit("GHSA-new"))], approve(draft))[0]["state"], "accepted")

    def test_last_version_has_an_explicit_error(self):
        doc = dict(approve(self.draft(release(hit()))), version=2**53 - 2)
        _, draft, reviewed = self.assess([release(hit(), hit("GHSA-new"))], doc)
        self.assertEqual((draft["version"], reviewed), (2**53 - 1, doc))
        updated = approve(draft)
        self.assertEqual(self.assess([release(hit(), hit("GHSA-new"))], updated)[2], updated)
        self.path.write_bytes(encode(updated))
        self.assertEqual(self.rejected(self.path, [release(hit("GHSA-different"))]),
                         "version limit reached, start a new document")

    def test_invalid_documents_apply_no_review(self):
        good = approve(self.draft(release(hit(), hit("GHSA-new"))), "affected", "not_affected")
        self.assertEqual(self.assess([release(hit())], good)[0]["state"], "accepted")
        cases = [("@context", "https://openvex.dev/ns"), ("@context", None),
                 ("@id", "https://example.invalid/" + MARK), ("@id", good["@id"].upper()), ("@id", 1),
                 ("@id", good["@id"] + "\n"), ("author", ""), ("author", MARK + "\u202e"), ("author", ["x"]),
                 ("author", "Kim (review-required)"), ("version", True), ("version", 0), ("version", 1.0),
                 ("version", "1"), ("version", 10**400), ("statements", []), ("statements", {}),
                 ("role", MARK), ("last_updated", "2026-12-30T11:15:00Z")]
        cases += [("timestamp", value) for value in (
            None, 1, MARK, "2026-12-30", "2026-12-30T11:15:00", "2026-12-30 11:15:00Z", "20261230T111500Z",
            "2026-12-30T11:15:01Z", "2026-12-30T11:15:00-00:01", "2026-02-30T00:00:00Z",
            "2026-12-29T24:00:00Z", "2026-12-29T00:00:00+24:00", "2026-12-29T00:00:00Z\n",
            "\uff12026-12-29T00:00:00Z")]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                self.path.write_bytes(encode(dict(good, **{field: value})))
                self.rejected(self.path)
        for field in good:
            with self.subTest(missing=field):
                self.path.write_bytes(encode({k: v for k, v in good.items() if k != field}))
                self.rejected(self.path)

    def test_invalid_statement_names_its_index_and_rejects_the_whole_file(self):
        good = approve(self.draft(release(hit(), hit("GHSA-new"))), "affected", "not_affected")
        product = good["statements"][1]["products"][0]

        def package(purl):
            return [dict(product, subcomponents=[{"@id": purl}])]

        cases = [
            {"@id": MARK}, {"@id": None}, {"@id": "nih:sha-256;" + "A" * 64}, {"@id": "sha256:" + SBOM},
            {"timestamp": "2026-12-30T11:15:01Z"}, {"timestamp": None}, {"supplier": MARK}, {MARK: 1},
            {"vulnerability": ID}, {"vulnerability": {"name": ""}}, {"vulnerability": {"name": "GHSA-*"}},
            {"vulnerability": {"name": ID, "aliases": [MARK]}}, {"vulnerability": {"name": [MARK]}},
            {"products": []}, {"products": {}}, {"products": [product, product]}, {"products": [MARK]},
            {"products": [dict(product, hashes={"sha-256": SBOM})]},
            {"products": [dict(product, identifiers={"purl": PURL})]},
            {"products": [dict(product, **{"@id": "nih:sha-256;" + SBOM[:63]})]},
            {"products": [dict(product, **{"@id": "urn:sha256:" + SBOM})]},
            {"products": [dict(product, **{"@id": [MARK]})]}, {"products": [{"@id": product["@id"]}]},
            {"products": [dict(product, subcomponents=[])]},
            {"products": [dict(product, subcomponents=[{"@id": PURL}, {"@id": PURL + ".1"}])]},
            {"products": [dict(product, subcomponents=[{"@id": PURL, "identifiers": {"purl": PURL}}])]},
            {"products": package("pkg:pypi/kit-linear")}, {"products": package("pkg:pypi/kit-linear@*")},
            {"products": package("")}, {"products": package(None)}, {"products": package({MARK: 1})},
            {"status": "NOT_AFFECTED"}, {"status": MARK}, {"status": [MARK]}, {"status": None},
            {"status": "stale"}, {"status": "fixed"}, {"status": "under_investigation"}, {"status": "affected"},
            {"status_notes": ""}, {"status_notes": " \u3000"}, {"status_notes": "x" * 501},
            {"status_notes": MARK + "\x1b[2J"}, {"status_notes": MARK + "\ud800"}, {"status_notes": None},
            {"justification": MARK}, {"justification": "Vulnerable_code_not_present"},
            {"justification": [MARK]}, {"justification": None}, {"justification": ""},
            {"impact_statement": " "}, {"impact_statement": 1}, {"impact_statement": None},
            {"action_statement": "Upgrade."},
        ]
        for change in cases:
            with self.subTest(change=change):
                self.path.write_bytes(encode(dict(good, statements=[
                    good["statements"][0], dict(good["statements"][1], **change)])))
                self.assertTrue(self.rejected(self.path).startswith("statements[1]: "))
        first, second = good["statements"]
        for name, item in {
            "blank action": dict(first, action_statement=" "),
            "no action": {k: v for k, v in first.items() if k != "action_statement"},
            "affected with justification": dict(first, justification="component_not_present"),
            "fixed with impact": dict({k: v for k, v in first.items() if k != "action_statement"},
                                      status="fixed", impact_statement="None."),
            "no notes": {k: v for k, v in first.items() if k != "status_notes"},
            "not an object": [MARK],
        }.items():
            with self.subTest(name):
                self.path.write_bytes(encode(dict(good, statements=[item, second])))
                self.assertTrue(self.rejected(self.path).startswith("statements[0]: "))

    def test_repeated_claim_rejects_the_whole_file(self):
        good = approve(self.draft(release(hit())), "not_affected")
        first, = good["statements"]
        for second in (first, dict(first, status_notes="Another reason."),
                       dict(first, **{"@id": "nih:sha-256;" + "0" * 64}, timestamp="2026-12-01T00:00:00Z")):
            with self.subTest(second=second):
                self.path.write_bytes(encode(dict(good, statements=[first, second])))
                self.assertIn("statements[1]: duplicate", self.rejected(self.path))

    def test_unusual_files_are_rejected_without_reading_them_as_reviews(self):
        good = encode(approve(self.draft(release(hit()))))
        for name, data in {
            "empty": b"", "array": b"[]", "null": b"null", "cut": good[:-20], "not utf-8": good + b"\xff",
            "bom": b"\xef\xbb\xbf" + good, "nested": b"[" * 100_000,
            "nested object": b'{"a":' * 100_000,
            "long integer": good.replace(b'"version": 1', b'"version": ' + b"9" * 5000),
            "not a number": good.replace(b'"version": 1', b'"version": NaN'),
            "repeated key": good.replace(b'"version": 1', b'"version": 1, "do-not-repeat": 1, "do-not-repeat": 1'),
            "repeated status": good.replace(b'"status": "fixed"', b'"status": "affected", "status": "fixed"'),
        }.items():
            with self.subTest(name):
                self.assertNotEqual(data, good)
                self.path.write_bytes(data)
                self.rejected(self.path)
        self.path.write_bytes(good)
        self.assertEqual(assess([release(hit())], self.path, AS_OF)[0]["state"], "accepted")
        link = self.root / "link.json"
        link.symlink_to(self.path)
        for path in (link, self.root, self.root / "missing.json", self.root / ("long" * 100)):
            with self.subTest(path=path.name):
                self.rejected(path)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_named_pipe_is_rejected_without_waiting_for_a_writer(self):
        os.mkfifo(self.path)
        self.rejected(self.path)

    def test_malformed_scanner_purl_fails_one_release_and_keeps_its_matches(self):
        doc = approve(self.draft(release(hit())))
        for bad in (hit(purl=""), hit(purl="pkg:pypi/kit-linear"), hit("GHSA-*")):
            for supplied in (None, doc):
                with self.subTest(bad=bad, supplied=supplied is not None):
                    broken, sibling = release(hit(), bad), release(hit(), sbom=OTHER)
                    vex, draft, reviewed = self.assess([broken, sibling], supplied)
                    self.assertEqual(broken["result"], "error")
                    self.assertTrue(broken["error"])
                    self.assertEqual([r["status"] for r in broken["findings"]], ["unreviewed"] * 2)
                    self.assertEqual((sibling["result"], sibling["error"]), ("blocking", None))
                    self.assertEqual([s["products"][0]["@id"] for s in draft["statements"]],
                                     ["nih:sha-256;" + OTHER])
                    self.assertEqual(len(vex["unmatched"]), 0 if supplied is None else 1)
                    self.assertIsNone(reviewed)

    def test_times_are_parsed_strictly_and_written_in_utc(self):
        for value, expected in (("2026-12-20T01:20:15Z", "2026-12-20T01:20:15Z"),
                                ("2026-12-20T01:20:15.5+09:00", "2026-12-19T16:20:15.500000Z"),
                                ("2026-12-20T01:20:15.123456789Z", "2026-12-20T01:20:15.123456Z")):
            self.assertEqual(utc(moment(value)), expected)
        for value in (None, 1, "", "2026-12-20", "2026-12-20T01:20:60Z", "2026-W51-7T01:20:15Z",
                      "0001-01-01T00:00:00+23:59", "2026-12-20T01:20:15,5Z", "2026-12-20T01:20:15+0900"):
            with self.subTest(value=value), self.assertRaises(GateError):
                moment(value)

    def test_check_purl(self):
        for purl in (PURL, "pkg:npm/%40angular/core@17.0.1", "pkg:npm/@angular/core@17.0.1",
                     "pkg:generic/My%20App@1.0?download_url=https://example.com/%3Fvers%3D1", "pkg:pypi/example@1!2.0.post1%2Bcu121",
                     "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12",
                     "pkg:rpm/fedora/tool@1.0%5E20210203git-1.fc38", "pkg:composer/drupal/token@8.x-1.0",
                     "pkg:golang/example.com/a/b@v0.0.0-20210101000000-abcdef123456#cmd/tool",
                     "pkg:oci/app@sha256%3Aabc?repository_url=example.com/app", "pkg:golang/example.com/a@%28devel%29"):
            with self.subTest(purl=purl):
                check_purl(purl)
        versions = ("", "*", "%2A", "1.*", "1.x", "X", "%3E%3D1.0", "%3C2", "%5B1.0,2.0%29", "1.0,2.0", "1.0%7C%7C2.0",
                    "^1.0", "%5E1.0", "~1.0", "%7E1.0", "=1.0", "1.0%20-%202.0", "%20", "latest", "vers:pypi/1.0",
                    "vers%3Apypi%2F1.0", "1.0\n", "1.0%0A", "1.0%00", "1.0%zz", "1.0%", "1.0%FF",
                    "1.0%C3%28", "1.0\u202e", "\uff11", "1.0@2.0", "1.0%402.0", "1.0?vers=vers:pypi/1.0",
                    "1.0?arch=amd64&vers=vers%3Apypi%2F1.0", "?vers=vers:pypi/1.0", "?arch=amd64")
        for purl in [f"pkg:pypi/example@{v}" for v in versions] + [
                None, 1, True, [PURL], {"purl": PURL}, PURL.encode(), "", " ", " " + PURL, "kit-linear@1.1",
                "pkg:pypi/@1.0", "pkg:pypi//@1.0", "pkg:pypi/%20@1.0", "pkg:pypi/%FF@1.0", "pkg:pypi//example@1.0",
                "pkg:pypi/a@b@1.0", "pkg:pypi/a%40b@1.0", "pkg:npm/@/name@1.0", "pkg:npm/a@b/name@1.0", "pkg:/example@1.0", "pkg:PyPI/example@1.0", "pkg:npm/@scope/name",
                "pkg:npm/a/@scope/name", "pkg:pypi/%2A@1.0", "pkg:pypi/example", "pkg:pypi/example?v=@1.0",
                "pkg:pypi/example#@1.0", "pkg:pypi/example@1.0?vers=*"]:
            with self.subTest(purl=purl), self.assertRaises(GateError):
                check_purl(purl)


if __name__ == "__main__":
    unittest.main()
