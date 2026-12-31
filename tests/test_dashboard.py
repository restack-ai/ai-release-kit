import base64
import copy
import hashlib
import json
import re
import unittest
from html.parser import HTMLParser

from releasekit.dashboard import render

REPORT = {
    "schema": 1, "as_of": "2026-12-30T11:15:00Z", "block_at": "High",
    "vex": {"state": "accepted", "author": "Security team", "version": 1, "error": None,
            "unmatched": [{"sbom_sha256": "b" * 64, "id": "GHSA-demo-test-0002",
                           "purl": "pkg:pypi/other@1.0"}]},
    "releases": [
        {"name": "atlas-v2.0.cdx.json", "sbom_sha256": "a" * 64, "result": "blocking",
         "error": None, "scanned_at": "2026-12-20T01:20:15Z", "db_built": None,
         "grype": "0.124.0", "findings": [
             {"id": "GHSA-demo-test-0001", "purl": "pkg:pypi/kit-linear@1.1",
              "severity": "High", "decision": "block", "fix_versions": ["1.2.0"],
              "status": "not_affected", "review": {
                  "status": "not_affected", "timestamp": "2026-11-02T10:00:00Z",
                  "expires": "2027-01-31T10:00:00Z", "status_notes": "Checked.",
                  "justification": "vulnerable_code_not_present",
                  "action_statement": None, "impact_statement": None}}]},
        {"name": "atlas-v1.0.cdx.json", "sbom_sha256": "b" * 64, "result": "error",
         "error": "support digest mismatch", "scanned_at": None, "db_built": None,
         "grype": None, "findings": []}]}


class Page(HTMLParser):

    def __init__(self, data):
        super().__init__()
        self.elements = []
        self.open = False
        self.feed(data.decode("utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        self.elements.append([tag, dict(attrs), ""])
        self.open = True

    def handle_endtag(self, tag):
        self.open = False

    def handle_data(self, data):
        if self.open:
            self.elements[-1][2] += data

    def find(self, tag, **attrs):
        return [(have, text) for name, have, text in self.elements
                if name == tag and attrs.items() <= have.items()]

    def report(self):
        [(_, text)] = self.find("script", id="report")
        return json.loads(text)

    def shape(self):
        return [(tag, attrs) for tag, attrs, _ in self.elements]


class DashboardTest(unittest.TestCase):
    def test_page_embeds_the_whole_report(self):
        before = copy.deepcopy(REPORT)
        self.assertEqual(Page(render(REPORT)).report(), before)
        self.assertEqual(REPORT, before)
        self.assertEqual(render(REPORT), render(json.loads(json.dumps(REPORT, sort_keys=True))))

    def test_untrusted_text_changes_only_the_report_data(self):
        expected = Page(render(REPORT)).shape()
        for text in ("</script><script>alert(1)</script>", "</SCRIPT ><img src=x onerror=alert(1)>",
                     "<!--<script>", "]]>--><style>*{display:none}</style>",
                     "{{policy}}{{report}}", "\u2028\u2029\u202e\ud800\0", "&lt;b&gt;\"'\\`${1}"):
            with self.subTest(text=text):
                report = copy.deepcopy(REPORT)
                report["vex"].update(author=text, unmatched=[{"sbom_sha256": text, "id": text, "purl": text}])
                release = report["releases"][0]
                release["name"] = report["releases"][1]["error"] = text
                finding = release["findings"][0]
                finding.update(id=text, purl=text, severity=text, fix_versions=[text])
                finding["review"].update(status_notes=text, impact_statement=text, action_statement=text)
                page = Page(render(report))
                self.assertEqual(page.report(), report)
                self.assertEqual(page.shape(), expected)

    def test_policy_allows_only_the_shipped_script_and_style(self):
        page = Page(render(REPORT))
        [(meta, _)] = page.find("meta", **{"http-equiv": "Content-Security-Policy"})
        policy = dict(item.split(" ", 1) for item in meta["content"].split("; "))
        code = {tag: [text for attrs, text in page.find(tag) if "type" not in attrs]
                for tag in ("script", "style")}
        self.assertEqual(policy, {
            "default-src": "'none'", "base-uri": "'none'", "form-action": "'none'",
            **{f"{tag}-src": " ".join(
                f"'sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}'"
                for text in texts) for tag, texts in code.items()}})
        self.assertEqual([len(texts) for texts in code.values()], [1, 1])
        self.assertLess(page.shape().index(("meta", meta)), page.shape().index(("style", {})))

    def test_page_is_self_contained_and_has_no_html_sinks(self):
        data = render(REPORT)
        for tag, attrs in Page(data).shape():
            self.assertNotIn(tag, {"link", "img", "iframe", "object", "embed", "base"})
            self.assertFalse([name for name in attrs if name == "style" or name.startswith("on")])
            self.assertFalse({"src", "srcset", "action", "xlink:href"} & attrs.keys())
            self.assertRegex(attrs.get("href", "#"), "^#")
        sinks = (r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\b|\bFunction\(|srcdoc|"
                 r"fetch\(|XMLHttpRequest|WebSocket|sendBeacon|\bimport\b|localStorage|sessionStorage|"
                 r"indexedDB|\.cookie|\burl\(|https?:")
        self.assertIsNone(re.search(sinks, data.decode()))

    def test_invalid_json_number_is_rejected(self):
        with self.assertRaises(ValueError):
            render({**REPORT, "schema": float("nan")})


if __name__ == "__main__":
    unittest.main()
