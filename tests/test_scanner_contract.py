"""Synthetic edge cases for the pinned Syft and Grype JSON formats."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from releasekit.core import GateError, encode
from releasekit.scanners import findings, inventory, run_json


class ScannerContractTest(unittest.TestCase):
    def test_grype_omitted_severity_is_a_recorded_blocker(self):
        # Grype v0.124.0 grype/presenter/models/vulnerability_metadata.go uses omitempty.
        report = {"matches": [
            {"vulnerability": {"id": "TEST-42"}, "artifact": {"purl": ""}},
            {"vulnerability": {"id": "TEST-43", "severity": "Low"},
             "artifact": {"purl": "pkg:pypi/example@1.0"}},
        ]}
        rows = findings(report, "High")
        self.assertEqual([r["decision"] for r in rows], ["block", "review"])
        self.assertEqual(rows[0]["severity"], "Unknown")

    def test_syft_license_contract(self):
        package = {"name": "example", "version": "1", "purl": "pkg:pypi/example@1",
                   "licenses": [{"value": "MIT License", "spdxExpression": "MIT"},
                                {"value": "MIT"}]}
        self.assertEqual(inventory({"artifacts": [package]})[0]["license"], "MIT")
        for bad in [None, [], ["MIT"], [{"value": "MIT"}, {"value": "ISC"}]]:
            with self.subTest(licenses=bad), self.assertRaises(GateError):
                inventory({"artifacts": [dict(package, licenses=bad)]})

    def invoke(self, tool, settings):
        def fake_run(argv, *, cwd, stdout, env, **kwargs):
            config = Path(env[tool.upper() + "_CONFIG"])
            self.assertEqual(config.parent, Path(cwd).resolve())
            self.assertEqual(config.read_text().strip(), "{}")
            stdout.write(encode({"descriptor": {"name": tool, "version": "fixture",
                                                 "configuration": settings}}))

        with tempfile.TemporaryDirectory() as directory, patch("subprocess.run", side_effect=fake_run):
            return run_json(tool, [], Path(directory) / "report.json")

    def test_explicit_config_and_default_settings(self):
        with patch.dict(os.environ, {"GRYPE_CONFIG": "/unused", "SYFT_CONFIG": "/unused"}):
            self.invoke("syft", {"catalogers": {}})
            self.invoke("grype", {"exclude": None, "only-fixed": False,
                                  "only-notfixed": False, "ignore-wontfix": ""})

    def test_stop_before_an_excluded_scan(self):
        for tool in ("syft", "grype"):
            with self.subTest(tool=tool), patch.dict(os.environ, {tool.upper() + "_EXCLUDE": "**"}):
                with self.assertRaisesRegex(GateError, "_EXCLUDE"):
                    self.invoke(tool, {})

    def test_reject_filtered_reports(self):
        for settings in [{"exclude": ["**/lib/**"]}, {"only-notfixed": True},
                         {"only-fixed": True}, {"ignore-wontfix": "unknown"}]:
            with self.subTest(settings=settings), self.assertRaises(GateError):
                self.invoke("grype", settings)
