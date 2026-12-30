"""Synthetic edge cases for the pinned Syft and Grype JSON formats."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from releasekit.core import GateError, encode, read
from releasekit.scanners import discover, findings, inventory, run_json
from test_release import syft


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

    def invoke(self, tool, settings, target=None):
        def fake_run(argv, *, cwd, stdout, env, **kwargs):
            config = Path(env[tool.upper() + "_CONFIG"])
            self.assertEqual(config.parent, Path(cwd).resolve())
            self.assertEqual(config.read_text().strip(), "{}")
            stdout.write(encode({"descriptor": {"name": tool, "version": "fixture",
                                                 "configuration": settings}}))

        target = target or ("dir:fixture" if tool == "syft" else "sbom:fixture")
        with tempfile.TemporaryDirectory() as directory:
            with patch("subprocess.run", side_effect=fake_run) as process:
                run_json(tool, [target], Path(directory) / "report.json")
            return process.call_args.kwargs["env"]

    def test_explicit_config_and_default_settings(self):
        with patch.dict(os.environ, {"GRYPE_CONFIG": "/unused", "SYFT_CONFIG": "/unused"}):
            self.invoke("syft", syft()["descriptor"]["configuration"])
            self.invoke("syft", {"catalogers": {"requested": {"default": ["image", "file"]},
                                                "used": ["apk-db-cataloger"]}},
                        "docker-archive:app.tar")
            self.invoke("grype", {"exclude": None, "only-fixed": False,
                                  "only-notfixed": False, "ignore-wontfix": ""})

    def test_ambient_selection_cannot_hide_npm_from_inventory(self):
        def scan(argv, *, env, stdout, **kwargs):
            report = syft()
            if not env.get("SYFT_SELECT_CATALOGERS"):
                report["artifacts"].append({"name": "example-ui", "version": "1.0",
                                            "purl": "pkg:npm/example-ui@1.0",
                                            "licenses": [{"value": "MIT"}]})
            stdout.write(encode(report))

        with tempfile.TemporaryDirectory() as directory, patch("subprocess.run", side_effect=scan):
            target = Path(directory) / "runtime"
            target.mkdir()
            dest = Path(directory) / "inventory"
            with patch.dict(os.environ, SYFT_SELECT_CATALOGERS="python"):
                discover(target, dest)
            self.assertEqual({p["purl"] for p in read(dest / "packages.json")},
                             {"pkg:npm/example-ui@1.0", "pkg:pypi/kit-linear@0.4.0"})

    def test_scanner_environment_is_isolated(self):
        overrides = {"SYFT_CATALOGERS": "python", "SYFT_DEFAULT_CATALOGERS": "python",
                     "GRYPE_ONLY_NOTFIXED": "true", "GRYPE_IGNORE_STATES": "wont-fix",
                     "GITHUB_TOKEN": "test-only"}
        with patch.dict(os.environ, overrides, GRYPE_DB_CACHE_DIR="/cache",
                        HTTPS_PROXY="https://proxy.invalid", GRYPE_DB_VALIDATE_AGE="false"):
            for tool, settings in (("syft", syft()["descriptor"]["configuration"]), ("grype", {})):
                with self.subTest(tool=tool):
                    env = self.invoke(tool, settings)
                    self.assertFalse(overrides.keys() & env.keys())
                    self.assertEqual(env["HTTPS_PROXY"], "https://proxy.invalid")
                    if tool == "grype":
                        self.assertEqual(env["GRYPE_DB_CACHE_DIR"], "/cache")
                        self.assertEqual(env["GRYPE_DB_VALIDATE_AGE"], "true")
                        self.assertEqual(env["GRYPE_DB_MAX_ALLOWED_BUILT_AGE"], "120h")
                        self.assertEqual(env["GRYPE_DB_AUTO_UPDATE"], "true")

    def test_reject_unverified_syft_catalogers(self):
        standard = syft()["descriptor"]["configuration"]["catalogers"]
        request = standard["requested"]
        for requested in (None, {}, {"default": ["python", "file"]}, {"default": ["image", "file"]},
                          dict(request, selection=["python"]), dict(request, removal=["javascript"])):
            with self.subTest(requested=requested), self.assertRaises(GateError):
                self.invoke("syft", {"catalogers": dict(standard, requested=requested)})
        for used in (None, [], [""], [" "], [None], "python"):
            with self.subTest(used=used), self.assertRaises(GateError):
                self.invoke("syft", {"catalogers": dict(standard, used=used)})
        for settings in ({}, {"catalogers": []}, {"catalogers": {}}):
            with self.subTest(settings=settings), self.assertRaises(GateError):
                self.invoke("syft", settings)
        with self.assertRaises(GateError):
            self.invoke("syft", {"catalogers": standard}, "docker-archive:app.tar")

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
