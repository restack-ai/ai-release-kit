"""Everything runs offline. Scanner responses here are deliberately synthetic."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from releasekit.__main__ import cli
from releasekit.bundle import build, make_bom, verify
from releasekit.core import GateError, digest, encode, identity, load_project, read
from releasekit.scanners import findings, inventory, monitor, review

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/linear"


def write(path, data):
    path.write_bytes(encode(data))


def syft():
    catalogers = {"requested": {"default": ["directory", "file"]},
                  "used": ["javascript-lock-cataloger", "python-installed-package-cataloger"]}
    return {"descriptor": {"name": "syft", "version": "fixture",
                           "configuration": {"catalogers": catalogers}},
            "artifacts": [{"name": "kit-linear", "version": "0.4.0",
                           "purl": "pkg:pypi/kit-linear@0.4.0",
                           "licenses": [{"spdxExpression": "Apache-2.0"}]}]}


def grype(severity=None):
    matches = [] if severity is None else [
        {"artifact": {"purl": "pkg:pypi/kit-linear@0.4.0"},
         "vulnerability": {"severity": severity, "id": "TEST-001"}}]
    return {"descriptor": {"name": "grype", "version": "fixture"}, "matches": matches}


def fake_tools(tool, args, dest, *, private=False):
    data = syft() if tool == "syft" else grype()
    write(dest, data)
    return data


class KitTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "project"
        shutil.copytree(EXAMPLE, self.project)
        self.m, self.p = load_project(self.project)
        env = patch.dict(os.environ, {"KIT_SOURCES": "", "KIT_REPOS": "",
                                      "KIT_APPROVED_SOURCES_SHA256": ""})
        env.start()
        self.addCleanup(env.stop)
        self.runtime, self.model = self.m["components"]
        self.archive = self.root / "archive"
        self.policy = self.project / "policy.json"
        self.manifest = self.project / "release.json"

    def test_predictions(self):
        script = self.project / "payload/runtime/predict.py"
        for x, y in [(0, 1), (3.5, 8), (-2, -3)]:
            output = subprocess.check_output([sys.executable, "-B", script, str(x)], text=True)
            self.assertEqual(output.strip(), f"score={y:.3f}")

    def test_file_change(self):
        (self.project / "payload/model/weights.json").write_text("{}")
        with self.assertRaisesRegex(GateError, "SHA-256"):
            load_project(self.project)

    def test_unexpected_file(self):
        (self.project / "payload/runtime/secret.txt").write_text("unexpected")
        with self.assertRaises(GateError):
            load_project(self.project)

    def test_symlink(self):
        path = self.project / "payload/runtime/link"
        try:
            path.symlink_to(self.manifest)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(GateError):
            load_project(self.project, refresh=True)

    def test_extra_component(self):
        (self.project / "payload/debug").mkdir()
        with self.assertRaises(GateError):
            load_project(self.project)

    def test_license_denied(self):
        self.runtime["packages"][0]["license"] = "NOASSERTION"
        write(self.manifest, self.m)
        with self.assertRaisesRegex(GateError, "license"):
            load_project(self.project)

    def test_unsupported_model(self):
        self.model["model"]["format"] = "pickle"
        write(self.manifest, self.m)
        with self.assertRaisesRegex(GateError, "format"):
            load_project(self.project)

    def test_dangling_dependency(self):
        self.runtime["depends_on"] = ["missing"]
        write(self.manifest, self.m)
        with self.assertRaisesRegex(GateError, "dependency"):
            load_project(self.project)

    def test_duplicate_key(self):
        self.policy.write_text('{"block_at":"High","block_at":"Low"}')
        with self.assertRaisesRegex(GateError, "duplicate"):
            load_project(self.project)

    def test_empty_inventory(self):
        self.runtime["packages"] = []
        write(self.manifest, self.m)
        with self.assertRaisesRegex(GateError, "empty software"):
            load_project(self.project)

    def test_public_output_and_graph(self):
        data = make_bom(self.m, "demo")
        self.assertNotIn(b"model-maintainers", encode(data))
        self.assertNotIn(b"reviewer", encode(data))
        refs = [x["bom-ref"] for x in data["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        targets = data["dependencies"][1]["dependsOn"]
        self.assertIn("component:model", targets)
        self.assertTrue(set(targets) <= set(refs))
        self.assertEqual(data["components"][-1]["hashes"][0]["content"],
                         self.model["files"]["weights.json"])

    def test_package_repeatable(self):
        a, first = build(self.archive, self.project, self.m, "demo")
        _, second = build(self.root / "other", self.project, self.m, "demo")
        self.assertEqual(first, second)
        self.assertEqual(verify(a, self.project, self.m, "demo"), first)
        with self.assertRaises(GateError):
            verify(a, self.project, self.m, "candidate")

    def test_zip_extra(self):
        path, _ = build(self.archive, self.project, self.m, "demo")
        with ZipFile(path, "a") as z:
            z.writestr("../leak", "not allowed")
        with self.assertRaisesRegex(GateError, "extra"):
            verify(path, self.project, self.m, "demo")

    def test_corrupt_contents(self):
        path, _ = build(self.archive, self.project, self.m, "demo")
        for target in ("SHA256SUMS", "sbom.cdx.json", "payload/model/weights.json"):
            bad = self.root / "bad.zip"
            with ZipFile(path) as original, ZipFile(bad, "w") as changed:
                for name in original.namelist():
                    data = original.read(name)
                    changed.writestr(name, b"!" + data[1:] if name == target else data)
            with self.assertRaisesRegex(GateError, "mismatch"):
                verify(bad, self.project, self.m, "demo")

    def test_threshold(self):
        for level in ["Critical", "High", "Unknown", "other"]:
            self.assertEqual(findings(grype(level), "High")[0]["decision"], "block")
        self.assertEqual(findings(grype("Medium"), "High")[0]["decision"], "review")

    def test_ignored_finding(self):
        doc = grype()
        doc["ignoredMatches"] = [{}]
        with self.assertRaises(GateError):
            findings(doc, "High")

    def test_expiring_exception(self):
        today = datetime.now(timezone.utc).date()
        ex = {"component": "runtime", "version": "1.2.0", "files_sha256": identity(self.runtime),
              "purl": self.runtime["packages"][0]["purl"], "advisory": "TEST-001",
              "expires": (today + timedelta(days=1)).isoformat(), "reviewer": "security",
              "reason": "test only", "record": "EX-1"}
        self.p["exceptions"] = [ex]
        write(self.policy, self.p)
        load_project(self.project)
        self.assertEqual(findings(grype("High"), "High", [ex])[0]["decision"], "excepted")
        ex["expires"] = today.isoformat()
        write(self.policy, self.p)
        with self.assertRaisesRegex(GateError, "expired"):
            load_project(self.project)
        ex["expires"] = (today + timedelta(days=2)).isoformat()
        ex["files_sha256"] = "0" * 64
        write(self.policy, self.p)
        with self.assertRaisesRegex(GateError, "does not match"):
            load_project(self.project)

    def test_syft_no_licenses(self):
        data = syft()
        data["artifacts"][0]["licenses"] = []
        with self.assertRaises(GateError):
            inventory(data)

    def test_inventory_drift(self):
        self.runtime["packages"][0]["version"] = "0.4.1"
        with patch("releasekit.scanners.run_json", side_effect=fake_tools):
            with self.assertRaisesRegex(GateError, "drift"):
                review(self.project, self.m, self.p, self.archive)

    def test_missing_scanner(self):
        with patch.dict(os.environ, {"KIT_SYFT": str(self.root / "absent")}):
            with self.assertRaises(FileNotFoundError):
                review(self.project, self.m, self.p, self.archive)

    def test_blocking_review(self):
        with patch("releasekit.scanners.run_json", side_effect=fake_tools), \
             patch("releasekit.scanners.scan_sbom", side_effect=lambda _, dst:
                   write(dst, grype("High")) or grype("High")):
            with self.assertRaisesRegex(GateError, "blocking"):
                review(self.project, self.m, self.p, self.archive)
        self.assertTrue((self.archive / "reviews.json").exists())

    def test_monitor_detects_change(self):
        index = self.root / "index.json"
        path = self.root / "v1.cdx.json"
        write(path, make_bom(self.m, "candidate"))
        write(index, {path.name: digest(path)})
        with patch("releasekit.scanners.run_json", side_effect=fake_tools), redirect_stdout(io.StringIO()):
            monitor(self.root, self.archive, "High")
            path.write_text("{}")
            with self.assertRaises(GateError):
                monitor(self.root, self.root / "two", "High")
        summary = read(self.root / "two/summary.json")
        self.assertEqual(summary["failures"], {"v1.cdx.json": "support digest mismatch"})
        self.assertEqual(summary["releases"], read(index))
        self.assertFalse((self.root / "two/v1.cdx.json.grype.json").exists())

    def test_tagged_candidate(self):
        if not shutil.which("git"):
            self.skipTest("Git unavailable")
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()
        git("init", "-q")
        (self.root / ".gitignore").write_text("/out/\n")
        git("add", ".")
        git("-c", "user.name=Example", "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "Fixture")
        git("tag", self.m["version"])
        with chdir(self.root), patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}), \
             patch("releasekit.scanners.run_json", side_effect=fake_tools), redirect_stdout(io.StringIO()):
            with patch.dict(os.environ, KIT_APPROVED_SOURCES_SHA256="a" * 64), \
                 self.assertRaisesRegex(GateError, "approved sources"):
                cli(["--project", "project", "candidate"])
            cli(["--project", "project", "candidate"])
            output = self.root / "out/candidate"
            path = next((output / "bundle").glob("*.zip"))
            receipt = read(output / "private/receipt.json")
            self.assertEqual(receipt["commit"], git("rev-parse", "HEAD"))
            self.assertEqual(digest(path), receipt["zip_sha256"])
            with ZipFile(path) as bundle:
                self.assertFalse(any("private" in name for name in bundle.namelist()))
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GITHUB_REF": "refs/tags/wrong"}):
                with self.assertRaisesRegex(GateError, "CI tag"):
                    cli(["--project", "project", "--out", "out/new", "candidate"])
            (self.root / "unexpected").write_text("dirty")
            with self.assertRaisesRegex(GateError, "dirty"):
                cli(["--project", "project", "--out", "out/new", "candidate"])


if __name__ == "__main__":
    unittest.main()
