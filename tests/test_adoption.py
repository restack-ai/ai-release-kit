"""Check onboarding, alternative component types and strict CI behavior."""
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import chdir, nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from releasekit.__main__ import cli
from releasekit.bundle import BOM_NAME, build, make_bom
from releasekit.core import GateError, digest, encode, load_project, read
from releasekit.scanners import run_json
from test_release import EXAMPLE, fake_tools, grype, syft


class AdoptionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        shutil.copytree(EXAMPLE, self.project)
        env = patch.dict(os.environ, {"KIT_SOURCES": "", "KIT_REPOS": ""})
        env.start()
        self.addCleanup(env.stop)
        self.args = ["--project", str(self.project), "--out", str(self.root / "output")]

    def test_inventory_before_manifest(self):
        location = self.project / "payload/runtime"
        manifest, _ = load_project(self.project)
        (self.project / "release.json").unlink()
        with patch("releasekit.scanners.run_json", side_effect=fake_tools), redirect_stdout(io.StringIO()):
            cli(self.args + ["inventory", str(location)])
        self.assertEqual(read(self.root / "output/inventory/packages.json"),
                         manifest["components"][0]["packages"])

    def test_empty_monitor_warns_and_can_be_required(self):
        folder = self.root / "supported"
        folder.mkdir()
        (folder / "index.json").write_text("{}")
        log = io.StringIO()
        with chdir(self.root), patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), \
             redirect_stderr(log), redirect_stdout(log):
            cli(self.args + ["monitor"])
            self.assertIn("::warning::No supported releases enrolled", log.getvalue())
            self.assertNotIn("Supported releases scanned", log.getvalue())
            with self.assertRaisesRegex(GateError, "No supported releases enrolled"):
                cli(self.args + ["monitor", "--require-enrolled"])
        self.assertFalse((self.root / "output/monitor").exists())

    def enroll(self, version, mode="candidate"):
        manifest, _ = load_project(self.project)
        manifest["version"] = version
        bundle = self.root / "bundles" / f"{version}-{mode}"
        path, _ = build(bundle, self.project, manifest, mode)
        folder = self.root / "supported"
        folder.mkdir(exist_ok=True)
        shutil.copyfile(bundle / BOM_NAME, folder / f"{version}.cdx.json")
        index = {p.name: digest(p) for p in folder.glob("*.cdx.json")}
        (folder / "index.json").write_bytes(encode(index))
        with ZipFile(path) as archive:
            return archive.read(BOM_NAME)

    def required_monitor(self, out, severity=None, error=None):
        scanned = []

        def scanner(tool, args, dest, *, private=False):
            self.assertEqual(tool, "grype")
            self.assertTrue(args[0].startswith("sbom:"))
            scanned.append(Path(args[0].removeprefix("sbom:")).read_bytes())
            report = grype(severity)
            dest.write_bytes(encode(report))
            return report

        log = io.StringIO()
        with chdir(self.root), redirect_stdout(log), \
             patch("releasekit.scanners.run_json", side_effect=scanner), \
             self.assertRaisesRegex(GateError, error) if error else nullcontext():
            cli(["--project", str(self.project), "--out", out, "monitor", "--require-enrolled"])
        return log.getvalue(), scanned, read(self.root / out / "monitor/summary.json")

    def test_required_monitor_scans_enrolled_releases(self):
        boms = []
        for count, version in enumerate(("v1.0.0", "v1.1.0"), 1):
            boms.append(self.enroll(version))
            log, scanned, summary = self.required_monitor(f"pass-{count}")
            self.assertEqual(log.splitlines()[-1], f"Supported releases scanned: {count}")
            self.assertEqual(scanned, boms)
            self.assertEqual(summary, {"block_at": "High", "failures": {},
                                       "releases": read(self.root / "supported/index.json")})
            review = self.root / f"pass-{count}/monitor/{version}.cdx.json.review.json"
            self.assertEqual(read(review), [])

    def test_required_monitor_applies_current_threshold(self):
        bom = self.enroll("v1.0.0")
        log, _, _ = self.required_monitor("before", "Medium")
        self.assertEqual(log.splitlines()[-1], "Supported releases scanned: 1")
        policy = read(self.project / "policy.json")
        policy["block_at"] = "Medium"
        (self.project / "policy.json").write_bytes(encode(policy))
        log, scanned, summary = self.required_monitor("after", "Medium", "1 supported release")
        self.assertNotIn("Supported releases scanned", log)
        self.assertEqual(scanned, [bom])
        self.assertEqual(summary, {"block_at": "Medium",
                                   "failures": {"v1.0.0.cdx.json": "blocking findings"},
                                   "releases": read(self.root / "supported/index.json")})

    def test_required_monitor_rejects_demo_sbom(self):
        bom = self.enroll("v1.0.0")
        self.enroll("v1.1.0", "demo")
        log, scanned, summary = self.required_monitor("mixed", error="1 supported release")
        self.assertNotIn("Supported releases scanned", log)
        self.assertEqual(scanned, [bom])
        self.assertEqual(summary["failures"], {"v1.1.0.cdx.json": "expected a candidate SBOM"})

    def test_lock_requires_review(self):
        path = self.project / "payload/model/weights.json"
        path.write_bytes(b'{"slope": 3, "intercept": 5}')
        with redirect_stdout(io.StringIO()):
            cli(self.args + ["lock"])
        manifest, _ = load_project(self.project)
        self.assertEqual(manifest["components"][1]["files"]["weights.json"], digest(path))

    def test_container_digests_separate(self):
        m, _ = load_project(self.project)
        runtime = m["components"][0]
        folder = self.project / "payload/runtime"
        shutil.rmtree(folder)
        folder.mkdir()
        (folder / "app.tar").write_bytes(b"test archive identity only")
        runtime["type"] = "container"
        runtime["image"] = {"archive": "app.tar", "registry_digest": "sha256:" + "b" * 64}
        (self.project / "release.json").write_bytes(encode(m))
        manifest, _ = load_project(self.project, refresh=True)
        c = make_bom(manifest, "demo")["components"][0]
        self.assertEqual(c["hashes"][0]["content"], digest(folder / "app.tar"))
        self.assertIn(runtime["image"]["registry_digest"], [v["value"] for v in c["properties"]])

    def test_invalid_report(self):
        def invalid(*args, **kwargs):
            kwargs["stdout"].write(b'{"descriptor":{"name":"unexpected","version":"0"}}')
        with patch("subprocess.run", side_effect=invalid):
            with self.assertRaises(GateError):
                run_json("syft", [], self.root / "bad.json")

    def test_process_error_propagates(self):
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "syft")):
            with self.assertRaises(subprocess.CalledProcessError):
                cli(self.args + ["scan"])
        self.assertFalse((self.root / "output/scan/bundle").exists())

    def test_scanner_executable_contract(self):
        if os.name != "posix":
            self.skipTest("POSIX executable fixture")
        tool = self.root / "fixture"
        tool.write_text("#!/bin/sh\ncat <<'END'\n" + json.dumps(syft()) + "\nEND\n")
        tool.chmod(0o700)
        with patch.dict(os.environ, {"KIT_SYFT": str(tool)}):
            self.assertEqual(run_json("syft", ["dir:target"], self.root / "a.json"), syft())


if __name__ == "__main__":
    unittest.main()
