"""Check onboarding, alternative component types and strict CI behavior."""
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from releasekit.__main__ import cli
from releasekit.bundle import make_bom
from releasekit.core import GateError, digest, encode, load_project, read
from releasekit.scanners import run_json
from test_release import EXAMPLE, fake_tools, syft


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
            with self.assertRaisesRegex(GateError, "No supported releases enrolled"):
                cli(self.args + ["monitor", "--require-enrolled"])
        self.assertFalse((self.root / "output/monitor").exists())

    def test_required_monitor_scans_enrolled_release(self):
        folder = self.root / "supported"
        folder.mkdir()
        bom = folder / "release.cdx.json"
        bom.write_bytes(encode(make_bom(load_project(self.project)[0], "candidate")))
        (folder / "index.json").write_bytes(encode({bom.name: digest(bom)}))
        with chdir(self.root), redirect_stdout(io.StringIO()), \
             patch("releasekit.scanners.run_json", side_effect=fake_tools):
            cli(self.args + ["monitor", "--require-enrolled"])
        self.assertEqual(read(self.root / "output/monitor/release.cdx.json.review.json"), [])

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
