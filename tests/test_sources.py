"""Exercise the pinned-source path with real local commits and no network calls."""
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from releasekit.__main__ import cli
from releasekit.core import GateError, digest, encode, read
from releasekit.sources import _git, fetch_sources, plan
from test_release import EXAMPLE, fake_tools
from tools.example_repos import create, git


@unittest.skipUnless(shutil.which("git"), "Git required")
class SourceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.fixture = Path(cls.temp.name) / "sample"
        with redirect_stdout(io.StringIO()):
            create(cls.fixture)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.base = self.work / "example"
        shutil.copytree(self.fixture, self.base)
        self.repos = self.base / "repos"
        self.runtime = self.repos / "runtime"
        self.model = self.repos / "model"
        self.product = self.base / "product"
        self.config = self.product / "sources.json"
        self.spec = read(self.config)
        self.out = self.base / "result"
        self.flags = ["--sources", str(self.config), "--repos", str(self.repos),
                      "--out", str(self.out)]
        env = patch.dict(os.environ, {"GITHUB_ACTIONS": "false", "KIT_REPOS": "", "KIT_SOURCES": "",
                                      "KIT_APPROVED_SOURCES_SHA256": ""})
        env.start()
        self.addCleanup(env.stop)
        context = redirect_stdout(io.StringIO())
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)

    def rewrite(self):
        self.config.write_bytes(encode(self.spec))

    def pin_runtime(self):
        git(self.runtime, "add", "-A")
        git(self.runtime, "commit", "--quiet", "-m", "Update component")
        self.spec["sources"][0]["commit"] = git(self.runtime, "rev-parse", "HEAD")
        self.rewrite()

    def test_public_zip_matches_single_project(self):
        cli(self.flags + ["demo"])
        single = self.work / "single"
        cli(["--project", str(EXAMPLE), "--out", str(single), "demo"])
        archive = next((self.out / "demo/bundle").glob("*.zip"))
        reference = next((single / "demo/bundle").glob("*.zip"))
        self.assertEqual(digest(archive), digest(reference))
        with ZipFile(archive) as z:
            document = z.read("sbom.cdx.json")
            for s in self.spec["sources"]:
                for key in ("repository", "commit", "review"):
                    self.assertNotIn(s[key].encode(), document)
            self.assertFalse(any("source-map" in file for file in z.namelist()))
        cli(self.flags + ["verify", "--demo", str(archive)])

    def test_pins_ignore_later_commit_and_dirty_tree(self):
        (self.model / "files/weights.json").write_text("new build")
        git(self.model, "add", "-A")
        git(self.model, "commit", "--quiet", "-m", "Different HEAD")
        (self.runtime / "files/predict.py").write_text("uncommitted")
        cli(self.flags + ["demo"])
        with ZipFile(next((self.out / "demo/bundle").glob("*.zip"))) as z:
            for name in ("model/weights.json", "runtime/predict.py"):
                self.assertEqual(z.read("payload/" + name), (EXAMPLE / "payload" / name).read_bytes())

    def test_descriptor_in_subdirectory(self):
        folder = self.runtime / "dist/runtime"
        folder.mkdir(parents=True)
        for name in ("component.json", "files"):
            (self.runtime / name).rename(folder / name)
        (self.runtime / "unrelated.py").write_text("unused")
        self.spec["sources"][0]["path"] = "dist/runtime"
        self.pin_runtime()
        cli(self.flags + ["check"])

    def test_commit_and_path_validation(self):
        for key, value in (("id", "../wrong"), ("id", "CON"), ("commit", "main"),
                           ("commit", "f" * 12), ("review", ""), ("repository", "https://other"),
                           ("repository", "example/repo.git"), ("path", "../unsafe"),
                           ("path", "safe//unsafe"), ("path", "/absolute")):
            with self.subTest(value=value):
                self.spec = read(self.fixture / "product/sources.json")
                self.spec["sources"][0][key] = value
                self.rewrite()
                with self.assertRaises(GateError):
                    plan(self.config)

    def test_collision(self):
        self.spec["sources"][1]["id"] = "RUNTIME"
        self.rewrite()
        with self.assertRaisesRegex(GateError, "duplicate"):
            cli(self.flags + ["demo"])

    def test_pinned_tree_is_not_a_commit(self):
        self.spec["sources"][0]["commit"] = git(self.runtime, "rev-parse", "HEAD^{tree}")
        self.rewrite()
        with self.assertRaisesRegex(GateError, "commit object"):
            cli(self.flags + ["check"])

    def test_wrong_origin(self):
        git(self.model, "remote", "set-url", "origin", "https://github.com/example/unrelated.git")
        with self.assertRaisesRegex(GateError, "origin"):
            cli(self.flags + ["demo"])

    def test_wrong_version(self):
        self.spec["sources"][1]["version"] = "2.0"
        self.rewrite()
        with self.assertRaisesRegex(GateError, "version"):
            cli(self.flags + ["demo"])

    def test_component_file_drift(self):
        (self.runtime / "files/extra.bin").write_bytes(b"unlisted")
        self.pin_runtime()
        with self.assertRaisesRegex(GateError, "pinned file"):
            cli(self.flags + ["demo"])
        self.assertFalse(self.out.exists())

    def test_pointer_is_not_materialized_data(self):
        (self.runtime / "files/predict.py").write_text("version https://git-lfs.github.com/spec/v1\n")
        self.pin_runtime()
        with self.assertRaisesRegex(GateError, "Git LFS"):
            cli(self.flags + ["check"])

    def test_git_symlink_rejected(self):
        try:
            (self.runtime / "files/link").symlink_to("../component.json")
        except OSError:
            self.skipTest("symlinks unavailable")
        self.pin_runtime()
        with self.assertRaisesRegex(GateError, "symlinks"):
            cli(self.flags + ["demo"])

    def test_lock_cannot_refresh_committed_bytes(self):
        with self.assertRaisesRegex(GateError, "source repository"):
            cli(self.flags + ["lock"])

    def test_tagged_parent_receipt(self):
        warning = io.StringIO()
        with patch("releasekit.scanners.run_json", side_effect=fake_tools), redirect_stderr(warning):
            cli(self.flags + ["candidate"])
        self.assertIn("No approved sources.json digest", warning.getvalue())
        private = self.out / "candidate/private"
        receipt = read(private / "receipt.json")
        self.assertFalse(receipt["sources_pin_verified"])
        self.assertEqual(receipt["commit"], git(self.product, "rev-parse", "HEAD"))
        self.assertEqual(receipt["source_map_sha256"], digest(private / "source-map.json"))
        self.assertEqual(receipt["sources_sha256"], digest(self.config))
        for expected, actual in zip(self.spec["sources"], read(private / "source-map.json")["components"]):
            self.assertEqual(expected["commit"], actual["commit"])
            self.assertEqual(expected["review"], actual["review"])

    def test_review_reference_change_requires_a_new_approved_digest(self):
        approved = digest(self.config)
        self.spec["sources"][0]["review"] = "UNVERIFIED"
        self.rewrite()
        git(self.product, "add", "sources.json")
        git(self.product, "commit", "--quiet", "-m", "Change review reference")
        git(self.product, "tag", "-f", self.spec["version"])
        with patch.dict(os.environ, {"KIT_APPROVED_SOURCES_SHA256": approved}), \
             patch("releasekit.scanners.run_json", side_effect=fake_tools):
            with self.assertRaisesRegex(GateError, "approved sources"):
                cli(self.flags + ["candidate"])
            self.assertFalse((self.out / "candidate").exists())
            os.environ["KIT_APPROVED_SOURCES_SHA256"] = digest(self.config)
            cli(self.flags + ["candidate"])
        receipt = read(self.out / "candidate/private/receipt.json")
        self.assertTrue(receipt["sources_pin_verified"])
        self.assertEqual(receipt["sources_sha256"], digest(self.config))

    def test_parent_change_during_scan(self):
        def changed(tool, args, dest):
            self.spec["sources"][0]["review"] = "changed"
            self.rewrite()
            return fake_tools(tool, args, dest)
        with patch("releasekit.scanners.run_json", side_effect=changed), \
             patch.dict(os.environ, KIT_APPROVED_SOURCES_SHA256=digest(self.config)):
            with self.assertRaisesRegex(GateError, "changed after assembly"):
                cli(self.flags + ["candidate"])
        self.assertFalse((self.out / "candidate/bundle").exists())

    def test_central_policy_applies(self):
        policy = read(self.product / "policy.json")
        policy["allowed_licenses"] = ["MIT"]
        (self.product / "policy.json").write_bytes(encode(policy))
        with self.assertRaisesRegex(GateError, "license"):
            cli(self.flags + ["check"])

    def test_export_contract(self):
        dest = self.work / "build"
        flags = ["--project", str(EXAMPLE), "export-component", "model", "--dest", str(dest)]
        cli(flags)
        self.assertEqual(read(dest / "component.json"), read(self.model / "component.json"))
        with self.assertRaises(GateError):
            cli(flags)

    def test_fetch_builds_unchecked_out_repos(self):
        # Substitute the network transport with local Git objects. Keep fetch validation live.
        def local_fetch(repo, *args, **kwargs):
            if args[0] == "fetch":
                self.assertIn("--no-recurse-submodules", args)
                self.assertIn("--no-tags", args)
                upstream = self.repos / repo.name
                self.assertEqual(args[-1], git(upstream, "rev-parse", "HEAD"))
                shutil.copytree(upstream / ".git/objects", repo / ".git/objects", dirs_exist_ok=True)
                return b""
            return _git(repo, *args, **kwargs)
        dest = self.work / "objects"
        with patch("releasekit.sources._git", side_effect=local_fetch):
            fetch_sources(self.config, dest)
        self.assertFalse((dest / "model/files").exists())
        with patch.dict(os.environ, {"KIT_SOURCES": str(self.config), "KIT_REPOS": str(dest)}):
            cli(["check"])

    def test_fetch_fails_closed(self):
        dest = self.work / "aborted"
        with patch("releasekit.sources._git", side_effect=subprocess.CalledProcessError(1, "git")):
            with self.assertRaises(subprocess.CalledProcessError):
                fetch_sources(self.config, dest)
        self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main()
