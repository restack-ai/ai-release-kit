import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
PRODUCER = WORKFLOWS / "reusable-assurance.yml"
FETCH = "-P -m releasekit fetch-sources --dest "


def steps(path):
    return re.split(r"(?m)^ {6}- ", path.read_text(encoding="utf-8"))


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX and Bash required for workflow steps")
class PreflightTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.subject = self.root / "subject"
        (self.subject / "project").mkdir(parents=True)
        (self.subject / "sources.json").touch()
        self.store = self.make_store(self.subject / "review/store")
        self.make_store(self.root / "outside")
        python = self.root / "bin/python"
        python.parent.mkdir()
        python.write_text('#!/bin/sh\necho "$*" >> "$RUNNER_TEMP/commands"\n'
                          f'[ "$1" = -I ] || exit 0\nexec "{sys.executable}" "$@"\n')
        python.chmod(0o755)

    def make_store(self, path):
        for name in ("pins", "blobs"):
            (path / name).mkdir(parents=True)
            (path / name / "record").touch()
        return path

    def prepare(self, pins, **settings):
        step, = [s for s in steps(PRODUCER) if s.startswith("&prepare\n")]
        script = re.search(r"(?m)^ {8}run: \|\n((?: {10}.*\n|\n)+)", step)[1]
        temp = Path(tempfile.mkdtemp(dir=self.root))
        env = {"PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(temp),
               "GITHUB_ENV": str(temp / "env"), "KIT_PROJECT": "project", "KIT_SOURCES": "",
               "KIT_PINS": pins} | settings
        done = subprocess.run(["bash", "-e", "-c", textwrap.dedent(script)], cwd=self.subject, env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)
        commands = (temp / "commands").read_text().splitlines()
        return done, commands, temp

    def link(self, path, target):
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
        path.symlink_to(target)

    def test_accepted_stores(self):
        shutil.copytree(self.store, self.subject / "no blobs")
        shutil.rmtree(self.subject / "no blobs/blobs")
        for pins in ("", "review/store", "./review/store/", "no blobs"):
            with self.subTest(pins):
                done, commands, _ = self.prepare(pins)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(commands, ["-I -"], "single-project mode must not fetch anything")

    def test_rejected_paths_stop_before_any_fetch(self):
        (self.subject / "empty").mkdir()
        (self.subject / "file").touch()
        (self.subject / "pins").mkdir()
        cases = {
            "absolute": str(self.store), "parent": "../outside", "returns to the checkout": "../subject/review/store",
            "inner parent": "review/../review/store", "checkout root": ".", "missing": "missing", "blank": " ",
            "file": "file", "no pins folder": "empty",
        }
        for reason, pins in cases.items():
            with self.subTest(reason):
                self.assert_refused(pins)

    def assert_refused(self, pins):
        done, commands, temp = self.prepare(pins, KIT_SOURCES="sources.json")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("model_pins", done.stderr)
        self.assertEqual(commands, ["-I -"])
        self.assertFalse((temp / "env").exists())

    def test_rejected_links(self):
        inside = self.make_store(self.subject / "other")
        cases = {
            "store": ("review/store", self.root / "outside"),
            "store, target in the checkout": ("review/store", inside),
            "ancestor": ("review", self.subject / "moved"),
            "pins folder": ("review/store/pins", self.root / "outside/pins"),
            "pins folder, target in the checkout": ("review/store/pins", inside / "pins"),
            "blobs folder": ("review/store/blobs", self.root / "outside/blobs"),
            "pin": ("review/store/pins/record", self.root / "outside/pins/record"),
            "blob": ("review/store/blobs/record", inside / "blobs/record"),
            "dangling blobs folder": ("review/store/blobs", "missing"),
            "loop": ("review/store", "store"),
        }
        shutil.copytree(self.subject / "review", self.subject / "moved")
        for reason, (path, target) in cases.items():
            with self.subTest(reason):
                review = self.subject / "review"
                review.unlink() if review.is_symlink() else shutil.rmtree(review)
                shutil.copytree(self.subject / "moved", review)
                self.assertEqual(self.prepare("review/store")[0].returncode, 0, "fixture must start valid")
                self.link(self.subject / path, target)
                self.assert_refused("review/store")

    def test_project_and_sources_rules_are_unchanged(self):
        for pins in ("", "review/store"):
            with self.subTest(pins):
                done, commands, temp = self.prepare(pins, KIT_SOURCES="sources.json")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(commands, ["-I -", f"{FETCH}{temp}/repos"])
                self.assertEqual((temp / "env").read_text(), f"KIT_REPOS={temp}/repos\n")
                for project in ("", "../outside", str(self.store), "missing"):
                    self.assertNotEqual(self.prepare(pins, KIT_PROJECT=project)[0].returncode, 0, project)


class WiringTest(unittest.TestCase):
    def test_input_is_an_optional_string(self):
        for name in ("reusable-assurance.yml", "reusable-attested.yml"):
            with self.subTest(name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                declared = re.search(r"(?m)^      model_pins:\n((?:        .*\n)+)", text)[1]
                lines = [line.strip() for line in declared.splitlines()]
                self.assertIn("type: string", lines)
                self.assertIn("default: ''", lines)
                self.assertNotIn("required: true", lines)

    def test_callers_forward_the_input(self):
        for name, value in (("assurance.yml", "vars.KIT_PINS || ''"),
                            ("reusable-attested.yml", "inputs.model_pins")):
            with self.subTest(name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertEqual(re.findall(r"(?m)^      model_pins: \$\{\{ (.+) \}\}$", text), [value])

    def test_store_reaches_exactly_the_steps_with_shared_settings(self):
        text = PRODUCER.read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"(?m)^ +KIT_PINS: (.+)$", text), ["${{ inputs.model_pins }}"])
        self.assertEqual(text.count("inputs.model_pins"), 1)
        shared, = [s for s in steps(PRODUCER) if "env: &settings\n" in s]
        self.assertIn("          KIT_PINS: ${{ inputs.model_pins }}\n", shared)
        users = [s for s in steps(PRODUCER) if "env: *settings\n" in s]
        self.assertEqual([next(c for c in ("demo", "gate-release.sh") if c in s) for s in users],
                         ["demo", "gate-release.sh"])


if __name__ == "__main__":
    unittest.main()
