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
REUSABLE = ROOT / ".github/workflows/reusable-monitor.yml"
CALLERS = (ROOT / ".github/workflows/monitor.yml", ROOT / "templates/caller-monitor.yml")
MONITOR = ["-P", "-m", "releasekit", "--out", "{temp}/result", "monitor"]


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX and Bash required for workflow steps")
class RecheckTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.subject = self.root / "subject"
        for name in ("subject", "outside"):
            for path in ("project/policy.json", "product/sources.json", "product/policy.json",
                         "supported/index.json", "security/reviews/vex.json"):
                self.touch(self.root / name / path)
        python = self.root / "bin/python"
        self.touch(python)
        python.write_text(f'#!/bin/sh\n[ "$1" != -I ] || exec "{sys.executable}" "$@"\n'
                          'printf "%s\\0" "$@" >> "$RUNNER_TEMP/commands"\nexit "${CLI_EXIT:-0}"\n')
        python.chmod(0o755)

    def touch(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def recheck(self, cli_exit=0, **inputs):
        """Run the real step with the workflow's own env mapping and a fake kit CLI."""
        steps = re.split(r"(?m)^ {6}- ", REUSABLE.read_text(encoding="utf-8"))
        step, = [s for s in steps if "id: recheck\n" in s]
        script = re.search(r"(?m)^ {8}run: \|\n((?: {10}.*\n|\n)+)", step)[1]
        temp = Path(tempfile.mkdtemp(dir=self.root))
        inputs = {"project": "project", "sources": "", "vex": "", "require_enrolled": "false"} | inputs
        env = {name: inputs[value] for name, value in
               re.findall(r"(?m)^ {10}(\w+): \$\{\{ inputs\.(\w+) \}\}$", step)}
        env |= {"PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(temp),
                "CLI_EXIT": str(cli_exit)}
        done = subprocess.run(["bash", "-e", "-c", textwrap.dedent(script)], cwd=self.subject, env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)
        log = temp / "commands"
        args = log.read_text().split("\0")[:-1] if log.exists() else None
        return done, args, [value.format(temp=temp) for value in MONITOR]

    def assert_runs(self, *options, **inputs):
        done, args, command = self.recheck(**inputs)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(args, command + list(options))

    def assert_refused(self, **inputs):
        done, args, _ = self.recheck(**inputs)
        self.assertNotEqual(done.returncode, 0)
        self.assertIsNone(args, "the kit must not start")
        self.assertNotIn("Traceback", done.stderr)
        for value in inputs.values():
            if value.strip(" ./"):
                self.assertNotIn(value, done.stdout + done.stderr)

    def test_options_reach_the_monitor_command(self):
        vex = "security/reviews/vex.json"
        self.touch(self.subject / "policy.json")
        self.assert_runs()
        self.assert_runs(project=".")
        self.assert_runs("--require-enrolled", require_enrolled="true")
        self.assert_runs(f"--vex={vex}", vex=vex)
        self.assert_runs(f"--vex=./{vex}", vex=f"./{vex}")
        self.assert_runs("--require-enrolled", f"--vex={vex}", vex=vex, require_enrolled="true",
                         project="", sources="product/sources.json")

    def test_monitor_failure_fails_the_step(self):
        done, args, command = self.recheck(cli_exit=3, vex="security/reviews/vex.json")
        self.assertEqual(done.returncode, 3)
        self.assertEqual(args, command + ["--vex=security/reviews/vex.json"])

    def test_shell_and_option_syntax_in_a_path_stays_literal(self):
        for name in ("$(touch pwned).json", "`touch pwned`.json", "a; touch pwned #.json", "a b.json",
                     "*.json", "'\".json", "--help.json", "${HOME}.json", "a && exit.json"):
            with self.subTest(name):
                self.assert_refused(vex=name)
                self.touch(self.subject / name)
                self.assert_runs(f"--vex={name}", vex=name)
                self.assertFalse((self.subject / "pwned").exists())

    def test_rejected_vex_paths(self):
        (self.subject / "folder.json").mkdir()
        self.touch(self.subject / "security/vex.txt")
        cases = {
            "absolute": str(self.subject / "security/reviews/vex.json"),
            "outside": "../outside/security/reviews/vex.json",
            "returns to the checkout": "../subject/security/reviews/vex.json",
            "inner parent": "security/../security/reviews/vex.json",
            "directory": "folder.json", "checkout root": ".", "missing": "security/missing.json",
            "below a file": "security/vex.txt/vex.json", "blank": " ", "suffix": "security/vex.txt",
            "too long": "x" * 300 + ".json",
        }
        for reason, vex in cases.items():
            with self.subTest(reason):
                self.assert_refused(vex=vex)

    def test_control_characters_are_refused_even_in_existing_paths(self):
        for name in ("a\n::warning::b", "a\rb", "a\x1bb", "a\x7fb", "a\u202eb"):
            with self.subTest(name):
                self.touch(self.subject / name / "policy.json")
                self.touch(self.subject / name / "file.json")
                for inputs in ({"project": name}, {"sources": f"{name}/file.json"}, {"vex": f"{name}/file.json"}):
                    self.assert_refused(**inputs)

    def test_rejected_project_and_sources_paths(self):
        self.touch(self.subject / "policy.json")
        for reason, inputs in {
            "no path": {"project": ""},
            "absolute project": {"project": str(self.subject / "project")},
            "outside project": {"project": "../outside/project"},
            "inner parent": {"project": "project/../project"},
            "missing project": {"project": "absent"},
            "no policy": {"project": "security"},
            "sources directory": {"sources": "product"},
            "outside sources": {"sources": "../outside/product/sources.json"},
            "missing sources": {"sources": "product/absent.json"},
        }.items():
            with self.subTest(reason):
                self.assert_refused(**inputs)

    def test_missing_support_index(self):
        (self.subject / "supported/index.json").unlink()
        self.assert_refused()

    def test_rejected_links(self):
        inputs = {"sources": "product/sources.json", "vex": "security/reviews/vex.json"}
        shutil.copytree(self.subject, self.root / "valid")
        for name in ("project", "project/policy.json", "product", "product/policy.json", "product/sources.json",
                     "supported", "supported/index.json", "security", "security/reviews", "security/reviews/vex.json"):
            selected = {"project": "project"} if name.startswith("project") else inputs
            for reason, target in (("outside", self.root / "outside" / name), ("inside", self.subject / "copy" / name),
                                   ("loop", Path(name).name), ("dangling", "absent")):
                with self.subTest(name, target=reason):
                    shutil.rmtree(self.subject)
                    shutil.copytree(self.root / "valid", self.subject)
                    shutil.copytree(self.root / "valid", self.subject / "copy")
                    self.assertEqual(self.recheck(**selected)[0].returncode, 0, "fixture must start valid")
                    path = self.subject / name
                    path.rename(self.subject / "moved")
                    path.symlink_to(target)
                    self.assert_refused(**selected)


class WiringTest(unittest.TestCase):
    def test_vex_is_optional_and_forwarded_from_the_caller_variable(self):
        text = REUSABLE.read_text(encoding="utf-8")
        declared = re.search(r"(?m)^      vex:\n((?:        .*\n)+)", text)[1]
        lines = [line.strip() for line in declared.splitlines()]
        self.assertIn("type: string", lines)
        self.assertIn("default: ''", lines)
        self.assertNotIn("required: true", lines)
        self.assertEqual(text.count("inputs.vex"), 1, "only the recheck env may read the input")
        for caller in CALLERS:
            with self.subTest(caller.name):
                self.assertEqual(re.findall(r"(?m)^ +vex: (.+)$", caller.read_text(encoding="utf-8")),
                                 ["${{ vars.KIT_VEX || '' }}"])


if __name__ == "__main__":
    unittest.main()
