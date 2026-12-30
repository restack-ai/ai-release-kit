import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import NamedTuple

from releasekit.core import encode
from test_release import EXAMPLE, grype, syft
from tools.example_repos import commit, git

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
TAG, OTHER, UPPER = "refs/tags/v1.0.0", "refs/tags/v0.2.1", "refs/tags/V1.0.0"


class Result(NamedTuple):
    success: bool
    output: str
    notice: bool
    commands: list[str]
    directories: list[str]


class Case(NamedTuple):
    name: str
    event: str
    ref: str
    enabled: str
    severity: str | None
    expected: Result


SCANNED = Result(True, "candidate=false", False, ["scan"], ["scan/private"])
DISABLED = Result(True, "candidate=false", True, ["scan"], ["scan/private"])
SCAN_BLOCKED = Result(False, "candidate=false", True, ["scan"], ["scan/private"])
RELEASED = Result(True, "candidate=true", False, ["candidate", "verify"],
                  ["candidate/bundle", "candidate/private"])
REFUSED = Result(False, "candidate=true", False, ["candidate"], [])
STOPPED = Result(False, "candidate=true", False, ["candidate"], ["candidate/private"])

CASES = [
    Case("product tag", "push", TAG, "true", None, RELEASED),
    Case("product tag, other version", "push", OTHER, "true", None, REFUSED),
    Case("product tag, High advisory", "push", TAG, "true", "High", STOPPED),
    Case("kit tag", "push", OTHER, "false", None, DISABLED),
    Case("disabled, tag equal to the product version", "push", TAG, "false", None, DISABLED),
    Case("disabled, High advisory", "push", TAG, "false", "High", SCAN_BLOCKED),
    Case("uppercase tag", "push", UPPER, "true", None, SCANNED),
    Case("other tag name", "push", "refs/tags/release-1", "true", None, SCANNED),
    Case("branch named like a tag", "push", "refs/heads/v1.0.0", "true", None, SCANNED),
    Case("main push", "push", "refs/heads/main", "true", None, SCANNED),
    Case("pull request", "pull_request", "refs/pull/7/merge", "true", None, SCANNED),
    Case("manual run on a tag", "workflow_dispatch", TAG, "true", None, SCANNED),
    Case("manual run on a tag, disabled", "workflow_dispatch", TAG, "false", None, SCANNED),
]


def script(path, body):
    path.parent.mkdir(exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


class WorkflowContractTest(unittest.TestCase):
    def test_kit_opts_in_only_with_a_project_or_sources(self):
        caller = (WORKFLOWS / "assurance.yml").read_text(encoding="utf-8")
        settings = {line.strip() for line in caller.splitlines()}
        self.assertIn("project: ${{ vars.KIT_PROJECT || 'examples/linear' }}", settings)
        self.assertIn("sources: ${{ vars.KIT_SOURCES || '' }}", settings)
        conditions = re.findall(r"(?m)^ +candidate_on_tag: *\$\{\{ *([^}]+)\}\} *$", caller)
        self.assertEqual(len(conditions), 1)
        self.assertCountEqual([part.strip() for part in conditions[0].split("||")],
                              ["vars.KIT_PROJECT != ''", "vars.KIT_SOURCES != ''"])
        template = (ROOT / "templates/caller.yml").read_text(encoding="utf-8")
        self.assertRegex(template, r"(?m)^ +candidate_on_tag: true$")

    def test_reusable_gate_defaults_to_product_tags(self):
        workflow = (WORKFLOWS / "reusable-assurance.yml").read_text(encoding="utf-8")
        declared = re.search(r"(?m)^      candidate_on_tag:\n((?:        .*\n)+)", workflow)
        self.assertIsNotNone(declared)
        self.assertIn("type: boolean", declared[1])
        self.assertIn("default: true", declared[1])
        lines = {line.strip() for line in workflow.splitlines()}
        self.assertIn("KIT_CANDIDATE_ON_TAG: ${{ inputs.candidate_on_tag }}", lines)
        self.assertIn('run: bash "$GITHUB_WORKSPACE/kit/tools/gate-release.sh"', lines)

    def test_only_sealed_evidence_can_be_retained_after_failure(self):
        workflow = (WORKFLOWS / "reusable-assurance.yml").read_text(encoding="utf-8")
        steps = re.split(r"(?m)^      - ", workflow)
        seal, = [step for step in steps if "id: seal\n" in step]
        self.assertIn("if: ${{ !cancelled() && steps.gate.outputs.candidate == 'true' }}", seal)
        for marker in ('validate_bom.py "$RUNNER_TEMP/result/candidate/', "id: upload", "id: handoff"):
            with self.subTest(marker):
                step, = [s for s in steps if marker in s]
                self.assertIn("if: steps.gate.outputs.candidate == 'true'", [s.strip() for s in step.splitlines()])
        upload, = [step for step in steps if "id: upload\n" in step]
        paths = re.findall(r"(?m)^            (\S.*)$", upload)
        self.assertCountEqual(paths, ["${{ runner.temp }}/result/candidate/bundle/" + name
                                      for name in ("*.zip", "*.zip.sha256", "sbom.cdx.json")])

    def test_evidence_upload_requires_a_sealed_archive_even_on_failure(self):
        for name in ("reusable-assurance.yml", "reusable-monitor.yml"):
            with self.subTest(name):
                workflow = (WORKFLOWS / name).read_text(encoding="utf-8")
                steps = re.split(r"(?m)^      - ", workflow)
                retain, = [step for step in steps if "name: sealed-" in step]
                lines = [line.strip() for line in retain.splitlines()]
                self.assertIn("if: ${{ !cancelled() && steps.seal.outputs.sealed == 'true' }}", lines)
                self.assertEqual([line for line in lines if line.startswith("path:")],
                                 ["path: ${{ runner.temp }}/evidence.tar.gpg"])


@unittest.skipUnless(os.name == "posix" and shutil.which("bash") and shutil.which("git"),
                     "POSIX, Bash and Git required for the release gate")
class GateTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.subject = self.root / "subject"
        shutil.copytree(EXAMPLE, self.subject / "project", copy_function=shutil.copyfile)
        self.sha = commit(self.subject, "Product")
        for ref in (TAG, OTHER):
            git(self.subject, "tag", ref.rpartition("/")[2])

    def gate(self, case):
        temp = Path(tempfile.mkdtemp(dir=self.root))
        for tool, report in (("syft", syft()), ("grype", grype(case.severity))):
            (temp / tool).write_bytes(encode(report))
            script(temp / "scanners" / tool, f"exec cat {shlex.quote(str(temp / tool))}\n")
        script(temp / "bin/python", f'echo "$*" >> "$RUNNER_TEMP/commands"\n'
                                    f'exec {shlex.quote(sys.executable)} "$@"\n')
        env = {"PATH": f"{temp / 'bin'}{os.pathsep}{os.environ['PATH']}", "HOME": str(temp),
               "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1", "KIT_PROJECT": "project",
               "KIT_CANDIDATE_ON_TAG": case.enabled, "RUNNER_TEMP": str(temp), "GITHUB_ACTIONS": "true",
               "GITHUB_OUTPUT": str(temp / "output"), "GITHUB_EVENT_NAME": case.event,
               "GITHUB_REF": case.ref, "GITHUB_SHA": self.sha}
        done = subprocess.run(["bash", ROOT / "tools/gate-release.sh"], cwd=self.subject, env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)
        words = (temp / "commands").read_text().split()
        written = sorted(p.relative_to(temp / "result").as_posix() for p in temp.glob("result/*/*"))
        commands = [word for word in words if word in {"scan", "candidate", "verify"}]
        result = Result(done.returncode == 0, (temp / "output").read_text().strip(),
                        "::notice::" in done.stdout, commands, written)
        return result, done.stderr

    def test_events(self):
        for case in CASES:
            with self.subTest(case.name):
                observed, log = self.gate(case)
                self.assertEqual(observed, case.expected, log)


if __name__ == "__main__":
    unittest.main()
