import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCER = ROOT / ".github/workflows/reusable-assurance.yml"
CALLER = ROOT / "templates/caller.yml"
INVALID = {
    "missing": None, "empty": "", "blank": " ", "zero": "0", "negative": "-1", "signed": "+1",
    "leading zero": "0123", "decimal point": "1.0", "hex": "0x10", "trailing text": "12x",
    "leading space": " 12", "trailing space": "12 ", "trailing newline": "12\n",
    "two lines": "12\n34", "injected output": "12\nartifact_id=34",
    "full-width digits": "\uff11\uff12", "superscript": "1\u00b2", "Arabic digit": "\u0663",
}


@unittest.skipUnless(shutil.which("bash"), "Bash required for workflow steps")
class HandoffTest(unittest.TestCase):
    def step(self, path):
        steps = re.split(r"(?m)^ {6}- ", path.read_text(encoding="utf-8"))
        found = [s for s in steps if re.search(r"(?m)^ +ARTIFACT_ID:", s)]
        self.assertEqual(len(found), 1, f"{path.name} needs one step that checks ARTIFACT_ID")
        return found[0]

    def run_step(self, path, value):
        step = self.step(path)
        script = re.search(r"(?m)^ {8}run: \|-?\n((?: {10}.*\n|\n)+)", step)
        self.assertIsNotNone(script, f"{path.name} needs an inline script for ARTIFACT_ID")
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp, "output")
            output.touch()
            # A UTF-8 host locale lets Bash ranges match non-ASCII digits unless the step prevents it.
            env = {"PATH": os.environ["PATH"], "LC_ALL": "en_US.UTF-8", "GITHUB_OUTPUT": str(output)}
            env.update(re.findall(r"(?m)^ {10}([A-Z_]+): ['\"]?([\w.-]+)['\"]?$", step))
            if value is not None:
                env["ARTIFACT_ID"] = value
            result = subprocess.run(["bash", "-e", "-c", textwrap.dedent(script[1])],
                                    env=env, capture_output=True)
            return result.returncode, output.read_text(encoding="utf-8")

    def test_valid_id_passes_through_both_checks_exactly_once(self):
        for value in ("1", "10", "4815162342"):
            for path in (PRODUCER, CALLER):
                with self.subTest(value, file=path.name):
                    code, output = self.run_step(path, value)
                    self.assertEqual(code, 0, "valid ID was rejected")
                    self.assertEqual(output, f"artifact_id={value}\n", "expected exactly one output")

    def test_invalid_id_is_rejected_without_an_output(self):
        for path in (PRODUCER, CALLER):
            for reason, value in INVALID.items():
                with self.subTest(reason, file=path.name):
                    code, output = self.run_step(path, value)
                    self.assertNotEqual(code, 0, "invalid ID was accepted")
                    self.assertEqual(output, "", "rejected ID still wrote an output")

    def test_handoff_requires_a_tag_push_and_an_id_from_assurance(self):
        caller = CALLER.read_text(encoding="utf-8")
        handoff = re.search(r"(?m)^  handoff:\n((?:    .*\n)+)", caller)
        self.assertIsNotNone(handoff)
        lines = [line.strip() for line in handoff[1].splitlines()]
        self.assertIn("needs: assurance", lines)
        self.assertIn("permissions: {}", lines)
        condition, = [line.removeprefix("if: ") for line in lines if line.startswith("if: ")]
        self.assertCountEqual([part.strip() for part in condition.split("&&")],
                              ["github.event_name == 'push'", "github.ref_type == 'tag'",
                               "needs.assurance.outputs.artifact_id != ''"])

    def test_each_job_publishes_only_its_checked_id(self):
        workflow = PRODUCER.read_text(encoding="utf-8")
        self.assertIn("value: ${{ jobs.scan.outputs.artifact_id }}", workflow)
        for path, source in ((PRODUCER, "steps.upload.outputs.artifact-id"),
                             (CALLER, "needs.assurance.outputs.artifact_id")):
            with self.subTest(file=path.name):
                step = self.step(path)
                self.assertIn("ARTIFACT_ID: ${{ " + source + " }}", step)
                self.assertRegex(step, r"(?m)^ +LC_ALL: C$")
                step_id = re.search(r"(?m)^ *id: (\S+)", step)
                self.assertIsNotNone(step_id, "the checking step needs an id to publish its output")
                published = re.findall(r"(?m)^ +artifact_id: \$\{\{ *(steps\..+?) *\}\}",
                                       path.read_text(encoding="utf-8"))
                self.assertEqual(published, [f"steps.{step_id[1]}.outputs.artifact_id"],
                                 "the job must publish the ID from its verification step")
