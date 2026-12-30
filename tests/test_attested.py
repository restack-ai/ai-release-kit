import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from releasekit.__main__ import cli
from test_handoff import INVALID
from test_release import EXAMPLE, fake_tools
from tools.example_repos import commit, git

ROOT = Path(__file__).resolve().parents[1]
PRODUCER = ROOT / ".github/workflows/reusable-assurance.yml"
SIGNER = ROOT / ".github/workflows/reusable-attested.yml"
CALLER = ROOT / "templates/caller-attested.yml"
ZIP = "scalar-predictor-v1.0.0-candidate.zip"
SHA = "a" * 64


@unittest.skipUnless(os.name == "posix" and shutil.which("git"), "POSIX and Git required for a candidate")
class BundleSubjectTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        product = self.root / "product"
        shutil.copytree(EXAMPLE, product / "project", copy_function=shutil.copyfile)
        commit(product, "Product")
        git(product, "tag", "v1.0.0")
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("KIT_", "GITHUB_"))}
        with chdir(product), patch.dict(os.environ, clean, clear=True), redirect_stdout(io.StringIO()), \
             patch("releasekit.scanners.run_json", side_effect=fake_tools):
            cli(["--project", "project", "--out", str(self.root), "candidate"])
        self.bundle, self.private = self.root / "candidate/bundle", self.root / "candidate/private"
        self.zip = self.bundle / ZIP
        self.sums = self.bundle / (ZIP + ".sha256")
        self.receipt = self.private / "receipt.json"

    def subject(self):
        done = subprocess.run([sys.executable, "-I", ROOT / "tools/bundle_subject.py", self.root / "candidate"],
                              capture_output=True, text=True)
        return done.returncode, done.stdout

    def replace_zip(self, data):
        self.zip.write_bytes(data)
        self.sums.write_text(f"{hashlib.sha256(data).hexdigest()}  {ZIP}\n")

    def link(self, path):
        path.rename(self.root / "moved")
        path.symlink_to(self.root / "moved")

    def rename(self, name):
        self.zip.rename(self.bundle / name)
        self.sums.write_text(self.sums.read_text().replace(ZIP, name))
        self.sums.rename(self.bundle / (name + ".sha256"))

    def edit_receipt(self, **values):
        self.receipt.write_text(json.dumps(json.loads(self.receipt.read_text()) | values))

    def test_real_candidate(self):
        sha = hashlib.sha256(self.zip.read_bytes()).hexdigest()
        self.assertEqual(self.subject(), (0, f"bundle_name={ZIP}\nbundle_sha256={sha}\n"))

    def test_rejected_candidates(self):
        cases = {
            "swapped ZIP with an updated checksum": lambda: self.replace_zip(b"other"),
            "swapped ZIP": lambda: self.zip.write_bytes(b"other"),
            "receipt of another ZIP": lambda: self.edit_receipt(zip_sha256=SHA),
            "receipt of another version": lambda: self.edit_receipt(version="v1.0.1"),
            "invalid receipt": lambda: self.receipt.write_text("[]"),
            "no receipt": self.receipt.unlink,
            "no checksum": self.sums.unlink,
            "no ZIP": self.zip.unlink,
            "extra ZIP": lambda: (self.bundle / "extra.zip").touch(),
            "extra uppercase ZIP": lambda: (self.bundle / "extra.ZIP").touch(),
            "unreviewed checksum": lambda: (self.bundle / "other.zip.sha256").touch(),
            "wrong product name": lambda: self.rename("other-v1.0.0-candidate.zip"),
            "missing SBOM": lambda: (self.bundle / "sbom.cdx.json").unlink(),
            "changed SBOM": lambda: (self.bundle / "sbom.cdx.json").write_text("{}"),
            "linked SBOM": lambda: self.link(self.bundle / "sbom.cdx.json"),
            "ambiguous receipt": lambda: self.receipt.write_text(
                '{"version":"v0.0.0",' + self.receipt.read_text()[1:]),
            "checksum without a newline": lambda: self.sums.write_text(self.sums.read_text().rstrip()),
            "checksum with an extra line": lambda: self.sums.write_text(self.sums.read_text() * 2),
            "uppercase checksum": lambda: self.sums.write_text(
                self.sums.read_text().replace(ZIP, "").upper().rstrip() + f"  {ZIP}\n"),
            "linked ZIP": lambda: self.link(self.zip),
            "linked checksum": lambda: self.link(self.sums),
            "linked receipt": lambda: self.link(self.receipt),
            "linked bundle": lambda: self.link(self.bundle),
            "linked private folder": lambda: self.link(self.private),
            "ZIP is a named pipe": lambda: (self.zip.unlink(), os.mkfifo(self.zip)),
            "newline in the name": lambda: self.rename("a\nbundle_name=b-v1.0.0-candidate.zip"),
        }
        shutil.copytree(self.root / "candidate", self.root / "original")
        for reason, change in cases.items():
            with self.subTest(reason):
                shutil.rmtree(self.root / "candidate")
                shutil.copytree(self.root / "original", self.root / "candidate")
                moved = self.root / "moved"
                if moved.is_dir():
                    shutil.rmtree(moved)
                else:
                    moved.unlink(missing_ok=True)
                self.assertEqual(self.subject()[0], 0, "fixture must start valid")
                change()
                code, output = self.subject()
                self.assertNotEqual(code, 0)
                self.assertEqual(output, "", "a rejected candidate still named a subject")


@unittest.skipUnless(shutil.which("bash"), "Bash required for workflow steps")
class SigningJobTest(unittest.TestCase):
    VALID = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v1.0.0",
             "ARTIFACT_ID": "7", "BUNDLE_NAME": ZIP, "BUNDLE_SHA256": SHA}

    def run_step(self, step_id, values):
        text = SIGNER.read_text(encoding="utf-8")
        script = re.search(rf"(?s) id: {step_id}\n.*?LC_ALL: C\n +run: \|\n((?: {{10}}[^\n]*\n)+)", text)[1]
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp, "output")
            output.touch()
            env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "GITHUB_OUTPUT": str(output)} | values
            done = subprocess.run(["bash", "-e", "-c", textwrap.dedent(script)], env=env, capture_output=True)
            return done.returncode == 0, output.read_text(encoding="utf-8")

    def test_valid_subject(self):
        self.assertEqual(self.run_step("subject", self.VALID),
                         (True, f"artifact_id=7\nname={ZIP}\ndigest=sha256:{SHA}\n"))

    def test_rejected_subjects(self):
        invalid = {
            "ARTIFACT_ID": [value or "" for value in INVALID.values()],
            "BUNDLE_SHA256": ["", SHA[1:], SHA + "a", SHA.upper(), "sha256:" + SHA, SHA + "\n", "g" * 64],
            "BUNDLE_NAME": ["", "scalar-predictor-v1.0.1-candidate.zip", "scalar-predictor-v1.0.0-demo.zip",
                            "-v1.0.0-candidate.zip", "../" + ZIP, ZIP + "\n", "a\nname=b-v1.0.0-candidate.zip"],
            "GITHUB_EVENT_NAME": ["", "pull_request", "workflow_dispatch"],
            "GITHUB_REF": ["", "refs/heads/v1.0.0", "refs/tags/v1.0.1", "refs/tags/v*"],
        }
        changes = [{key: value} for key, values in invalid.items() for value in values]
        changes.append({"GITHUB_REF": "refs/tags/V1.0.0", "BUNDLE_NAME": "scalar-predictor-V1.0.0-candidate.zip"})
        for change in changes:
            with self.subTest(change):
                self.assertEqual(self.run_step("subject", self.VALID | change), (False, ""))

    def test_ids_are_returned_only_with_a_valid_attestation_id(self):
        self.assertEqual(self.run_step("handoff", {"ARTIFACT_ID": "7", "ATTESTATION_ID": "123456"}),
                         (True, "artifact_id=7\nattestation_id=123456\n"))
        for reason, value in INVALID.items():
            with self.subTest(reason):
                self.assertEqual(self.run_step("handoff", {"ARTIFACT_ID": "7", "ATTESTATION_ID": value or ""}),
                                 (False, ""))


class WiringTest(unittest.TestCase):
    def setUp(self):
        self.signer = SIGNER.read_text(encoding="utf-8")
        self.produce, self.attest = self.signer.split("\njobs:\n")[1].split("\n  attest:\n")

    def test_only_the_signing_job_can_sign(self):
        grant = "    permissions:\n      attestations: write\n      id-token: write\n    runs-on:"
        self.assertIn(grant, self.attest)
        self.assertIn("    permissions:\n      contents: read\n    uses: ./.github/workflows/reusable-assurance.yml\n",
                      self.produce)
        for path in (SIGNER, CALLER):
            self.assertIn("\npermissions: {}\n", path.read_text(encoding="utf-8"))
        for path in {*SIGNER.parent.glob("*.yml"), *CALLER.parent.glob("*.yml")} - {SIGNER, CALLER}:
            with self.subTest(path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r": write|reusable-attested")

    def test_signing_job_starts_for_every_version_tag_push(self):
        condition, = re.findall(r"(?m)^    if: (.+)$", self.attest)
        self.assertEqual(condition, "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')")
        self.assertIn("      candidate_on_tag: true\n", self.produce)
        self.assertNotRegex(self.signer, r"continue-on-error|always\(\)|cancelled\(\)")

    def test_subject_comes_only_from_the_producer(self):
        self.assertNotRegex(self.attest, r"inputs\.|secrets\.|vars\.|github\.event\.")
        self.assertEqual(re.findall(r"(?m)^ +uses: (\S+)", self.attest),
                         ["actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"])
        action = re.search(r"(?m)^        with:\n((?:          .*\n)+)", self.attest)[1]
        self.assertEqual([line.strip() for line in action.splitlines()],
                         ["subject-name: ${{ steps.subject.outputs.name }}",
                          "subject-digest: ${{ steps.subject.outputs.digest }}", "create-storage-record: false"])

    def test_outputs_follow_the_checks(self):
        producer = PRODUCER.read_text(encoding="utf-8")
        for name in ("bundle_name", "bundle_sha256"):
            self.assertIn(f"      {name}: ${{{{ steps.bundle.outputs.{name} }}}}\n", producer)
            self.assertIn(f"value: ${{{{ jobs.scan.outputs.{name} }}}}\n", producer)
            self.assertIn(f"{name.upper()}: ${{{{ needs.produce.outputs.{name} }}}}\n", self.attest)
        self.assertIn("ARTIFACT_ID: ${{ needs.produce.outputs.artifact_id }}\n", self.attest)
        self.assertIn("ARTIFACT_ID: ${{ steps.subject.outputs.artifact_id }}\n", self.attest)
        self.assertIn("ATTESTATION_ID: ${{ steps.sign.outputs.attestation-id }}\n", self.attest)
        for name in ("artifact_id", "attestation_id"):
            self.assertIn(f"      {name}: ${{{{ steps.handoff.outputs.{name} }}}}\n", self.attest)
            self.assertIn(f"value: ${{{{ jobs.attest.outputs.{name} }}}}\n", self.signer)
        step, = [s for s in re.split(r"(?m)^      - ", producer) if "id: bundle\n" in s]
        self.assertIn("if: steps.gate.outputs.candidate == 'true'\n", step)
        self.assertIn('run: python -I tools/bundle_subject.py "$RUNNER_TEMP/result/candidate" >> "$GITHUB_OUTPUT"\n',
                      step)
        self.assertLess(producer.index("id: bundle\n"), producer.index("id: upload\n"))

    def test_template_runs_only_for_version_tags(self):
        self.assertIn("\non:\n  push:\n    tags: ['v*']\n\n", CALLER.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
