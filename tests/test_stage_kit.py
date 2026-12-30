import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION = Path(".github/actions/stage-kit")
PARTS = (".github/workflows", "examples/linear", "releasekit", "templates", "tests", "tools")


@unittest.skipUnless(shutil.which("bash"), "Bash required for workflow helpers")
class StageKitTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="stage kit ")
        self.addCleanup(temp.cleanup)
        self.download = Path(temp.name) / "actions/example/kit"
        self.workspace = Path(temp.name) / "work space"
        self.kit = self.workspace / "kit"
        self.workspace.mkdir()
        shutil.copytree(ROOT / ACTION, self.download / ACTION)
        for part in PARTS:
            (self.download / part).mkdir(parents=True)
            (self.download / part / "content.txt").write_text(part)

    def stage(self, **changes):
        env = {"PATH": os.environ["PATH"], "KIT_REPO": "example/kit", "KIT_SHA": "a" * 40,
               "GITHUB_ACTION_PATH": str(self.download / ACTION),
               "GITHUB_WORKSPACE": str(self.workspace), **changes}
        return subprocess.run(["bash", self.download / ACTION / "stage.sh"], env=env,
                              cwd=self.workspace, capture_output=True, text=True)

    def test_whole_download_is_copied_without_git(self):
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)

        def files(root):
            return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}

        self.assertEqual(files(self.kit), files(self.download))
        self.assertFalse(self.kit.is_symlink())

    def test_incomplete_download_rejected(self):
        for part in PARTS:
            with self.subTest(part=part):
                (self.download / part).rename(self.download / "moved")
                self.assertNotEqual(self.stage().returncode, 0)
                self.assertFalse(self.kit.exists())
                (self.download / "moved").rename(self.download / part)

    def test_missing_download_rejected(self):
        self.assertNotEqual(self.stage(GITHUB_ACTION_PATH=str(self.workspace / "absent")).returncode, 0)
        self.assertFalse(self.kit.exists())

    def test_existing_kit_is_left_alone(self):
        outside = self.workspace / "outside"
        self.kit.mkdir()
        (self.kit / "mine.txt").write_text("caller")
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertEqual([p.name for p in self.kit.iterdir()], ["mine.txt"])
        shutil.rmtree(self.kit)
        self.kit.symlink_to(outside)
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertFalse(outside.exists())

    def test_missing_workflow_identity_rejected(self):
        for change in ({"KIT_REPO": ""}, {"KIT_SHA": ""}, {"KIT_SHA": "main"},
                       {"KIT_SHA": "a" * 39}, {"KIT_SHA": "a" * 41}):
            with self.subTest(change=change):
                self.assertNotEqual(self.stage(**change).returncode, 0)
                self.assertFalse(self.kit.exists())

    def test_workflows_use_the_action_of_their_own_repository(self):
        for name in ("reusable-assurance.yml", "reusable-monitor.yml"):
            text = (ROOT / ".github/workflows" / name).read_text()
            self.assertEqual(re.findall(r"(?m)^ +uses: (\S*stage-kit\S*)", text), ["$/.github/actions/stage-kit"])
            inputs = {line.strip() for line in text.splitlines()}
            self.assertIn("repository: ${{ job.workflow_repository }}", inputs)
            self.assertIn("sha: ${{ job.workflow_sha }}", inputs)


if __name__ == "__main__":
    unittest.main()
