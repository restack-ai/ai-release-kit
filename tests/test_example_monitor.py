import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from releasekit.triage import read_snapshot
from releasekit.vex import assess
from tools.example_repos import commit, git

ROOT = Path(__file__).resolve().parents[1]


class ExampleMonitorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def run_example(self, dest):
        return subprocess.run([sys.executable, str(ROOT / "tools" / "example_monitor.py"), str(dest)],
                              cwd=self.root, capture_output=True, text=True)

    def files(self):
        return {p.relative_to(self.root).as_posix(): p.read_bytes()
                for p in self.root.rglob("*") if p.is_file()}

    def test_private_review_stays_out_of_git(self):
        (self.root / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
        commit(self.root, "Initialize the example checkout")
        for name in ("private/next.openvex.json", "security/product.openvex.json"):
            path = self.root / name
            path.parent.mkdir()
            path.write_text("{}")
        git(self.root, "add", "-A")
        self.assertEqual(git(self.root, "diff", "--cached", "--name-only"),
                         "security/product.openvex.json")

    def test_example_is_a_valid_partial_review(self):
        result = self.run_example("out/try me")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        dest = self.root / "out" / "try me"
        self.assertEqual({p.name for p in dest.iterdir()}, {"evidence", "review.openvex.json"})
        self.assertIn("DEMO ONLY", result.stdout)
        command = next(line for line in result.stdout.splitlines() if line.startswith("python3"))
        self.assertEqual(shlex.split(command), [
            "python3", "-m", "releasekit", "--out", "out/try me", "dashboard",
            "out/try me/evidence", "--vex", "out/try me/review.openvex.json"])
        self.assertIn("out/try me/dashboard/dashboard.html", result.stdout)

        now = datetime.now(timezone.utc)
        for later in (timedelta(), timedelta(days=60)):
            with self.subTest(later=later):
                threshold, releases = read_snapshot(dest / "evidence")
                vex, draft, reviewed = assess(releases, dest / "review.openvex.json", now + later)
                self.assertEqual(threshold, "High")
                self.assertEqual((vex["state"], vex["unmatched"]), ("accepted", []))
                self.assertIsNotNone(reviewed)
                self.assertEqual({r["name"].removesuffix(".cdx.json"): r["result"] for r in releases}, {
                    "fernwick-chat-2.0": "blocking", "fernwick-chat-2.1": "blocking",
                    "pebblecast-speech-1.4": "blocking", "quillmoor-search-3.2": "review",
                    "tidewren-vision-0.9": "clean"})
                self.assertEqual({r["grype"] for r in releases}, {"demo"})
                hits = [hit for r in releases for hit in r["findings"]]
                self.assertEqual(Counter(hit["status"] for hit in hits), {
                    "unreviewed": 5, "affected": 3, "not_affected": 3, "fixed": 1,
                    "under_investigation": 1})
                self.assertEqual(len(draft["statements"]), len(hits))
                self.assertEqual({hit["severity"] for hit in hits},
                                 {"Critical", "High", "Medium", "Low", "Negligible", "Unknown"})
                for hit in hits:
                    self.assertRegex(hit["id"], r"\ADEMO-2026-[0-9]{3}\Z")
                    self.assertTrue(re.match(r"pkg:[a-z]+/demo-", hit["purl"]), hit["purl"])

    def test_output_with_parent_steps_only_creates_the_requested_directory(self):
        self.assertEqual(self.run_example("unused/../example").returncode, 0)
        self.assertEqual([p.name for p in self.root.iterdir()], ["example"])

    def test_existing_or_supported_destination_is_left_alone(self):
        self.assertEqual(self.run_example("try").returncode, 0)
        (self.root / "empty").mkdir()
        (self.root / "file").write_text("keep")
        (self.root / "link").symlink_to("missing")
        before = self.files()
        inside = ROOT / "supported" / "example-monitor-test"
        for dest in ("try", "empty", "file", "link", inside):
            with self.subTest(dest=dest):
                result = self.run_example(dest)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(result.stderr.startswith("STOP: "), result.stderr)
        self.assertEqual(self.files(), before)
        self.assertEqual(list((self.root / "empty").iterdir()), [])
        self.assertFalse((self.root / "missing").exists())
        self.assertFalse(inside.exists())


if __name__ == "__main__":
    unittest.main()
