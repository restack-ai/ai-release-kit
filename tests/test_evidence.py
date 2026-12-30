"""Exercise the hosted runner's optional evidence export with local files."""
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "tools/seal-evidence.sh"


@unittest.skipUnless(shutil.which("bash"), "Bash required for workflow helpers")
class EvidenceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.private = self.root / "result/candidate/private"
        self.private.mkdir(parents=True)
        (self.private / "receipt.json").write_bytes(b'{"review": "internal"}')
        self.output = self.root / "outputs"
        self.output.touch()
        self.archive = self.root / "evidence.tar.gpg"

    def seal(self, key="", target=None):
        env = dict(os.environ, RUNNER_TEMP=str(self.root), GITHUB_OUTPUT=str(self.output),
                   KIT_EVIDENCE_PUBLIC_KEY=key)
        return subprocess.run(["bash", SCRIPT, target or self.private], env=env,
                              capture_output=True, text=True)

    def test_no_recipient_warns_without_exporting(self):
        result = self.seal()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::", result.stdout + result.stderr)
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.output.read_text(), "")

    def test_bad_key_never_publishes(self):
        result = self.seal("-----BEGIN PGP PUBLIC KEY BLOCK-----\ninvalid")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.output.read_text(), "")

    def test_no_evidence_to_export(self):
        result = self.seal(target=self.root / "result/monitor")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.output.read_text(), "")

    @unittest.skipUnless(all(shutil.which(x) for x in ("gpg", "gpgconf", "tar")),
                         "GnuPG and tar required for the round trip")
    def test_only_sealed_evidence_is_staged(self):
        home = self.root / "keys"
        home.mkdir(mode=0o700)
        gpg = ["gpg", "--no-options", "--homedir", str(home), "--batch"]
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                        capture_output=True)
        subprocess.run([*gpg, "--pinentry-mode", "loopback", "--passphrase", "",
                        "--quick-generate-key", "Test <qa@example.invalid>", "future-default",
                        "default", "1d"], check=True, capture_output=True)
        key = subprocess.check_output([*gpg, "--armor", "--export"], text=True)
        result = self.seal(key)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text().strip(), "sealed=true")
        self.assertNotIn(b"internal", self.archive.read_bytes())
        data = subprocess.check_output([*gpg, "--decrypt", self.archive], stderr=subprocess.PIPE)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            files = {Path(p.name).as_posix(): archive.extractfile(p).read()
                     for p in archive if p.isfile()}
        self.assertEqual(files, {"receipt.json": b'{"review": "internal"}'})
