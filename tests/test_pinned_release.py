import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

from releasekit import cosign
from releasekit.__main__ import cli
from releasekit.core import GateError, digest, encode, read, sha
from releasekit.scanners import run_json
from test_gate import script
from test_provenance import PRODUCT, TAG, edit, fake_sign, fake_verify
from test_release import EXAMPLE, ROOT, fake_tools, grype, syft
from tools.example_repos import commit, create, git

LAYOUTS = ("single", "multi")
WEIGHTS = (EXAMPLE / "payload/model/weights.json").read_bytes()
PIN = {"nonce": "a1" * 32, "ref": "models:/private-scorer/7", "origin_sha256": "b2" * 32,
       "tracking_sha256": "d4" * 32, "source_id": "m-" + "c3" * 16, "path": "export/scorer.json", "weights": "weights.json",
       "size": len(WEIGHTS), "sha256": sha(WEIGHTS), "license": "apache-2.0", "digest_basis": "reviewer"}
UNCHECKED = "Private registry pins were not checked"
NO_NETWORK = """
import runpy, sys

def refuse(event, args):
    if event == "import" and args[0] in ("socket", "_socket"):
        raise RuntimeError("network module loaded")

sys.addaudithook(refuse)
runpy.run_module(sys.argv.pop(1), run_name="__main__", alter_sys=True)
"""


@unittest.skipUnless(shutil.which("git"), "Git required")
class PinnedReleaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.fixture = Path(temp.name) / "fixture"
        with redirect_stdout(io.StringIO()):
            create(cls.fixture)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.output, self.errors = io.StringIO(), io.StringIO()
        adapter = SimpleNamespace(sign=fake_sign, verify=fake_verify)
        for context in (redirect_stdout(self.output), redirect_stderr(self.errors), patch.dict(os.environ),
                        patch("releasekit.cosign", adapter),
                        patch("releasekit.scanners.run_json", side_effect=fake_tools)):
            context.__enter__()
            self.addCleanup(context.__exit__, None, None, None)
        for name in [n for n in os.environ if n.startswith(("GITHUB_", "KIT_"))]:
            del os.environ[name]
        shutil.copytree(self.fixture, self.work / "multi")
        self.project = self.work / "single/project"
        shutil.copytree(EXAMPLE, self.project, copy_function=shutil.copyfile)
        self.model, self.product = self.work / "multi/repos/model", self.work / "multi/product"
        self.local = {"single": self.project / "payload/model", "multi": self.model / "files"}
        self.flags = {"single": ["--project", str(self.project)],
                      "multi": ["--sources", str(self.product / "sources.json"),
                                "--repos", str(self.work / "multi/repos")]}
        self.store = self.work / "store"
        self.blob = self.store / "blobs" / PIN["sha256"]
        for folder in ("pins", "blobs"):
            (self.store / folder).mkdir(parents=True)
        self.blob.write_bytes(WEIGHTS)
        commit(self.project.parent, "Product")
        self.select()

    def select(self, *, local=None, **changes):
        pin = {**PIN, **changes}
        self.record = self.store / "pins" / (sha(encode(pin)) + ".json")
        self.record.write_bytes(encode(pin))

        def bind(component):
            component["files"].pop(component["model"]["weights"])
            component["files"][pin["weights"]] = pin["sha256"]
            component["model"].update(weights=pin["weights"], revision="pin-sha256:" + self.record.stem)

        for folder in self.local.values():
            (folder / "weights.json").unlink(missing_ok=True)
            if local is not None:
                (folder / pin["weights"]).parent.mkdir(exist_ok=True)
                (folder / pin["weights"]).write_bytes(local)
        edit(self.project / "release.json", lambda manifest: bind(manifest["components"][1]))
        edit(self.model / "component.json", bind)
        self.commit()

    def commit(self):
        for repo in (self.project.parent, self.model, self.product):
            if repo == self.product:
                selected = git(self.model, "rev-parse", "HEAD")
                edit(self.product / "sources.json",
                     lambda plan, revision=selected: plan["sources"][1].update(commit=revision))
            git(repo, "add", "--all")
            git(repo, "commit", "--quiet", "--allow-empty", "-m", "Select model")
            git(repo, "tag", "--force", TAG)

    def kit(self, layout, *args, store=True, out="out"):
        pins = ["--pins", str(self.store)] if store else []
        cli([*self.flags[layout], *pins, "--out", str(self.work / out / layout), *map(str, args)])
        return self.work / out / layout / args[0]

    def sign(self, command, layout, archive, *args, **options):
        key, public = self.work / "test.key", self.work / "test.pub"
        public.write_text("synthetic pair")
        key.write_text("private half of synthetic pair")
        extra = ["--key", key] if command == "attest" else []
        self.kit(layout, command, archive, "--repository", PRODUCT, "--builder", "local",
                 "--public-key", public, *extra, *args, **options)

    def archive(self, folder):
        return next((folder / "bundle").glob("*.zip"))

    def test_store_supplies_every_release_step(self):
        released = set()
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                self.kit(layout, "check")
                self.kit(layout, "verify", "--demo", self.archive(self.kit(layout, "demo")))
                candidate = self.kit(layout, "candidate")
                archive, private = self.archive(candidate), candidate / "private"
                self.assertEqual((private / "model.pin.json").read_bytes(), self.record.read_bytes())
                self.sign("attest", layout, archive, "--evidence", private)
                with ZipFile(archive) as bundle:
                    self.assertEqual(bundle.read("payload/model/weights.json"), WEIGHTS)
                    public = [bundle.read(name) for name in bundle.namelist()]
                public.append(archive.with_name(archive.name + ".sigstore.json").read_bytes())
                for value in ("private-scorer", PIN["nonce"], PIN["source_id"]):
                    self.assertFalse(any(value.encode() in data for data in public))
                released.add(digest(archive))
        self.assertNotIn(UNCHECKED, self.errors.getvalue())
        self.assertEqual(len(released), 1)
        self.assertEqual(list(self.work.rglob("weights.json")), [])

    def test_blobs_alone_can_verify_but_not_approve(self):
        candidates = {layout: self.kit(layout, "candidate") for layout in LAYOUTS}
        for layout, folder in candidates.items():
            self.sign("attest", layout, self.archive(folder), "--evidence", folder / "private")
            shutil.rmtree(folder / "private")
        shutil.rmtree(self.store / "pins")
        for layout, folder in candidates.items():
            with self.subTest(layout=layout):
                self.kit(layout, "demo")
                self.kit(layout, "verify", self.archive(folder))
                self.sign("verify-attestation", layout, self.archive(folder))
                for command in ("check", "scan", "candidate"):
                    with self.assertRaisesRegex(GateError, "registry pin"):
                        self.kit(layout, command, out="blobs-only")
                with self.assertRaisesRegex(GateError, "KIT_PINS"):
                    self.kit(layout, "verify", self.archive(folder), store=False)

    def test_local_weights_need_a_private_pin_only_for_a_candidate(self):
        stored = {layout: digest(self.archive(self.kit(layout, "demo"))) for layout in LAYOUTS}
        self.select(local=WEIGHTS)
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                archive = self.archive(self.kit(layout, "demo", store=False, out="local"))
                self.assertEqual(digest(archive), stored[layout])
                self.kit(layout, "verify", "--demo", archive, store=False)
                self.assertNotIn(UNCHECKED, self.errors.getvalue())
                for command in ("check", "scan"):
                    self.kit(layout, command, store=False, out="local")
                    self.assertIn(UNCHECKED, self.errors.getvalue())
                    self.errors.truncate(self.errors.seek(0))
                with self.assertRaisesRegex(GateError, "KIT_PINS"):
                    self.kit(layout, "candidate", store=False, out="local")

    def test_only_the_reviewed_bytes_are_accepted(self):
        def refused(layout, place, *commands):
            for command in commands:
                with self.subTest(layout=layout, command=command), \
                     self.assertRaisesRegex(GateError, f"pinned weights changed in the {place}"):
                    self.kit(layout, command, out="refused")

        old = WEIGHTS.replace(b"2", b"3")
        self.assertEqual(len(old), len(WEIGHTS))
        archives = {layout: self.archive(self.kit(layout, "demo")) for layout in LAYOUTS}
        self.blob.write_bytes(old)
        for layout in LAYOUTS:
            refused(layout, "pin store", "check", "demo", "scan", "candidate")
            with self.assertRaisesRegex(GateError, "pinned weights changed"):
                self.kit(layout, "verify", "--demo", archives[layout])
        self.blob.write_bytes(WEIGHTS)
        self.select(local=old)
        for layout in LAYOUTS:
            refused(layout, "payload", "check", "demo", "scan", "candidate")
        manifest = (self.project / "release.json").read_bytes()
        refused("single", "payload", "lock")
        self.assertEqual((self.project / "release.json").read_bytes(), manifest)
        self.assertFalse((self.work / "refused").exists())

    def test_scanners_wait_for_a_valid_private_pin(self):
        def refused(reason):
            for layout in LAYOUTS:
                for command in ("check", "scan", "candidate"):
                    with self.subTest(reason=reason, layout=layout, command=command), \
                         patch("releasekit.scanners.run_json", side_effect=AssertionError("scanned")), \
                         self.assertRaisesRegex(GateError, reason):
                        self.kit(layout, command)

        self.record.write_bytes(self.record.read_bytes() + b"\n")
        refused("differs from model.revision")
        self.record.unlink()
        refused("missing or linked")
        self.record.symlink_to(self.blob)
        refused("missing or linked")
        for reason, change in (("another size", {"size": PIN["size"] + 1}), ("license", {"license": "mit"}),
                               ("other weights", {"sha256": "d4" * 32})):
            self.select(**change)
            if "sha256" in change:
                for config in (self.project / "release.json", self.model / "component.json"):
                    config.write_text(config.read_text().replace(change["sha256"], PIN["sha256"]))
                self.commit()
            refused(reason)
        self.assertFalse((self.work / "out").exists())

    def test_git_round_trip_preserves_textual_weight_bytes(self):
        repo = self.project.parent
        shutil.copyfile(ROOT / ".gitattributes", repo / ".gitattributes")
        crlf = WEIGHTS.replace(b"\n", b"\r\n")
        self.assertNotEqual(crlf, WEIGHTS)
        (self.store / "blobs" / sha(crlf)).write_bytes(crlf)
        self.select(sha256=sha(crlf), size=len(crlf))
        (repo / "review").mkdir()
        self.store.rename(repo / "review/store")
        git(repo, "add", "review")
        git(repo, "commit", "--quiet", "-m", "Stage private model store")
        clone = self.work / "clone"
        git(self.work, "clone", "-q", "--no-local", str(repo), str(clone))
        self.assertEqual((clone / "review/store/blobs" / sha(crlf)).read_bytes(), crlf)
        cli(["--project", str(clone / "project"), "--pins", str(clone / "review/store"), "check"])

    def test_failed_scan_keeps_the_exact_pin(self):
        for layout in LAYOUTS:
            private = self.work / "out" / layout / "candidate/private"
            records = ["model.pin.json"] + ["source-map.json"] * (layout == "multi")

            def unavailable(*args, private=private, records=records):
                self.assertCountEqual([path.name for path in private.iterdir()], records)
                raise FileNotFoundError("syft")

            with self.subTest(layout=layout), self.assertRaisesRegex(FileNotFoundError, "syft"), \
                 patch("releasekit.scanners.run_json", side_effect=unavailable):
                self.kit(layout, "candidate")
            self.assertEqual((private / "model.pin.json").read_bytes(), self.record.read_bytes())
            self.assertFalse((private.parent / "bundle").exists())

    def test_inputs_changed_during_a_scan_stop_packaging(self):
        def rewrite(copy):
            copy.write_bytes(copy.read_bytes() + b"\n")

        def link(copy):
            copy.unlink()
            copy.symlink_to(self.record)

        def swap(copy):
            self.blob.write_bytes(WEIGHTS.replace(b"2", b"3"))

        for layout in LAYOUTS:
            for change, reason in ((rewrite, "model.pin.json changed"), (Path.unlink, "model.pin.json changed"),
                                   (link, "model.pin.json changed"), (swap, "pinned weights changed")):
                out = self.work / change.__name__ / layout / "candidate"

                def scanner(tool, args, dest, change=change, out=out):
                    if tool == "grype":
                        change(out / "private/model.pin.json")
                    return fake_tools(tool, args, dest)

                with self.subTest(layout=layout, change=change.__name__), \
                     patch("releasekit.scanners.run_json", side_effect=scanner), \
                     self.assertRaisesRegex(GateError, reason):
                    self.kit(layout, "candidate", out=change.__name__)
                self.assertFalse((out / "bundle").exists())
                self.assertFalse((out / "private/receipt.json").exists())
                self.blob.write_bytes(WEIGHTS)

    def test_signing_needs_the_retained_pin(self):
        def linked(path):
            path.unlink()
            path.symlink_to(self.record)

        for layout in LAYOUTS:
            candidate = self.kit(layout, "candidate")
            archive = self.archive(candidate)
            for change in (Path.unlink, linked, lambda path: path.write_bytes(b"{}")):
                evidence = Path(tempfile.mkdtemp(dir=self.work)) / "private"
                shutil.copytree(candidate / "private", evidence)
                change(evidence / "model.pin.json")
                with self.subTest(layout=layout), self.assertRaisesRegex(GateError, "registry pin"):
                    self.sign("attest", layout, archive, "--evidence", evidence)
            self.assertFalse(archive.with_name(archive.name + ".sigstore.json").exists())
            self.sign("attest", layout, archive, "--evidence", candidate / "private")

    def test_signing_rejects_a_committed_pin_with_another_size(self):
        self.select(size=PIN["size"] + 1)
        for layout in LAYOUTS:
            with patch("releasekit.__main__.check_pin", side_effect=lambda path, *_: path.read_bytes()):
                candidate = self.kit(layout, "candidate")
            with self.subTest(layout=layout), self.assertRaisesRegex(GateError, "another size"):
                self.sign("attest", layout, self.archive(candidate), "--evidence", candidate / "private")

    def test_lock_refreshes_the_card_but_never_the_weights(self):
        before = read(self.project / "release.json")
        card = self.local["single"] / "MODEL_CARD.md"
        card.write_text("# Reviewed again\n")
        with self.assertRaisesRegex(GateError, "KIT_PINS"):
            self.kit("single", "lock", store=False)
        self.assertEqual(read(self.project / "release.json"), before)
        self.kit("single", "lock")
        before["components"][1]["files"]["MODEL_CARD.md"] = digest(card)
        self.assertEqual(read(self.project / "release.json"), before)
        self.kit("single", "check")

    def test_export_leaves_registry_weights_out(self):
        for local, store in ((None, True), (WEIGHTS, False)):
            self.select(local=local, weights="onnx/weights.json")
            dest = self.work / f"export-{store}"
            self.kit("single", "export-component", "model", "--dest", dest, store=store)
            self.assertIn("Registry weights stay out of the export", self.output.getvalue())
            component = read(self.project / "release.json")["components"][1]
            self.assertEqual(read(dest / "component.json"), component)
            exported = {path.name for path in dest.rglob("*") if path.is_file()}
            self.assertEqual(exported, {"component.json", "LICENSE", "MODEL_CARD.md"})
            for name in ("component.json", "files"):
                target = self.model / name
                shutil.rmtree(target) if target.is_dir() else target.unlink()
                (dest / name).rename(target)
            self.commit()
            single, multi = (self.archive(self.kit(layout, "demo", out=f"demo-{store}")) for layout in LAYOUTS)
            self.assertEqual(digest(single), digest(multi))

    def test_ordinary_models_ignore_the_store(self):
        shutil.rmtree(self.project)
        shutil.copytree(EXAMPLE, self.project)
        first, second = (self.kit("single", "demo", store=store, out=f"store-{store}") for store in (True, False))
        self.assertEqual(digest(self.archive(first)), digest(self.archive(second)))
        (self.local["single"] / "weights.json").unlink()
        with self.assertRaisesRegex(GateError, "file set or SHA-256 changed"):
            self.kit("single", "check")
        (self.local["single"] / "weights.json").touch()
        with self.assertRaisesRegex(GateError, "empty weights"):
            self.kit("single", "lock")

    @unittest.skipUnless(os.name == "posix", "POSIX executable fixtures")
    def test_registry_tokens_stay_out_of_child_processes(self):
        log, tools = self.work / "environment.log", self.work / "bin"
        record = f'{{ echo "ran ${{0##*/}}"; /usr/bin/env; }} >> {shlex.quote(str(log))}\n'
        script(tools / "git", record + f'exec {shlex.quote(shutil.which("git"))} "$@"\n')
        for name in ("syft", "cosign"):
            script(tools / name, record + "exit 1\n")
        archive = self.work / "release.zip"
        archive.write_bytes(b"synthetic")
        archive.with_name("release.zip.sigstore.json").write_bytes(b"{}")
        secrets = {"HF_TOKEN": "synthetic-hub", "MLFLOW_TRACKING_TOKEN": "synthetic-mlflow",
                   "COSIGN_PASSWORD": "synthetic-password"}
        with patch.dict(os.environ, secrets, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}"), \
             patch("releasekit.scanners.run_json", run_json), patch("releasekit.cosign", cosign):
            with self.assertRaises(subprocess.CalledProcessError):
                self.kit("multi", "candidate")
            with self.assertRaisesRegex(GateError, "cosign trusted-root failed"):
                self.sign("verify-attestation", "multi", archive)
        observed = log.read_text()
        self.assertEqual(set(re.findall(r"(?m)^ran (\w+)$", observed)), {"git", "syft", "cosign"})
        self.assertIn("GIT_NO_REPLACE_OBJECTS=1", observed)
        for value in secrets.values():
            self.assertNotIn(value, observed)

    @unittest.skipUnless(os.name == "posix", "POSIX executable fixtures")
    def test_releases_load_no_network_module(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT), "KIT_PINS": str(self.store)}
        for name, report in (("syft", syft()), ("grype", grype())):
            script(self.work / "bin" / name, f"cat <<'END'\n{json.dumps(report)}\nEND\n")
            env["KIT_" + name.upper()] = str(self.work / "bin" / name)

        def run(*args):
            return subprocess.run([sys.executable, "-B", "-c", NO_NETWORK, *map(str, args)],
                                  env=env, capture_output=True, text=True)

        self.assertIn("network module loaded", run("http.client").stderr)
        for layout in LAYOUTS:
            out = self.work / "out" / layout
            for command in (["check"], ["demo"], ["candidate"], ["verify"]):
                archive = [self.archive(out / "candidate")] if command == ["verify"] else []
                done = run("releasekit", *self.flags[layout], "--out", out, *command, *archive)
                with self.subTest(layout=layout, command=command):
                    self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
