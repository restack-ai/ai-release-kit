import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from releasekit.__main__ import cli
from releasekit.core import GateError, digest, encode, read, sha
from releasekit.sources import _git
from test_release import EXAMPLE
from tools.example_repos import create, git

REFERENCE = "models:/private-forecaster@champion"
WEIGHTS = EXAMPLE / "payload/model/weights.json"


def make_pin(**changes):
    return {"nonce": "a" * 64, "ref": "models:/private-forecaster/7", "origin_sha256": "b" * 64,
            "tracking_sha256": "d" * 64, "source_id": "c" * 32, "path": "exports/internal.json", "weights": "weights.json",
            "size": WEIGHTS.stat().st_size, "sha256": digest(WEIGHTS), "license": "apache-2.0",
            "digest_basis": "reviewer", **changes}


class Commands(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.store = self.work / "store"
        (self.store / "pins").mkdir(parents=True)
        self.project = self.work / "project"
        shutil.copytree(EXAMPLE, self.project)
        self.manifest = read(self.project / "release.json")
        self.model = self.manifest["components"][1]
        self.pin_model = self.mock("releasekit.registry.pin_model", autospec=True)
        self.fetch_model = self.mock("releasekit.registry.fetch_model", autospec=True, return_value=True)
        env = patch.dict(os.environ, {"GITHUB_ACTIONS": "false", "KIT_PINS": "", "KIT_SOURCES": "",
                                      "KIT_REPOS": "", "KIT_APPROVED_SOURCES_SHA256": "",
                                      "HF_TOKEN": "hub-secret", "MLFLOW_TRACKING_TOKEN": "flow-secret"})
        env.start()
        self.addCleanup(env.stop)

    def mock(self, name, **options):
        patcher = patch(name, **options)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def store_pin(self, component, **changes):
        data = encode(make_pin(**changes))
        component["model"]["revision"] = "pin-sha256:" + sha(data)
        path = self.store / "pins" / (sha(data) + ".json")
        path.write_bytes(data)
        return path

    def save(self):
        (self.project / "release.json").write_bytes(encode(self.manifest))

    def run_cli(self, *args, selection=None, pins=True):
        self.out, self.err = io.StringIO(), io.StringIO()
        selection = ["--project", str(self.project)] if selection is None else selection
        store = ["--pins", str(self.store)] if pins else []
        with redirect_stdout(self.out), redirect_stderr(self.err):
            cli([*selection, *store, *args])
        return self.out.getvalue(), self.err.getvalue()

    def refuse(self, pattern, *args, error=GateError, **options):
        with self.assertRaisesRegex(error, pattern):
            self.run_cli(*args, **options)
        self.pin_model.assert_not_called()
        self.fetch_model.assert_not_called()
        self.assertEqual(self.out.getvalue(), "")


class PinModelTest(Commands):
    ARGS = ("pin-model", "model", REFERENCE, "--file", "exports/internal.json")

    def propose(self, *options, **changes):
        self.pin_model.return_value = make_pin(**changes), "pin-sha256:" + "d" * 64
        return self.run_cli(*self.ARGS, *options)

    def test_reports_the_public_facts_and_pending_review(self):
        out, err = self.propose()
        self.pin_model.assert_called_once_with(self.project, "model", REFERENCE, "exports/internal.json",
                                               self.store, sha256=None, auth=False)
        for fact in ("model pin-sha256:" + "d" * 64, str(WEIGHTS.stat().st_size), digest(WEIGHTS),
                     "PENDING REVIEW"):
            self.assertIn(fact, out)
        self.assertEqual(err, "")

    def test_private_values_stay_out_of_the_output(self):
        output = "".join(self.propose("--auth", digest_basis="first-download", license="other"))
        for value in ("private-forecaster", "champion", "internal.json", "a" * 64, "b" * 64, "c" * 32,
                      "hub-secret", "flow-secret", str(self.store)):
            self.assertNotIn(value, output)

    def test_forwards_the_independent_digest_and_auth(self):
        self.propose("--sha256", digest(WEIGHTS), "--auth")
        self.assertEqual(self.pin_model.call_args.kwargs, {"sha256": digest(WEIGHTS), "auth": True})

    def test_warns_about_first_download_and_unusable_license(self):
        for changes, digest_warning, license_warning in (
                ({"digest_basis": "first-download"}, True, False), ({"license": None}, False, True),
                ({"license": "other"}, False, True), ({"license": "unknown"}, False, True)):
            with self.subTest(changes):
                out, err = self.propose(**changes)
                self.assertEqual("No independent digest" in err, digest_warning)
                self.assertEqual("no usable license" in err, license_warning)
                self.assertIn("PENDING REVIEW", out)

    @unittest.skipUnless(shutil.which("git"), "Git required")
    def test_warns_when_git_would_add_pins_or_blobs(self):
        self.assertNotIn("Git checkout", self.propose()[1])
        git(self.work, "init", "--quiet")
        for rules, warn in (("", True), ("/store/", False), ("store/pins/", True),
                            ("store/blobs/", True), ("store/pins/*.json\nstore/blobs/*", False)):
            with self.subTest(rules=rules):
                (self.work / ".gitignore").write_text(rules + "\n")
                _, err = self.propose()
                self.assertEqual("Git checkout" in err, warn)
                self.assertNotIn(str(self.store), err)
                self.assertNotIn("private-forecaster", err)

    def test_registry_refusal_reports_no_pin(self):
        self.pin_model.side_effect = GateError("registry refused")
        with self.assertRaisesRegex(GateError, "registry refused"):
            self.run_cli(*self.ARGS)
        self.assertEqual(self.out.getvalue(), "")

    def test_bad_arguments_stop_before_the_registry(self):
        for value in ("abc", "A" * 64, "sha256:" + "a" * 64, "a" * 64 + "\n", ""):
            with self.subTest(value):
                self.refuse("--sha256", *self.ARGS, "--sha256", value)
        for value in ("../weights.json", "/weights.json", "model.pkl", "model.safetensors.index.json",
                      "model-00001-of-00002.safetensors"):
            with self.subTest(value):
                self.refuse("", *self.ARGS[:-1], value)
        for name in ("runtime", "absent"):
            with self.subTest(name):
                self.refuse("unknown model", "pin-model", name, *self.ARGS[2:])
        self.refuse("", *self.ARGS[:3], error=SystemExit)

    def test_bad_selection_stops_before_the_registry(self):
        self.refuse("--pins", *self.ARGS, pins=False)
        self.refuse("single project", *self.ARGS, selection=["--sources", "sources.json"])
        self.refuse("--repos requires", *self.ARGS,
                    selection=["--project", str(self.project), "--repos", str(self.work)])
        self.model["license"] = "GPL-3.0-only"
        self.save()
        self.refuse("license needs review", *self.ARGS)


class FetchSingleTest(Commands):
    def setUp(self):
        super().setUp()
        self.record = self.store_pin(self.model)
        self.save()

    def test_cannot_write_the_store_inside_the_payload(self):
        self.store = self.store.rename(self.project / "payload/model/store")
        self.refuse("outside the payload", "fetch-models")

    def test_restores_without_payload_bytes(self):
        shutil.rmtree(self.project / "payload")
        out, err = self.run_cli("fetch-models")
        self.fetch_model.assert_called_once_with(self.model, self.store, auth=False)
        self.assertIn("model restored and verified", out)
        self.assertIn("not a release approval", out)
        self.assertEqual(err, "")

    @unittest.skipUnless(shutil.which("git"), "Git required")
    def test_restore_warns_about_committable_weights_and_limits_its_claim(self):
        git(self.work, "init", "--quiet")
        out, err = self.run_cli("fetch-models")
        self.assertIn("Git checkout", err)
        self.assertIn("Run check", out)
        self.assertNotIn(str(self.store), err)

    def test_present_weights_and_auth(self):
        self.fetch_model.return_value = False
        out, _ = self.run_cli("fetch-models", "--auth")
        self.fetch_model.assert_called_once_with(self.model, self.store, auth=True)
        self.assertIn("model already present and verified", out)
        self.assertNotIn("restored", out)

    def test_expired_exception_does_not_block_recovery(self):
        policy = read(self.project / "policy.json")
        runtime = self.manifest["components"][0]
        policy["exceptions"] = [{
            "component": "runtime", "version": runtime["version"],
            "files_sha256": sha(encode(runtime["files"])), "purl": runtime["packages"][0]["purl"],
            "advisory": "TEST-001", "expires": "2020-01-01", "reviewer": "reviewer", "reason": "fixture",
            "record": "fixture"}]
        (self.project / "policy.json").write_bytes(encode(policy))
        self.run_cli("fetch-models")
        self.fetch_model.assert_called_once()

    def test_requires_a_store_and_a_pinned_model(self):
        self.refuse("--pins", "fetch-models", pins=False)
        self.model["model"]["revision"] = "scalar-params-0.2.0"
        self.save()
        self.refuse("no registry-pinned model", "fetch-models")

    def test_malformed_descriptors_stop_before_the_registry(self):
        runtime = self.manifest["components"][0]
        for target, key, value in (
                (self.model["model"], "revision", "pin-sha256:" + "A" * 64),
                (self.model["files"], "weights.json", "bad"),
                (self.model["files"], "weights.json", "e" * 64), (self.model, "license", "MIT"),
                (runtime, "id", "MODEL"), (runtime, "id", "../model"), (runtime, "packages", []),
                (runtime, "extra", "field"), (self.manifest, "supplier", ""),
                (self.manifest, "version", "v 1"), (self.manifest, "license", "GPL-3.0-only")):
            missing = key not in target
            original = target.get(key)
            with self.subTest(key=key, value=value):
                target[key] = value
                self.save()
                self.refuse("", "fetch-models")
            target[key] = original
            if missing:
                del target[key]

    def test_every_pin_is_checked_before_the_first_request(self):
        second = {**self.model, "id": "second", "model": dict(self.model["model"])}
        self.manifest["components"].append(second)
        record = self.store_pin(second, nonce="e" * 64)
        self.save()
        for data in (b"{}", None):
            with self.subTest(data):
                record.unlink() if data is None else record.write_bytes(data)
                self.refuse("second", "fetch-models")

    def test_later_failure_prints_no_success(self):
        second = {**self.model, "id": "second", "model": dict(self.model["model"])}
        self.manifest["components"].append(second)
        self.store_pin(second, nonce="e" * 64)
        self.save()
        self.fetch_model.side_effect = [True, GateError("registry changed")]
        with self.assertRaisesRegex(GateError, "registry changed"):
            self.run_cli("fetch-models")
        self.assertEqual(self.out.getvalue(), "model restored and verified\n")


@unittest.skipUnless(shutil.which("git"), "Git required")
class FetchMultiTest(Commands):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.fixture = Path(temp.name) / "sample"
        with redirect_stdout(io.StringIO()):
            create(cls.fixture)

    def setUp(self):
        super().setUp()
        self.base = self.work / "sample"
        shutil.copytree(self.fixture, self.base)
        self.repo = self.base / "repos/model"
        self.descriptor = self.repo / "component.json"
        self.config = self.base / "product/sources.json"
        self.plan = read(self.config)
        self.item = self.plan["sources"][1]
        self.selection = ["--sources", str(self.config), "--repos", str(self.base / "repos")]
        self.store_pin(self.model)
        self.descriptor.write_bytes(encode(self.model))
        (self.repo / "files/weights.json").unlink()
        self.commit()

    def commit(self):
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "--quiet", "-m", "Update descriptor")
        self.item["commit"] = git(self.repo, "rev-parse", "HEAD")
        self.save_plan()

    def save_plan(self):
        self.config.write_bytes(encode(self.plan))

    def refuse_fetch(self, pattern, **options):
        self.refuse(pattern, "fetch-models", selection=self.selection, **options)

    def test_cannot_write_the_store_inside_a_clone(self):
        self.store = self.store.rename(self.repo / "store")
        self.refuse_fetch("outside the component clones")

    def test_reads_the_pinned_commit_and_writes_nothing(self):
        changed = {**self.model, "version": "9.9.9"}
        self.descriptor.write_bytes(encode(changed))
        git(self.repo, "commit", "--quiet", "-a", "-m", "Later work")
        self.descriptor.write_text("uncommitted")

        def contents():
            return {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file()}
        before = contents()
        out, _ = self.run_cli("fetch-models", "--auth", selection=self.selection)
        self.fetch_model.assert_called_once_with(self.model, self.store, auth=True)
        self.assertIn("model restored and verified", out)
        self.assertEqual(contents(), before)

    def test_descriptor_in_a_subdirectory(self):
        (self.repo / "dist/model").mkdir(parents=True)
        self.descriptor.rename(self.repo / "dist/model/component.json")
        self.item["path"] = "dist/model"
        self.commit()
        self.run_cli("fetch-models", selection=self.selection)
        self.fetch_model.assert_called_once()

    def test_approved_plan_digest(self):
        with patch.dict(os.environ, KIT_APPROVED_SOURCES_SHA256="f" * 64):
            self.refuse_fetch("approved sources.json")
        with patch.dict(os.environ, KIT_APPROVED_SOURCES_SHA256=digest(self.config)):
            self.run_cli("fetch-models", selection=self.selection)
        self.fetch_model.assert_called_once()

    def test_plan_changed_during_selection(self):
        def changed(*args, **kwargs):
            self.item["review"] = "changed"
            self.save_plan()
            return _git(*args, **kwargs)
        with patch("releasekit.sources._git", side_effect=changed):
            self.refuse_fetch("changed")

    def test_plan_mismatch(self):
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        for key, value, pattern in (("version", "9.9.9", "version differs"),
                                    ("commit", tree, "commit object"), ("commit", "main", "full lowercase"),
                                    ("path", "absent", "component.json"),
                                    ("path", "../model", "path segment"),
                                    ("repository", "example/other", "origin differs")):
            original = self.item[key]
            with self.subTest(key=key, value=value):
                self.item[key] = value
                self.save_plan()
                self.refuse_fetch(pattern)
            self.item[key] = original

    def test_unrelated_component_is_validated(self):
        git(self.base / "repos/runtime", "remote", "set-url", "origin", "https://github.com/example/x.git")
        self.refuse_fetch("runtime: origin differs")

    def test_descriptor_must_be_a_regular_valid_file(self):
        for kind in ("link", "directory", "identity", "duplicate key"):
            with self.subTest(kind):
                shutil.rmtree(self.repo / "component.json", ignore_errors=True)
                self.descriptor.unlink(missing_ok=True)
                if kind == "link":
                    (self.repo / "real.json").write_bytes(encode(self.model))
                    self.descriptor.symlink_to("real.json")
                elif kind == "directory":
                    self.descriptor.mkdir()
                    (self.descriptor / "file").write_text("data")
                elif kind == "identity":
                    self.descriptor.write_bytes(encode({**self.model, "id": "other"}))
                else:
                    self.descriptor.write_text('{"id": "model", "id": "model"}')
                self.commit()
                self.refuse_fetch({"identity": "ID or version", "duplicate key": "duplicate JSON key"}.get(
                    kind, "regular component.json"))

    def test_product_policy_and_clones_are_required(self):
        policy = self.config.with_name("policy.json")
        policy.rename(policy.with_name("real.json"))
        policy.symlink_to("real.json")
        self.refuse_fetch("regular product policy")
        self.refuse("--repos", "fetch-models", selection=["--sources", str(self.config)])


class OfflineTest(Commands):
    def test_only_registry_commands_import_the_client(self):
        self.store_pin(self.model)
        self.save()
        example = ["--project", str(EXAMPLE), "--out", str(self.work / "out")]
        with patch.dict(sys.modules, {"releasekit.registry": None}):
            self.run_cli("check", selection=example)
            self.run_cli("demo", selection=example)
            archive = next((self.work / "out/demo/bundle").glob("*.zip"))
            self.run_cli("verify", "--demo", str(archive), selection=example)
            self.run_cli("export-component", "model", "--dest", str(self.work / "export"), selection=example)
            for args in (PinModelTest.ARGS, ("fetch-models",)):
                with self.assertRaises(ImportError):
                    self.run_cli(*args)

    def test_import_does_not_load_the_client(self):
        code = ("import sys, releasekit.__main__; "
                "sys.exit(any(m.startswith('releasekit.regist') for m in sys.modules))")
        subprocess.run([sys.executable, "-c", code], cwd=EXAMPLE.parents[1], check=True)


if __name__ == "__main__":
    unittest.main()
