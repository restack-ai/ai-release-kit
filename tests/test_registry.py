import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from releasekit.core import GateError, encode, read
from releasekit.registries import RemoteFile, Snapshot
from releasekit.registry import fetch_model, pin_model
from test_release import EXAMPLE

COMMIT, NEXT = "a" * 40, "b" * 40
RUN = "c" * 32
HUB, MLFLOW = f"hf://acme/scorer@{COMMIT}", "models:/scorer/7"
FILE = "onnx/model.onnx"
OLD, NEW = b"first weights", b"other weights"
TOKENS = {"HF_TOKEN": "hf-synthetic", "MLFLOW_TRACKING_TOKEN": "ml-synthetic"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(ref, data, **changes):
    hub = ref.startswith("hf://")
    file = RemoteFile("https://registry.invalid/" + ref, len(data) if hub else None,
                      sha(data) if hub else None)
    fields = {"origin_sha256": sha(ref.encode()), "license": "apache-2.0",
              "source_id": None if hub else RUN, "tracking_sha256": None if hub else "d" * 64}
    return Snapshot(ref=ref, files={FILE: file}, **fields | changes)


class Registry:
    def __init__(self):
        self.names, self.versions, self.log = {}, {}, []
        self.during_download = lambda: None

    def add(self, ref, data, *aliases, **changes):
        self.versions[ref] = snapshot(ref, data, **changes), data
        self.names.update(dict.fromkeys(aliases, ref))

    def change(self, name, /, **changes):
        found, data = self.versions[name]
        self.versions[name] = found._replace(**changes), data

    def resolve(self, ref, paths, token=None, *, expected_tracking=None):
        self.log.append(("resolve", ref, token))
        found = self.versions[self.names.get(ref, ref)][0]
        return found._replace(files={path: found.files[path] for path in paths})

    def download(self, url, target, *, token=None, hub=False, size=None, sha256=None, blob=None,
                 lookup_size=None):
        self.log.append(("download", token, hub, blob))
        data = next(data for found, data in self.versions.values() if found.files[FILE].url == url)
        with target.open("xb") as out:
            out.write(data)
        self.during_download()
        return len(data), sha(data)

    def downloads(self):
        return [row for row in self.log if row[0] == "download"]


class RegistryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project, self.store = self.root / "project", self.root / "private/store"
        shutil.copytree(EXAMPLE, self.project)
        self.config = self.project / "release.json"
        self.payload = self.project / "payload/model"
        self.weights = self.payload / "weights.json"
        self.original = self.weights.read_bytes()
        self.weights.unlink()
        self.registry = Registry()
        self.registry.add(HUB, OLD, "hf://acme/scorer@main")
        self.registry.add(MLFLOW, OLD, "models:/scorer@champion")
        for context in (patch("releasekit.registry.resolve", self.registry.resolve),
                        patch("releasekit.registry.download", self.registry.download),
                        patch.dict(os.environ, TOKENS)):
            context.__enter__()
            self.addCleanup(context.__exit__, None, None, None)

    def pin(self, reference=HUB, path=FILE, store=None, **options):
        return pin_model(self.project, "model", reference, path, store or self.store, **options)

    def component(self):
        return read(self.config)["components"][1]

    def blob(self, data=OLD):
        return self.store / "blobs" / sha(data)

    def files(self):
        return {str(p.relative_to(self.root)): (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns)
                for p in self.root.rglob("*") if p.is_file()}

    def refused(self, message, action, *args, **options):
        before = self.files()
        with self.assertRaisesRegex(GateError, message) as stop:
            action(*args, **options)
        self.assertEqual(self.files(), before)
        self.assertNotRegex(str(stop.exception), "|".join(TOKENS.values()))

    def refused_offline(self, message, action, *args, **options):
        self.registry.log.clear()
        self.refused(message, action, *args, **options)
        self.assertEqual(self.registry.log, [])

    def test_pin_changes_only_the_reviewed_model_fields(self):
        expected = read(self.config)
        self.config.chmod(0o640)
        before = self.config.read_text()
        with self.config.open() as reader:
            pin, revision = self.pin("hf://acme/scorer@main")
            self.assertEqual(reader.read(), before)
        record, = (self.store / "pins").iterdir()
        self.assertEqual(record.read_bytes(), encode(pin))
        self.assertEqual(record.name, sha(encode(pin)) + ".json")
        self.assertEqual(revision, "pin-sha256:" + sha(encode(pin)))
        self.assertRegex(pin.pop("nonce"), "^[0-9a-f]{64}$")
        self.assertEqual(pin, {
            "ref": HUB, "origin_sha256": sha(HUB.encode()), "source_id": None, "path": FILE,
            "tracking_sha256": None,
            "weights": "weights.onnx", "size": len(OLD), "sha256": sha(OLD),
            "license": "apache-2.0", "digest_basis": "registry"})
        model = expected["components"][1]
        model["model"].update(weights="weights.onnx", format="onnx", revision=revision)
        del model["files"]["weights.json"]
        model["files"]["weights.onnx"] = sha(OLD)
        self.assertEqual(self.config.read_text(), json.dumps(expected, indent=2) + "\n")
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.assertEqual({p.name for p in self.project.iterdir()},
                         {"release.json", "policy.json", "payload"})
        self.assertEqual({p.name for p in self.payload.iterdir()}, {"LICENSE", "MODEL_CARD.md"})

    def test_store_is_private_and_holds_only_finished_files(self):
        self.pin()
        self.assertEqual([p.name for p in (self.store / "blobs").iterdir()], [sha(OLD)])
        self.assertEqual(self.blob().read_bytes(), OLD)
        for path in (self.store.parent, *self.store.parent.rglob("*")):
            self.assertEqual(path.stat().st_mode & 0o077, 0, path)

    def test_digest_basis(self):
        for reference, digest, blob, basis in (
                (HUB, None, None, "registry"), (HUB, None, "d" * 40, "registry"),
                (HUB, sha(OLD), None, "reviewer"), (MLFLOW, None, None, "first-download"),
                (MLFLOW, sha(OLD), None, "reviewer")):
            with self.subTest(reference=reference, digest=digest, blob=blob):
                file = snapshot(reference, OLD).files[FILE]
                self.registry.change(reference, files={
                    FILE: file._replace(sha256=None, blob=blob) if blob else file})
                pin, _ = self.pin(reference, sha256=digest)
                self.assertEqual(pin["digest_basis"], basis)
                self.assertEqual(self.registry.downloads()[-1][2:], (reference == HUB, blob))

    def test_fetch_ignores_a_moved_alias(self):
        for alias, first, second in (("hf://acme/scorer@main", HUB, f"hf://acme/scorer@{NEXT}"),
                                     ("models:/scorer@champion", MLFLOW, "models:/scorer/8")):
            with self.subTest(alias=alias):
                self.pin(alias)
                shutil.rmtree(self.store / "blobs")
                self.registry.add(second, NEW, alias)
                self.registry.log.clear()
                self.assertTrue(fetch_model(self.component(), self.store))
                self.assertEqual(self.blob().read_bytes(), OLD)
                self.assertEqual({row[1] for row in self.registry.log if row[0] == "resolve"}, {first})

    def test_repeated_fetch_needs_no_request(self):
        self.pin()
        self.registry.log.clear()
        before = self.files()
        self.assertFalse(fetch_model(self.component(), self.store))
        self.assertFalse(fetch_model(self.component(), self.store, auth=True))
        self.assertEqual((self.registry.log, self.files()), ([], before))

    def test_store_hit_checks_the_pinned_size_without_a_request(self):
        pin, _ = self.pin()
        bad = encode(pin | {"size": len(OLD) + 1})
        (self.store / "pins" / (sha(bad) + ".json")).write_bytes(bad)
        component = self.component()
        component["model"]["revision"] = "pin-sha256:" + sha(bad)
        self.refused_offline("size", fetch_model, component, self.store)

    def test_changed_store_is_kept_for_inspection(self):
        self.pin()
        self.blob().chmod(0o600)
        self.blob().write_bytes(NEW)
        self.refused_offline("stored weights changed", fetch_model, self.component(), self.store)
        self.refused("stored file changed", self.pin)
        self.blob().unlink()
        self.blob().symlink_to(self.config)
        self.refused_offline("linked model blob", fetch_model, self.component(), self.store)

    def test_changed_registry_bytes(self):
        for reference, options in ((HUB, {}), (MLFLOW, {"sha256": sha(OLD)})):
            with self.subTest(reference=reference):
                found, _ = self.registry.versions[reference]
                self.registry.versions[reference] = found, NEW
                self.refused("expected size or SHA-256", self.pin, reference, **options)
                self.registry.versions[reference] = found, OLD
                self.pin(reference, **options)
                shutil.rmtree(self.store / "blobs")
                self.registry.versions[reference] = found, NEW
                self.refused("expected size or SHA-256", fetch_model, self.component(), self.store)

    def test_restore_tolerates_only_a_change_in_license_case(self):
        self.pin(MLFLOW)
        self.blob().unlink()
        for claim in ("MIT", "other", None):
            self.registry.change(MLFLOW, license=claim)
            self.registry.log.clear()
            self.refused("license differs", fetch_model, self.component(), self.store)
            self.assertFalse(self.registry.downloads())
        self.registry.change(MLFLOW, license="Apache-2.0")
        self.assertTrue(fetch_model(self.component(), self.store))

    def test_stale_identity_stops_before_the_download(self):
        file = snapshot(HUB, OLD).files[FILE]
        for ref, changes in (
                (HUB, {"ref": f"hf://acme/scorer@{NEXT}"}), (MLFLOW, {"origin_sha256": "0" * 64}),
                (MLFLOW, {"source_id": "d" * 32}), (MLFLOW, {"license": None}),
                (HUB, {"files": {FILE: file._replace(size=1)}}),
                (HUB, {"files": {FILE: file._replace(sha256=sha(NEW))}})):
            with self.subTest(changes=changes):
                self.registry.add(ref, OLD)
                self.pin(ref)
                shutil.rmtree(self.store / "blobs")
                self.registry.change(ref, **changes)
                self.registry.log.clear()
                self.refused("differs from the pin", fetch_model, self.component(), self.store)
                self.assertEqual(self.registry.downloads(), [])

    def test_mlflow_version_replaced_during_the_download(self):
        self.pin(MLFLOW)
        shutil.rmtree(self.store / "blobs")
        self.registry.during_download = lambda: self.registry.change(MLFLOW, origin_sha256="0" * 64)
        self.refused("changed during the download", fetch_model, self.component(), self.store)
        self.registry.add(MLFLOW, OLD)
        self.refused("changed during the download", self.pin, MLFLOW)

    def test_license_is_checked_before_the_download(self):
        for claim in ("mit", "apache-2.0-with-extras"):
            self.registry.change(HUB, license=claim)
            self.refused("license claim differs", self.pin)
        self.assertEqual(self.registry.downloads(), [])
        for claim in (None, "other", "Unknown", "Apache-2.0"):
            with self.subTest(claim=claim):
                self.registry.change(HUB, license=claim)
                self.assertEqual(self.pin()[0]["license"], claim)

    def test_project_policy_is_checked_before_any_request(self):
        for name, change, message in (
                ("policy.json", lambda doc: doc.update(allowed_licenses=["MIT"]), "license needs review"),
                ("policy.json", lambda doc: doc.update(block_at="Never"), "severity"),
                ("release.json", lambda doc: doc.update(license="LicenseRef-Unreviewed"), "license"),
                ("release.json", lambda doc: doc["components"][0].update(id="MODEL"), "duplicate"),
                ("release.json", lambda doc: doc["components"][1].update(model=[]), "model expects"),
                ("release.json", lambda doc: doc["components"].append(doc["components"][1]), "duplicate")):
            with self.subTest(message=message):
                path = self.project / name
                saved, doc = path.read_bytes(), read(path)
                change(doc)
                path.write_bytes(encode(doc))
                self.refused_offline(message, self.pin)
                path.write_bytes(saved)

    def test_unusable_input_is_refused_before_any_request(self):
        for path in ("../model.onnx", "/model.onnx", "a\\model.onnx", "model.bin", "model",
                     "model.safetensors.index.json", "model-00001-of-00002.safetensors"):
            with self.subTest(path=path):
                self.refused_offline("", self.pin, path=path)
        for digest in ("", sha(OLD).upper(), sha(OLD)[1:]):
            self.refused_offline("lowercase SHA-256", self.pin, sha256=digest)
        for name in ("runtime", "missing", "../model"):
            self.refused_offline("model component", pin_model, self.project, name, HUB, FILE,
                                 self.store)

    def test_reviewer_digest_must_match_the_registry(self):
        self.refused("another SHA-256", self.pin, sha256=sha(NEW))
        self.assertEqual(self.registry.downloads(), [])

    def test_local_weights_are_never_replaced(self):
        self.weights.write_bytes(self.original)
        self.refused_offline("move them aside", self.pin)
        self.weights.unlink()
        local = self.payload / "weights.onnx"
        local.write_bytes(NEW)
        self.refused("move them aside", self.pin)
        self.assertEqual(self.registry.downloads(), [])
        self.refused("move them aside", self.pin, MLFLOW)

    def test_matching_local_weights_block_the_next_version(self):
        local = self.payload / "weights.onnx"
        local.write_bytes(OLD)
        before = local.stat()
        for reference in (HUB, MLFLOW):
            self.pin(reference)
        self.registry.add(f"hf://acme/scorer@{NEXT}", NEW, "hf://acme/scorer@main")
        self.registry.add("models:/scorer/8", NEW, "models:/scorer@champion")
        for alias in ("hf://acme/scorer@main", "models:/scorer@champion"):
            self.refused("move them aside", self.pin, alias)
        self.refused_offline("move them aside", self.pin, path="model.safetensors")
        self.assertEqual((local.read_bytes(), local.stat()), (OLD, before))
        local.rename(self.root / "aside.onnx")
        self.pin("hf://acme/scorer@main")
        self.assertEqual(self.component()["files"]["weights.onnx"], sha(NEW))

    def test_linked_payload_files_are_refused(self):
        target = self.root / "elsewhere"
        for name in ("weights.onnx", "weights.json", "NOTICE"):
            for exists in (True, False):
                with self.subTest(name=name, exists=exists):
                    if exists:
                        target.write_bytes(OLD)
                    (self.payload / name).symlink_to(target)
                    self.refused_offline("link", self.pin)
                    (self.payload / name).unlink()
                    target.unlink(missing_ok=True)
        self.payload.parent.rename(target)
        self.payload.parent.symlink_to(target)
        self.refused_offline("linked payload", self.pin)

    def test_reviewed_companions_must_match(self):
        card = self.payload / "MODEL_CARD.md"
        saved = card.read_bytes()
        card.write_bytes(saved + b"edited")
        self.refused_offline("differs from the reviewed", self.pin)
        card.write_bytes(saved)
        extra = self.payload / "tokenizer.json"
        extra.write_text("{}")
        self.refused_offline("differs from the reviewed", self.pin)
        extra.unlink()
        self.registry.during_download = lambda: card.write_bytes(b"edited")
        with self.assertRaisesRegex(GateError, "changed during the download"):
            self.pin()
        self.assertEqual(self.component()["model"]["revision"], "scalar-params-0.2.0")

    def test_concurrent_edits_are_kept(self):
        for name in ("release.json", "policy.json"):
            with self.subTest(name=name):
                path, manifest = self.project / name, self.config.read_bytes()
                edited = path.read_bytes() + b"\n"
                self.registry.during_download = lambda p=path, b=edited: p.write_bytes(b)
                with self.assertRaisesRegex(GateError, "run pin-model again"):
                    self.pin()
                self.assertEqual(path.read_bytes(), edited)
                self.assertEqual(json.loads(self.config.read_bytes()), json.loads(manifest))

    def test_concurrent_writer_of_the_same_weights(self):
        def other_writer(data):
            self.blob().parent.mkdir(parents=True, exist_ok=True)
            self.blob().write_bytes(data)

        self.registry.during_download = lambda: other_writer(OLD)
        self.pin()
        self.blob().unlink()
        self.assertTrue(fetch_model(self.component(), self.store))
        self.blob().unlink()
        self.registry.during_download = lambda: other_writer(NEW)
        with self.assertRaisesRegex(GateError, "stored file changed"):
            fetch_model(self.component(), self.store)
        self.assertEqual([p.name for p in self.blob().parent.iterdir()], [sha(OLD)])
        self.assertEqual(self.blob().read_bytes(), NEW)

    def test_interrupted_download_leaves_no_partial_file(self):
        def interrupt():
            raise KeyboardInterrupt

        self.registry.during_download = interrupt
        before = self.files()
        with self.assertRaises(KeyboardInterrupt):
            self.pin()
        self.assertEqual(self.files(), before)
        self.assertEqual(list((self.store / "blobs").iterdir()), [])

    def test_next_version_keeps_the_previous_pin(self):
        self.pin()
        previous, stored = self.component(), self.files()
        self.registry.add(f"hf://acme/scorer@{NEXT}", NEW, "hf://acme/scorer@main")
        self.pin("hf://acme/scorer@main")
        self.assertEqual(self.component()["files"]["weights.onnx"], sha(NEW))
        self.assertLessEqual({k: v for k, v in stored.items() if k.startswith("private")}.items(),
                             self.files().items())
        for component in (previous, self.component()):
            self.assertFalse(fetch_model(component, self.store))

    def test_tokens_are_sent_only_on_request(self):
        for reference, name in ((HUB, "HF_TOKEN"), (MLFLOW, "MLFLOW_TRACKING_TOKEN")):
            with self.subTest(reference=reference):
                for auth, token in ((False, None), (True, TOKENS[name])):
                    self.registry.log.clear()
                    self.pin(reference, auth=auth)
                    shutil.rmtree(self.store / "blobs")
                    fetch_model(self.component(), self.store, auth=auth)
                    sent = {row[1] if row[0] == "download" else row[2] for row in self.registry.log}
                    self.assertEqual(sent, {token})
                shutil.rmtree(self.store / "blobs")
                with patch.dict(os.environ, {name: ""}):
                    self.refused_offline("set " + name, self.pin, reference, auth=True)
                    self.refused_offline("set " + name, fetch_model, self.component(), self.store,
                                         auth=True)
        for data, *_ in self.files().values():
            for token in TOKENS.values():
                self.assertNotIn(token.encode(), data)

    def test_nothing_is_written_through_a_link_or_into_the_payload(self):
        outside, link = self.root / "outside", self.root / "link"
        outside.mkdir()
        link.symlink_to(self.payload)
        for store in (self.payload / "store", link):
            self.refused_offline("outside the payload", self.pin, store=store)
        link.unlink()
        link.symlink_to(outside)
        self.refused("cannot be a link", self.pin, store=link)
        self.store.mkdir(parents=True)
        for name in ("blobs", "pins"):
            (self.store / name).symlink_to(outside)
            self.refused("cannot be a link", self.pin)
            (self.store / name).unlink()
        moved = self.config.rename(self.root / "release.json")
        self.config.symlink_to(moved)
        self.refused_offline("regular release.json", self.pin)
        self.assertEqual((list(outside.iterdir()), self.registry.downloads()), ([], []))

    def test_fetch_refuses_an_unpinned_or_altered_record(self):
        self.refused_offline("no registry pin", fetch_model, self.component(), self.store)
        self.pin()
        component = self.component()
        record, = (self.store / "pins").iterdir()
        record.chmod(0o600)
        record.write_bytes(record.read_bytes() + b"\n")
        self.refused_offline("differs from model.revision", fetch_model, component, self.store)
        record.unlink()
        self.refused_offline("missing or linked", fetch_model, component, self.store)


if __name__ == "__main__":
    unittest.main()
