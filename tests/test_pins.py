import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from releasekit.core import GateError, encode, files_under, load_project, read, sha
from releasekit.pins import (PREFIX, blob_path, check_claim, inventory_at, pin_id, read_pin,
                             validate_pin, weight_format, weight_path)

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/linear"
RUN = "7" * 32


class PinTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "project"
        shutil.copytree(EXAMPLE, self.project)
        self.manifest = read(self.project / "release.json")
        self.runtime, self.model = self.manifest["components"]
        self.folder = self.project / "payload/model"
        self.weights = self.folder / "weights.json"
        self.data = self.weights.read_bytes()
        self.blob_id = sha(self.data)
        self.pin = {"nonce": "a" * 64, "ref": "models:/risk score/12", "origin_sha256": "b" * 64,
                    "tracking_sha256": "c" * 64, "source_id": RUN, "path": "export/model.json", "weights": "weights.json",
                    "size": len(self.data), "sha256": self.blob_id, "license": "apache-2.0",
                    "digest_basis": "first-download"}
        self.pins = self.root / "store"
        for name in ("pins", "blobs"):
            (self.pins / name).mkdir(parents=True)
        self.blob = self.pins / "blobs" / self.blob_id
        self.blob.write_bytes(self.data)
        self.record = self.commit(encode(self.pin))

    def commit(self, data):
        self.model["model"]["revision"] = PREFIX + sha(data)
        path = self.pins / "pins" / (sha(data) + ".json")
        path.write_bytes(data)
        return path

    def move_weights(self, name):
        self.model["files"][name] = self.model["files"].pop(self.model["model"]["weights"])
        self.model["model"]["weights"] = name

    def inventory(self):
        return inventory_at(self.folder, self.model, self.pins)

    def test_marker_selects_registry_models(self):
        self.assertEqual(pin_id(self.model), self.record.stem)
        self.assertIsNone(pin_id(self.runtime))
        self.assertIsNone(pin_id({"model": {"revision": "pin-sha256-experiment"}}))
        for model in (None, [], {}, {"revision": None}, {"revision": "scalar-params-0.2.0"}):
            self.assertIsNone(pin_id({"model": model}))
        for value in ("", "a" * 63, "A" * 64, "a" * 64 + "\n", "../" + "a" * 61):
            with self.subTest(value=value), self.assertRaises(GateError):
                pin_id({"model": {"revision": PREFIX + value}})
        for value in ("Pin-SHA256:" + "a" * 64, "pin-SHA256:"):
            with self.subTest(value=value), self.assertRaises(GateError):
                pin_id({"model": {"revision": value}})

    def test_canonical_pins(self):
        self.assertIs(validate_pin(self.pin, self.model), self.pin)
        hub = "hf://example-org/Tiny.Model_1@" + "c" * 40
        for change in ({"source_id": None}, {"source_id": "m-" + RUN}, {"license": None},
                       {"ref": hub, "tracking_sha256": None, "source_id": None, "digest_basis": "registry"},
                       {"digest_basis": "reviewer"}):
            with self.subTest(change=change):
                validate_pin({**self.pin, **change}, self.model)

    def test_malformed_pins(self):
        commit = "c" * 40
        cases = {
            "nonce": [None, "", "a" * 63, "A" * 64, "a" * 64 + "\n"],
            "origin_sha256": [None, "b" * 65],
            "tracking_sha256": [None, "a" * 63, 1, "A" * 64],
            "sha256": [1, "sha256:" + "a" * 64],
            "ref": [None, "hf://owner/name", "hf://owner/name@main", "hf://owner/name@" + commit.upper(),
                    "hf://name@" + commit, "hf://a/b/c@" + commit, f"hf://owner/name@{commit}?x=1",
                    "https://huggingface.co/owner/name@" + commit, "hf://../name@" + commit,
                    "models:/risk@champion", "models:/risk", "models:/risk/0", "models:/risk/01",
                    "models:/risk/-1", "models:/risk/latest", "models:/a/b/1", "models://risk/1",
                    "models:/ risk/1", "models:/ri\nsk/1", "models:/risk/1\n", "models:/risk/١"],
            "source_id": ["", "7" * 31, "F" * 32, "m-" + "7" * 31, "x-" + RUN, 7],
            "path": [None, "", "/model.json", "../model.json", "a//model.json", "a\\model.json",
                     "model.json/", "a/./model.json", "a/con.json", "model.pkl", "json",
                     "model.gguf", "model.index.json", "w-00001-of-00003.json", "https://host/model.json"],
            "weights": [None, "../weights.json", "/weights.json", "weights.JSON", "weights.onnx"],
            "size": [None, 0, -1, True, 1.0, "61"],
            "license": ["", " mit", "mit\n", ["mit"], 1],
            "digest_basis": [None, [], "trusted", "Registry", "registry"],
        }
        for key, values in cases.items():
            for value in values:
                pin = {**self.pin, key: value}
                if key == "ref":
                    pin["source_id"] = None
                with self.subTest(key=key, value=value), self.assertRaises(GateError):
                    validate_pin(pin)
        with self.assertRaises(GateError):
            validate_pin({**self.pin, "ref": "hf://owner/name@" + commit})
        for pin in (None, [], {**self.pin, "alias": "champion"},
                    {k: v for k, v in self.pin.items() if k != "nonce"}):
            with self.subTest(pin=pin), self.assertRaises(GateError):
                validate_pin(pin)

    def test_weight_selection_excludes_indexes_and_shards(self):
        for name in ("index.json", "model.safetensors.index.fp16.json", "model-INDEX.json",
                     "model_00001-of-00002.safetensors", "model-00001-of-00002.fp16.safetensors",
                     "checkpoint/0001-of-0003.gguf"):
            with self.subTest(name=name), self.assertRaises(GateError):
                weight_format(name)
        for name in ("weights.json", "index.safetensors", "index.json/weight.onnx", "stock-index.gguf"):
            with self.subTest(name=name):
                self.assertEqual(weight_format(name), name.split(".")[-1])

    def test_pin_must_describe_the_component(self):
        for change in ({"weights": "other.json"}, {"sha256": "d" * 64}, {"license": "mit"},
                       {"path": "model.onnx", "weights": "weights.onnx"}):
            with self.subTest(change=change):
                validate_pin({**self.pin, **change})
                with self.assertRaises(GateError):
                    validate_pin({**self.pin, **change}, self.model)
        self.model["model"]["format"] = "onnx"
        with self.assertRaises(GateError):
            validate_pin(self.pin, self.model)

    def test_license_claims(self):
        self.assertIs(check_claim("apache-2.0", "Apache-2.0"), True)
        for claim in (None, "", " ", "other", "Unknown", "NOASSERTION"):
            with self.subTest(claim=claim):
                self.assertIs(check_claim(claim, "Apache-2.0"), False)
        for claim in ("mit", "apache", "other-license", "llama3.1"):
            with self.subTest(claim=claim), self.assertRaises(GateError):
                check_claim(claim, "Apache-2.0")

    def test_a_short_license_claim_cannot_choose_terms_for_the_reviewer(self):
        for reviewed in ("GPL-3.0-only", "GPL-3.0-or-later"):
            with self.subTest(reviewed=reviewed), self.assertRaises(GateError):
                check_claim("gpl-3.0", reviewed)

    def test_read_pin_returns_the_committed_bytes(self):
        self.assertEqual(read_pin(self.record, self.model), (self.pin, encode(self.pin)))
        evidence = self.root / "model.pin.json"
        shutil.copyfile(self.record, evidence)
        self.assertEqual(read_pin(evidence, self.model)[1], encode(self.pin))

    def test_read_pin_refuses_changed_or_linked_records(self):
        with self.assertRaises(GateError):
            read_pin(self.record, {**self.model, "model": {"revision": "ordinary"}})
        self.record.write_bytes(json.dumps(self.pin).encode())
        with self.assertRaises(GateError):
            read_pin(self.record, self.model)
        moved = self.root / "moved.json"
        moved.write_bytes(encode(self.pin))
        self.record.unlink()
        with self.assertRaises(GateError):
            read_pin(self.record, self.model)
        self.record.symlink_to(moved)
        with self.assertRaises(GateError):
            read_pin(self.record, self.model)

    def test_pin_directory_must_not_be_a_link(self):
        folder = self.record.parent
        actual = self.root / "moved"
        folder.rename(actual)
        folder.symlink_to(actual)
        with self.assertRaises(GateError):
            read_pin(self.record, self.model)

    def test_read_pin_checks_committed_content(self):
        text = encode(self.pin).decode()
        for data in (text.replace("{", '{"size": 1,', 1).encode(), text.encode("utf-16"),
                     encode({**self.pin, "token": "x"}), encode({**self.pin, "sha256": "d" * 64}),
                     b"not json", b"[" * 5000, b" " * 65537 + encode(self.pin)):
            with self.subTest(data=data[:20]), self.assertRaises(ValueError):
                read_pin(self.commit(data), self.model)

    def test_blob_needs_no_pin_record(self):
        shutil.rmtree(self.pins / "pins")
        self.assertEqual(blob_path(self.pins, self.blob_id), self.blob)
        (self.pins / "private").write_bytes(self.data)
        for value in (None, "", "../private", "A" * 64, "e" * 64):
            with self.subTest(value=value), self.assertRaises(GateError):
                blob_path(self.pins, value)
        with self.assertRaises(GateError):
            blob_path(None, self.blob_id)

    def test_blob_refuses_links_and_directories(self):
        linked = self.root / "linked"
        linked.symlink_to(self.pins)
        with self.assertRaises(GateError):
            blob_path(linked, self.blob_id)
        real = self.root / "real"
        self.blob.rename(real)
        self.blob.symlink_to(real)
        with self.assertRaises(GateError):
            blob_path(self.pins, self.blob_id)
        self.blob.unlink()
        self.blob.mkdir()
        with self.assertRaises(GateError):
            blob_path(self.pins, self.blob_id)
        self.blob.rmdir()
        (self.pins / "blobs").rename(self.root / "blobs")
        (self.pins / "blobs").symlink_to(self.root / "blobs")
        real.rename(self.root / "blobs" / self.blob_id)
        with self.assertRaises(GateError):
            blob_path(self.pins, self.blob_id)

    def test_store_supplies_absent_weights(self):
        self.assertEqual(weight_path(self.folder, self.model, None), self.weights)
        self.move_weights("Alpha.json")
        self.weights = self.weights.rename(self.folder / "Alpha.json")
        local = inventory_at(self.folder, self.model)
        self.assertEqual(list(local), list(files_under(self.folder)))
        self.weights.unlink()
        self.assertEqual(weight_path(self.folder, self.model, self.pins), self.blob)
        self.assertEqual(list(self.inventory().items()), list(local.items()))
        for store in (None, self.root / "missing"):
            with self.subTest(store=store), self.assertRaises(GateError):
                inventory_at(self.folder, self.model, store)

    def test_store_supplies_nested_weights(self):
        self.move_weights("onnx/weights.json")
        self.weights.unlink()
        self.assertEqual(self.inventory(), self.model["files"])
        (self.folder / "onnx").mkdir()
        self.assertEqual(self.inventory(), self.model["files"])
        self.weights = self.folder / "onnx/weights.json"
        self.weights.write_bytes(self.data)
        self.assertEqual(weight_path(self.folder, self.model, self.pins), self.weights)
        self.assertEqual(self.inventory(), self.model["files"])

    def test_tampered_weights(self):
        self.weights.write_bytes(self.data + b" ")
        self.assertEqual(weight_path(self.folder, self.model, self.pins), self.weights)
        with self.assertRaises(GateError):
            self.inventory()
        self.weights.unlink()
        self.blob.write_bytes(bytes(len(self.data)))
        with self.assertRaises(GateError):
            self.inventory()

    def test_edited_card_remains_lockable(self):
        self.weights.unlink()
        (self.folder / "MODEL_CARD.md").write_text("reviewed")
        (self.folder / "NOTICE").write_text("notice")
        actual = self.inventory()
        self.assertEqual(actual["MODEL_CARD.md"], sha(b"reviewed"))
        self.assertEqual(set(actual), {"LICENSE", "MODEL_CARD.md", "NOTICE", "weights.json"})

    def test_links_and_directories_never_fall_back_to_the_store(self):
        self.weights.unlink()
        for target in (self.blob, self.root / "dangling"):
            self.weights.symlink_to(target)
            for call in (self.inventory, lambda: weight_path(self.folder, self.model, self.pins)):
                with self.subTest(target=target), self.assertRaises(GateError):
                    call()
            self.weights.unlink()
        self.weights.mkdir()
        with self.assertRaises(GateError):
            self.inventory()

    def test_nested_weights_refuse_links_and_files_as_parents(self):
        self.move_weights("onnx/weights.json")
        self.weights.unlink()
        parent = self.folder / "onnx"
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "weights.json").write_bytes(self.data)
        for target in (outside, self.root / "dangling"):
            parent.symlink_to(target)
            with self.subTest(target=target), self.assertRaises(GateError):
                weight_path(self.folder, self.model, self.pins)
            parent.unlink()
        parent.write_text("file")
        with self.assertRaises(GateError):
            weight_path(self.folder, self.model, self.pins)
        parent.unlink()
        linked = self.root / "payload"
        linked.symlink_to(self.folder)
        with self.assertRaises(GateError):
            weight_path(linked, self.model, self.pins)

    @unittest.skipIf(os.path.exists(__file__.upper()), "case-sensitive filesystem required")
    def test_names_that_differ_only_in_case(self):
        self.weights.unlink()
        for name in ("Weights.json", "WEIGHTS.JSON"):
            shadow = self.folder / name
            for create, remove in ((shadow.mkdir, shadow.rmdir), (shadow.touch, shadow.unlink)):
                create()
                with self.subTest(name=name), self.assertRaises(GateError):
                    weight_path(self.folder, self.model, self.pins)
                with self.subTest(name=name), self.assertRaises(GateError):
                    self.inventory()
                remove()
        self.move_weights("onnx/weights.json")
        (self.folder / "ONNX").mkdir()
        with self.assertRaises(GateError):
            self.inventory()

    def test_missing_card_and_unrelated_files(self):
        self.weights.unlink()
        extra = self.folder / "tokenizer.json"
        extra.write_text("{}")
        with self.assertRaises(GateError):
            self.inventory()
        extra.unlink()
        (self.folder / "MODEL_CARD.md").unlink()
        with self.assertRaises(GateError):
            self.inventory()

    def test_unsafe_manifest_names(self):
        (self.project / "payload/outside.json").write_bytes(self.data)
        for name in ("../outside.json", str(self.weights), "a/../weights.json", "weights.pkl", None, []):
            model = {**self.model, "model": {**self.model["model"], "weights": name}}
            if isinstance(name, str):
                model["files"] = {**self.model["files"], name: self.blob_id}
            for call in (weight_path, inventory_at):
                with self.subTest(name=name, call=call), self.assertRaises(GateError):
                    call(self.folder, model, self.pins)
        for files in (None, [], {}, {"weights.json": "../pins"}):
            with self.subTest(files=files), self.assertRaises(GateError):
                inventory_at(self.folder, {**self.model, "files": files}, self.pins)

    def test_ordinary_components_keep_their_behavior(self):
        runtime = self.project / "payload/runtime"
        self.assertEqual(inventory_at(runtime, self.runtime, self.pins), files_under(runtime))
        self.model["model"]["revision"] = "scalar-params-0.2.0"
        self.weights.write_bytes(b"{}")
        (self.folder / "extra.txt").write_text("extra")
        self.assertEqual(self.inventory(), files_under(self.folder))
        self.weights.unlink()
        self.assertEqual(weight_path(self.folder, self.model, self.pins), self.weights)
        self.assertNotIn("weights.json", self.inventory())

    def test_marker_fits_the_existing_manifest(self):
        (self.project / "release.json").write_bytes(encode(self.manifest))
        manifest, _ = load_project(self.project)
        self.assertEqual(pin_id(manifest["components"][1]), self.record.stem)


if __name__ == "__main__":
    unittest.main()
