import copy
import os
import unittest
from unittest.mock import patch

from releasekit.core import GateError
from releasekit.registries import RemoteFile, mlflow_file_size, resolve

HEAD, OLD = "a1" * 20, "b2" * 20
BLOB, LFS_SHA = "64bcc167c3792b6edbfe08deee5d3456a5a540f0", "df" * 32
HUB_API = "https://huggingface.co/api/models/acme/Tiny.v1/revision/"
RUN, OTHER_RUN, MODEL_ID = "7a" * 16, "d4" * 16, "m-" + "42" * 16
SERVER = "https://mlflow.test:8443"
QUERY = "?name=ark+linear%2B%C3%A9"
NAME = "ark linear+é"
WEIGHTS = "onnx/model.onnx"


def hub_reply(commit=HEAD, **changes):
    return {"id": "acme/Tiny.v1", "private": False, "gated": False, "sha": commit,
            "tags": ["onnx", "license:apache-2.0"], "cardData": {"license": "apache-2.0"},
            "siblings": [{"rfilename": "README.md", "blobId": BLOB, "size": 1588},
                         {"rfilename": WEIGHTS, "blobId": "65" * 20, "size": 452632,
                          "lfs": {"sha256": LFS_SHA, "size": 452632, "pointerSize": 131}}],
            "hashAlgorithm": "sha1", **changes}


def version_reply(**changes):
    return {"name": NAME, "version": "1", "creation_timestamp": 1798656620129,
            "last_updated_timestamp": 1798656620129, "current_stage": "None", "description": "",
            "source": f"runs:/{RUN}/model", "run_id": RUN, "status": "READY", "run_link": "",
            "aliases": ["candidate"], "tags": [{"key": "stage", "value": "trial"},
                                               {"key": "license", "value": "Apache-2.0"}], **changes}


def mlflow_replies(server=SERVER, artifact_uri=None, location=None, info=None, **changes):
    api, record = server + "/api/2.0/mlflow/", version_reply(**changes)
    run = {"run_id": RUN, "run_uuid": RUN, "status": "FINISHED", "lifecycle_stage": "active",
           "artifact_uri": artifact_uri or f"mlflow-artifacts:/1/{RUN}/artifacts", **(info or {})}
    return {api + "registered-models/alias" + QUERY + "&alias=candidate": {"model_version": record},
            api + "model-versions/get" + QUERY + "&version=1": {"model_version": record},
            api + "model-versions/get-download-uri" + QUERY + f"&version={record['version']}":
                {"artifact_uri": location or record["source"]},
            api + "runs/get?run_id=" + RUN: {"run": {"info": run, "data": {}}}}


class RegistryTest(unittest.TestCase):
    def setUp(self):
        self.replies, self.calls = {}, []

        def metadata(url, token=None):
            self.calls.append((url, token))
            if url not in self.replies:
                raise GateError("registry returned HTTP 404")
            return copy.deepcopy(self.replies[url])

        for context in (patch("releasekit.registries.metadata", metadata),
                        patch.dict(os.environ, {"MLFLOW_TRACKING_URI": SERVER, "HF_TOKEN": "ambient",
                                                "MLFLOW_TRACKING_TOKEN": "ambient"})):
            context.start()
            self.addCleanup(context.stop)

    def hub(self, revision="main", paths=(WEIGHTS,), **reply):
        self.replies = {HUB_API + revision + "?blobs=true": hub_reply(**reply)}
        return resolve("hf://acme/Tiny.v1@" + revision, list(paths))

    def mlflow(self, selector="/1", **reply):
        self.replies = mlflow_replies(**reply)
        return resolve(f"models:/{NAME}{selector}", [WEIGHTS])

    def test_hub_branch_resolves_to_commit_urls_and_digests(self):
        found = self.hub(paths=["README.md", WEIGHTS])
        self.assertEqual(found.ref, "hf://acme/Tiny.v1@" + HEAD)
        self.assertEqual((found.license, found.source_id), ("apache-2.0", None))
        base = f"https://huggingface.co/acme/Tiny.v1/resolve/{HEAD}/"
        self.assertEqual(found.files, {
            "README.md": RemoteFile(base + "README.md", 1588, blob=BLOB),
            WEIGHTS: RemoteFile(base + WEIGHTS, 452632, sha256=LFS_SHA)})

    def test_hub_commit_replays_after_the_branch_moves(self):
        first = self.hub(commit=OLD)
        moved = self.hub(commit=HEAD)
        self.assertNotEqual(moved.ref, first.ref)
        self.assertNotEqual(moved.origin_sha256, first.origin_sha256)
        for commit in (OLD, OLD.upper()):
            with self.subTest(commit):
                self.assertEqual(self.hub(commit, commit=OLD), first)
                with self.assertRaises(GateError):
                    self.hub(commit, commit=HEAD)

    def test_hub_tag_is_escaped_in_the_request(self):
        self.replies = {HUB_API + "v1.0%2Bcpu?blobs=true": hub_reply()}
        self.assertEqual(resolve("hf://acme/Tiny.v1@v1.0+cpu", [WEIGHTS]), self.hub())

    def test_hub_ignores_unrelated_rows(self):
        rows = hub_reply()["siblings"]
        self.assertEqual(self.hub(siblings=[*rows, {"rfilename": "other.bin"}, None]), self.hub())

    def test_hub_rejects_mismatched_or_malformed_replies(self):
        card, weights = hub_reply()["siblings"]
        lfs = weights["lfs"]
        cases = {"renamed": {"id": "acme/tiny.v1"}, "short commit": {"sha": HEAD[:8]},
                 "unsupported algorithm": {"hashAlgorithm": "sha256"},
                 "no commit": {"sha": None}, "SHA-256 commit": {"sha": "a" * 64},
                 "no files": {"siblings": None}, "missing file": {"siblings": [card]},
                 "duplicate file": {"siblings": [weights, weights]}}
        for name, row in {"no size": {"size": None}, "text size": {"size": "9"},
                          "boolean size": {"size": True, "lfs": {**lfs, "size": True}},
                          "empty file": {"size": 0, "lfs": {**lfs, "size": 0}},
                          "LFS size": {"lfs": {**lfs, "size": 9}}, "LFS list": {"lfs": []},
                          "LFS digest": {"lfs": {**lfs, "sha256": "DF" * 32}},
                          "blob": {"lfs": None, "blobId": "65" * 19}}.items():
            cases[name] = {"siblings": [{**weights, **row}]}
        for name, reply in cases.items():
            with self.subTest(name), self.assertRaises(GateError):
                self.hub(**reply)

    def test_unusable_license_claims_are_absent(self):
        for card in (None, {}, "text", {"license": None}, {"license": ""}, {"license": ["mit", "gpl"]}):
            with self.subTest(card=card):
                self.assertIsNone(self.hub(cardData=card).license)
        claim = {"key": "license", "value": "MIT"}
        for tags in ([], [claim, claim], [{"key": "license"}], [{"key": "license", "value": "a\nb"}]):
            with self.subTest(tags=tags):
                self.assertIsNone(self.mlflow(tags=tags).license)

    def test_mlflow_alias_resolves_to_proxied_run_files(self):
        found = self.mlflow("@candidate")
        self.assertEqual(found.ref, f"models:/{NAME}/1")
        self.assertEqual((found.license, found.source_id), ("Apache-2.0", RUN))
        self.assertEqual(found.files, {WEIGHTS: RemoteFile(
            f"{SERVER}/api/2.0/mlflow-artifacts/artifacts/1/{RUN}/artifacts/model/{WEIGHTS}")})
        self.replies = {url: reply for url, reply in self.replies.items() if "alias" not in url}
        self.assertEqual(resolve(found.ref, [WEIGHTS]), found)

    def test_mlflow_rejects_a_changed_tracking_server_before_sending_metadata(self):
        found = self.mlflow("@candidate")
        self.calls.clear()
        for server in ("https://other.test", "https://mlflow.test:8444"):
            with self.subTest(server=server), patch.dict(os.environ, {"MLFLOW_TRACKING_URI": server}):
                with self.assertRaisesRegex(GateError, "tracking server differs"):
                    resolve(found.ref, [WEIGHTS], "synthetic", expected_tracking=found.tracking_sha256)
                self.assertEqual(self.calls, [])

    def test_mlflow_logged_model_needs_no_run(self):
        location = f"mlflow-artifacts:/1/models/{MODEL_ID}/artifacts"
        found = self.mlflow(source="models:/" + MODEL_ID, run_id="", location=location)
        self.assertEqual(found.source_id, MODEL_ID)
        self.assertEqual(found.files[WEIGHTS].url, f"{SERVER}/api/2.0/mlflow-artifacts/artifacts/"
                         f"1/models/{MODEL_ID}/artifacts/{WEIGHTS}")
        self.assertFalse([url for url, _ in self.calls if "runs/get" in url])

    def test_mlflow_proxy_lists_the_exact_file_in_its_directory(self):
        root = SERVER + "/api/2.0/mlflow-artifacts/artifacts"
        url = root + "/1/artifacts/a%2Bb%20c/onnx/model.onnx"
        query = root + "?path=1%2Fartifacts%2Fa%2Bb+c%2Fonnx"
        row = {"path": "model.onnx", "file_size": 33, "is_dir": False}
        self.replies[query] = {"files": [{"path": "notes", "is_dir": True}, row]}
        self.assertEqual(mlflow_file_size(url, "explicit"), 33)
        self.assertEqual(self.calls, [(query, "explicit")])
        for rows in ([], [row, row], [row | {"is_dir": True}], [row | {"path": "other.onnx"}],
                     [row | {"file_size": False}], [row | {"file_size": 0}], [{"path": "model.onnx"}]):
            self.replies[query] = {"files": rows}
            with self.subTest(rows=rows), self.assertRaises(GateError):
                mlflow_file_size(url, None)
        self.calls.clear()
        with self.assertRaises(GateError):
            mlflow_file_size(url.replace(SERVER, "https://other.test"), "explicit")
        self.assertEqual(self.calls, [])

    def test_mlflow_source_without_an_id_is_not_exposed(self):
        found = self.mlflow(source="mlflow-artifacts:/team a/model+1/", run_id=None)
        self.assertIsNone(found.source_id)
        self.assertEqual(self.mlflow(source="mlflow-artifacts:/team/model").source_id, RUN)
        self.assertEqual(found.files[WEIGHTS].url, f"{SERVER}/api/2.0/mlflow-artifacts/artifacts/"
                         f"team%20a/model%2B1/{WEIGHTS}")

    def test_mlflow_recreated_or_moved_version_changes_the_origin(self):
        pinned = self.mlflow()
        same_files = f"mlflow-artifacts:/1/{RUN}/artifacts/model"
        self.assertEqual(self.mlflow(location=same_files), pinned)
        for change in ({"creation_timestamp": 1798656620130}, {"run_id": ""},
                       {"source": f"runs:/{RUN}/other", "location": same_files},
                       {"location": f"mlflow-artifacts:/2/{RUN}/artifacts/model"},
                       {"artifact_uri": f"mlflow-artifacts:/2/{RUN}/artifacts"}):
            with self.subTest(change):
                found = self.mlflow(**change)
                self.assertEqual(found.ref, pinned.ref)
                self.assertNotEqual(found.origin_sha256, pinned.origin_sha256)
        with patch.dict(os.environ, {"MLFLOW_TRACKING_URI": "https://other.test"}):
            self.assertNotEqual(self.mlflow(server="https://other.test").origin_sha256, pinned.origin_sha256)
        unrelated = self.mlflow(last_updated_timestamp=1, aliases=[], description="edited")
        self.assertEqual(unrelated, pinned)

    def test_mlflow_rejects_mismatched_or_malformed_replies(self):
        for change in ({"name": "ark"}, {"version": "2"}, {"version": "01"}, {"version": 1},
                       {"status": "PENDING_REGISTRATION"}, {"status": None},
                       {"run_id": "../x", "source": "mlflow-artifacts:/1"}, {"run_id": OTHER_RUN},
                       {"run_id": False}, {"run_id": []}, {"creation_timestamp": None}, {"creation_timestamp": True},
                       {"source": None, "location": "mlflow-artifacts:/1"},
                       {"tags": {}}, {"tags": ["license"]},
                       {"info": {"run_id": OTHER_RUN}}, {"info": {"artifact_uri": None}},
                       {"source": "models:/" + MODEL_ID, "location": f"runs:/{RUN}/model"}):
            with self.subTest(change), self.assertRaises(GateError):
                self.mlflow(**change)
        for version in ("01", "latest", 1, None):
            with self.subTest(alias_version=version), self.assertRaises(GateError):
                self.mlflow("@candidate", version=version)

    def test_mlflow_never_follows_foreign_artifact_addresses(self):
        for uri in ("s3://key:hidden@bucket/model", "file:///hidden/model", "/hidden/model",
                    "https://hidden.test/model", "mlflow-artifacts://hidden.test/1/model",
                    "mlflow-artifacts:///1/hidden", "mlflow-artifacts:/", "mlflow-artifacts:/1/../hidden",
                    "mlflow-artifacts:/1/%2e%2e/hidden", "mlflow-artifacts:/1/hidden?x=1",
                    "mlflow-artifacts:/1/hidden#x", "mlflow-artifacts:/1\\hidden",
                    "mlflow-artifacts:/1/./hidden",
                    "mlflow-artifacts:/1/hidden\n", "models:/hidden/1", f"runs:/{RUN}/../hidden"):
            for reply in ({"location": uri}, {"artifact_uri": uri}):
                with self.subTest(reply), self.assertRaises(GateError) as caught:
                    self.mlflow(**reply)
                self.assertNotIn("hidden", str(caught.exception))

    def test_mlflow_server_address(self):
        for value in ("HTTPS://MLflow.test:8443/", "http://127.0.0.1:5000"):
            with self.subTest(value), patch.dict(os.environ, {"MLFLOW_TRACKING_URI": value}):
                server = value.lower().rstrip("/")
                self.assertTrue(self.mlflow(server=server).files[WEIGHTS].url.startswith(server + "/api/"))
        self.calls.clear()
        for value in ("", "databricks", "file:///hidden", "http://mlflow.test", "http://localhost:5000",
                      "http://127.0.0.1", "http://127.0.0.1:5000@hidden.test", "https://me:hidden@mlflow.test",
                      SERVER + "/hidden", SERVER + "//", SERVER + "?hidden=1",
                      SERVER + "#hidden", SERVER + "\n"):
            with self.subTest(value), patch.dict(os.environ, {"MLFLOW_TRACKING_URI": value}):
                with self.assertRaises(GateError) as caught:
                    self.mlflow()
                self.assertNotIn("hidden", str(caught.exception))
        self.assertEqual(self.calls, [])

    def test_only_the_given_token_is_sent(self):
        self.replies = {HUB_API + "main?blobs=true": hub_reply(), **mlflow_replies()}
        for token in (None, "synthetic"):
            self.calls.clear()
            for ref in ("hf://acme/Tiny.v1@main", f"models:/{NAME}@candidate"):
                self.assertNotIn("synthetic", repr(resolve(ref, [WEIGHTS], token)))
            self.assertEqual({sent for _, sent in self.calls}, {token})

    def test_bad_references_and_paths_stop_before_any_request(self):
        for ref in ("", None, "acme/tiny", "hf://acme/tiny", "hf://acme/tiny@", "hf://tiny@main",
                    "hf://acme/tiny/x@main", "hf://../tiny@main", "hf://acme/..@main",
                    "hf://acme/tiny@refs/pr/1",
                    "hf://acme/tiny@../main", "hf://acme/tiny@main?x=1", "hf://acme/tiny@main\n",
                    "hf://me:pw@acme/tiny@main", "https://huggingface.co/acme/tiny", "models:/ark",
                    "models:/ark?param/1", "models:/ark#mirror/1", "models:/ark\\test/1",
                    "models:/ark/latest", "models:/ark/Production", "models:/ark/0", "models:/ark/01",
                    "models:/ark/1/x", "models:/ark/1@candidate", "models:/ark@", "models:/ark@a b",
                    "models://host/ark/1", "models:/ ark/1", "models:/a\nb/1", "models:/" + MODEL_ID):
            with self.subTest(ref), self.assertRaises(GateError):
                resolve(ref, [WEIGHTS])
        for paths in ([], WEIGHTS, [None], [""], ["/model.onnx"], ["../model.onnx"], ["a//b"], ["a\\b"],
                      ["a/./b"], ["%2e%2e/b"], ["a?b"], [WEIGHTS, WEIGHTS], ["A.onnx", "a.onnx"]):
            for ref in ("hf://acme/Tiny.v1@main", f"models:/{NAME}/1"):
                with self.subTest(paths=paths, ref=ref), self.assertRaises(GateError):
                    resolve(ref, paths)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
