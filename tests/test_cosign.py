import base64
import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from releasekit.core import GateError, digest, encode
from releasekit.cosign import sign, verify

COSIGN = shutil.which("cosign")
PASSWORD = "synthetic-test-password"


def provenance(archive):
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": archive.name, "digest": {"sha256": digest(archive)}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"buildType": "https://example.com/build/v1",
                                              "externalParameters": {"count": 9007199254740993}},
                          "runDetails": {"builder": {"id": "https://example.com/빌더"}}}}


def wrap(raw, **changes):
    envelope = {"payload": base64.b64encode(raw).decode(),
                "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "AAAA"}]}
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {"publicKey": {"hint": "test"}},
            "dsseEnvelope": {**envelope, **changes}}


def executable(path, text):
    path.write_text("#!/bin/sh\n" + text, encoding="utf-8")
    path.chmod(0o755)


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.archive = self.root / "release.zip"
        self.archive.write_bytes(b"synthetic archive")
        self.statement = provenance(self.archive)


class ParsingWithStubCosignTest(Case):
    def setUp(self):
        super().setUp()
        tools = self.root / "tools"
        tools.mkdir()
        executable(tools / "cosign", "exit 0\n")
        self.public = self.root / "test.pub"
        self.public.write_text("unused", encoding="utf-8")
        env = patch.dict(os.environ, PATH=str(tools))
        env.start()
        self.addCleanup(env.stop)

    def test_ambiguous_bundles_are_rejected(self):
        raw = encode(self.statement)
        good = wrap(raw)
        text = json.dumps(good)
        self.assertEqual(verify(self.archive, text.encode(), self.public), self.statement)
        encoded = good["dsseEnvelope"]["payload"]
        renamed = {**good, "dsse_envelope": good["dsseEnvelope"]}
        del renamed["dsseEnvelope"]
        cases = {
            "duplicate envelope": text[:-1] + ', "dsseEnvelope": {}}',
            "second document": text + "{}",
            "UTF-16": text.encode("utf-16"),
            "alternate field name": renamed,
            "extra content": {**good, "messageSignature": {}},
            "wrong bundle version": {**good, "mediaType": "application/json"},
            "unexpected verification material": {**good, "verificationMaterial": {"certificate": {}}},
            "extra envelope field": wrap(raw, payload_type="text/plain"),
            "payload type": wrap(raw, payloadType="application/json"),
            "line break in payload": wrap(raw, payload=encoded[:8] + "\n" + encoded[8:]),
            "not an object": [],
            "excessively nested": "[" * 2000 + "]" * 2000,
        }
        for name, bundle in cases.items():
            if isinstance(bundle, (dict, list)):
                bundle = json.dumps(bundle)
            data = bundle if isinstance(bundle, bytes) else bundle.encode()
            with self.subTest(name), self.assertRaises(ValueError):
                verify(self.archive, data, self.public)

    def test_ambiguous_statements_are_rejected(self):
        raw = json.dumps(self.statement)
        cases = {
            "duplicate predicate": raw[:-1] + ', "predicate": {}}',
            "NaN": raw.replace("9007199254740993", "NaN"),
            "overflow": raw.replace("9007199254740993", "1e999"),
            "second document": raw + "{}",
            "extra field": json.dumps({**self.statement, "Subject": []}),
            "other archive": raw.replace(digest(self.archive), "0" * 64),
            "other name": raw.replace("release.zip", "other.zip"),
            "second digest": raw.replace('{"sha256"', '{"sha512": "00", "sha256"'),
        }
        for name, text in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                verify(self.archive, encode(wrap(text.encode())), self.public)

    def test_wrong_statement_is_refused_before_cosign_runs(self):
        self.archive.write_bytes(b"replaced archive")
        with patch.dict(os.environ, PATH=str(self.root), COSIGN_PASSWORD=PASSWORD):
            with self.assertRaises(GateError):
                sign(self.archive, self.statement, self.public, self.public)

    def test_missing_cosign_is_an_error(self):
        with patch.dict(os.environ, PATH=str(self.root)), self.assertRaisesRegex(GateError, "Cosign"):
            verify(self.archive, encode(wrap(encode(self.statement))), self.public)


@unittest.skipUnless(os.getenv("KIT_TEST_COSIGN") == "1", "set KIT_TEST_COSIGN=1 for live Cosign tests")
class LiveCosignTest(Case):
    @classmethod
    def setUpClass(cls):
        if not COSIGN:
            raise RuntimeError("KIT_TEST_COSIGN=1 requires Cosign on PATH")
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.keys = Path(folder.name)
        env = patch.dict(os.environ, COSIGN_PASSWORD=PASSWORD)
        env.start()
        cls.addClassCleanup(env.stop)
        for name in ("signer", "other"):
            subprocess.run([COSIGN, "generate-key-pair", "--output-key-prefix", name],
                           cwd=cls.keys, check=True, capture_output=True, timeout=60)
        cls.key, cls.public = cls.keys / "signer.key", cls.keys / "signer.pub"

    def attest_unchecked(self, statement):
        source, bundle = self.root / "statement.json", self.root / "bundle.json"
        config = self.root / "config.json"
        source.write_bytes(encode(statement))
        for args in (["signing-config", "create", "--out", config],
                     ["attest-blob", "--statement", source, "--bundle", bundle, "--key", self.key,
                      "--signing-config", config, "--yes"]):
            subprocess.run([COSIGN, *args], check=True, capture_output=True, timeout=60)
        return bundle.read_bytes()

    def test_round_trip_returns_the_signed_statement(self):
        bundle = sign(self.archive, self.statement, self.key, self.public)
        self.assertEqual(verify(self.archive, bundle, self.public), self.statement)

    def test_cosign_field_aliases_are_rejected(self):
        bundle = sign(self.archive, self.statement, self.key, self.public)
        aliases = {"dsseEnvelope": "dsse_envelope", "mediaType": "media_type",
                   "verificationMaterial": "verification_material"}
        for original, alias in aliases.items():
            record = json.loads(bundle)
            record[alias] = record.pop(original)
            with self.subTest(alias=alias), self.assertRaises(GateError):
                verify(self.archive, encode(record), self.public)

    def test_archive_above_the_cosign_blob_limit(self):
        with self.archive.open("wb") as stream:
            stream.truncate(129 * 1024 * 1024)
        statement = provenance(self.archive)
        bundle = sign(self.archive, statement, self.key, self.public)
        self.assertEqual(verify(self.archive, bundle, self.public), statement)

    def test_wrong_key_bytes_or_signature(self):
        bundle = sign(self.archive, self.statement, self.key, self.public)
        with self.assertRaises(GateError):
            verify(self.archive, bundle, self.keys / "other.pub")
        forged = copy.deepcopy(self.statement)
        forged["predicate"]["runDetails"]["builder"]["id"] = "https://example.com/forged"
        record = json.loads(bundle)
        record["dsseEnvelope"]["payload"] = base64.b64encode(encode(forged)).decode()
        for name, data in {"payload": encode(record), "empty": b"", "truncated": bundle[:-9]}.items():
            with self.subTest(name), self.assertRaises(GateError):
                verify(self.archive, data, self.public)
        self.archive.write_bytes(b"replaced archive")
        with self.assertRaises(GateError):
            verify(self.archive, bundle, self.public)

    def test_authentic_statement_for_something_else(self):
        other = {"name": "other.zip", "digest": {"sha256": "0" * 64}}
        changes = {
            "other archive": {"subject": [other]},
            "wrong name": {"subject": [{**self.statement["subject"][0], "name": "other.zip"}]},
            "second subject": {"subject": self.statement["subject"] + [other]},
            "old statement": {"_type": "https://in-toto.io/Statement/v0.1"},
            "other predicate": {"predicateType": "https://example.com/other/v1"},
        }
        for name, change in changes.items():
            statement = {**self.statement, **change}
            with self.subTest(name):
                bundle = self.attest_unchecked(statement)
                with self.assertRaises(GateError):
                    verify(self.archive, bundle, self.public)
                with self.assertRaises(GateError):
                    sign(self.archive, statement, self.key, self.public)

    def test_signing_key_and_password_must_match(self):
        with self.assertRaises(GateError):
            sign(self.archive, self.statement, self.key, self.keys / "other.pub")
        with patch.dict(os.environ, COSIGN_PASSWORD="wrong"), self.assertRaises(GateError):
            sign(self.archive, self.statement, self.key, self.public)
        with patch.dict(os.environ):
            del os.environ["COSIGN_PASSWORD"]
            with self.assertRaises(GateError):
                sign(self.archive, self.statement, self.key, self.public)

    def test_only_local_files_are_keys(self):
        bundle = sign(self.archive, self.statement, self.key, self.public)
        with patch.dict(os.environ, TEST_KEY=self.key.read_text(), TEST_PUB=self.public.read_text()):
            for ref in ("env://TEST_PUB", "env://TEST_KEY", "k8s://test/key", "awskms:///test",
                        "https://127.0.0.1:9/key", "-", str(self.keys)):
                for value in (ref, Path(ref)):
                    with self.subTest(value=value):
                        with self.assertRaises(GateError):
                            verify(self.archive, bundle, value)
                        with self.assertRaises(GateError):
                            sign(self.archive, self.statement, value, self.public)

    def test_cosign_receives_no_ambient_identity_or_stray_password(self):
        tools, log = self.root / "tools", self.root / "log"
        tools.mkdir()
        log.mkdir()
        executable(tools / "cosign", f'printf "%s\\n" "$@" > "{log}/$1.argv"\n'
                                     f'env > "{log}/$1.env"\nexec "{COSIGN}" "$@"\n')
        ambient = {"PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
                   "SIGSTORE_ID_TOKEN": "ambient", "COSIGN_REPOSITORY": "ambient",
                   "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "ambient", "HTTPS_PROXY": "http://ambient"}
        with patch.dict(os.environ, ambient):
            sign(self.archive, self.statement, self.key, self.public)
        steps = {"signing-config", "trusted-root", "attest-blob", "verify-blob-attestation"}
        self.assertEqual({p.stem for p in log.glob("*.argv")}, steps)
        for step in steps:
            env = (log / f"{step}.env").read_text()
            argv = (log / f"{step}.argv").read_text().splitlines()
            self.assertFalse([arg for arg in argv if PASSWORD in arg])
            self.assertEqual("--trusted-root" in argv, step.endswith(("-blob", "-attestation")))
            self.assertNotIn("ambient", env)
            self.assertEqual(PASSWORD in env, step == "attest-blob")


if __name__ == "__main__":
    unittest.main()
