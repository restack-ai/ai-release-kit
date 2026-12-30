import io
import json
import os
import pkgutil
import platform
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
from contextlib import chdir, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple
from unittest.mock import patch
from zipfile import ZipFile

from releasekit import __version__, cosign
from releasekit.__main__ import cli
from releasekit.core import GateError, digest, encode, identity, read, require, sha
from test_gate import script
from test_release import EXAMPLE, fake_tools
from tools.example_repos import ROOT, commit, create, git

TAG = "v1.0.0"
NAME = f"scalar-predictor-{TAG}-candidate.zip"
PRODUCT, KIT, SHA = "example/product", "example/kit", "a1" * 20
HOSTED = f"{KIT}@{SHA}"
BUILD_TYPE = "urn:uuid:2a3e356c-626d-488a-80b1-e0372bb00766"
LOCAL_BUILDER = "urn:uuid:ea320526-7d12-4f91-bf48-3403918e31b3"
RUN = f"https://github.com/{PRODUCT}/actions/runs/4815/attempts/2"
CLAIMS = {"GITHUB_REPOSITORY": PRODUCT, "KIT_WORKFLOW_REPOSITORY": KIT, "KIT_WORKFLOW_SHA": SHA,
          "GITHUB_RUN_ID": "4815", "GITHUB_RUN_ATTEMPT": "2"}


def seal(statement, public_key):
    payload = encode(statement).decode()
    return encode({"payload": payload, "mac": sha(public_key.read_bytes() + payload.encode())})


def opened(bundle):
    return json.loads(json.loads(bundle)["payload"])


def fake_verify(archive, bundle, public_key):
    statement = opened(bundle)
    require(bundle == seal(statement, public_key), "simulated signature mismatch")
    require(statement["subject"][0]["digest"]["sha256"] == digest(archive), "simulated subject mismatch")
    return statement


def fake_sign(archive, statement, key, public_key):
    require(key.read_text() == "private half of " + public_key.read_text(), "simulated key mismatch")
    bundle = seal(statement, public_key)
    fake_verify(archive, bundle, public_key)
    return bundle


def repack(source, target):
    with ZipFile(source) as old, ZipFile(target, "w") as new:
        for name in old.namelist():
            new.writestr(name, old.read(name))


def edit(path, change):
    value = read(path)
    change(value)
    path.write_bytes(encode(value))


class Product(NamedTuple):
    root: Path
    flags: list
    config: Path
    archive: Path
    private: Path

    @property
    def bundle(self):
        return self.archive.with_name(self.archive.name + ".sigstore.json")


@unittest.skipUnless(shutil.which("git"), "Git required")
class ProvenanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.fixture = Path(temp.name) / "sample"
        with redirect_stdout(io.StringIO()):
            create(cls.fixture)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.output, self.errors = io.StringIO(), io.StringIO()
        self.adapter = SimpleNamespace(sign=fake_sign, verify=fake_verify)
        for context in (redirect_stdout(self.output), redirect_stderr(self.errors), patch.dict(os.environ),
                        patch("releasekit.cosign", self.adapter, create=True),
                        patch("releasekit.scanners.run_json", side_effect=fake_tools)):
            context.__enter__()
            self.addCleanup(context.__exit__, None, None, None)
        for name in [n for n in os.environ if n.startswith(("GITHUB_", "KIT_"))]:
            del os.environ[name]
        self.key, self.public = self.work / "test.key", self.work / "test.pub"
        self.public.write_text("synthetic pair")
        self.key.write_text("private half of synthetic pair")

    def product(self, kind="single", claims=None, command="candidate", *, exception_until=None):
        base = Path(tempfile.mkdtemp(dir=self.work))
        environment = {}
        if kind == "multi":
            shutil.copytree(self.fixture, base / "sample")
            root = base / "sample/product"
            config = root / "sources.json"
            flags = ["--sources", str(config), "--repos", str(base / "sample/repos")]
            environment["KIT_APPROVED_SOURCES_SHA256"] = digest(config)
        else:
            root = base / "product"
            shutil.copytree(EXAMPLE, root / "project", copy_function=shutil.copyfile)
            if exception_until:
                item = read(EXAMPLE / "release.json")["components"][0]
                rule = {"component": item["id"], "version": item["version"], "files_sha256": identity(item),
                        "purl": item["packages"][0]["purl"], "advisory": "TEST-001", "reviewer": "reviewer",
                        "reason": "fixture", "record": "R1", "expires": exception_until}
                edit(root / "project/policy.json", lambda policy: policy.update(exceptions=[rule]))
            commit(root, "Product")
            git(root, "tag", TAG)
            config = root / "project/release.json"
            flags = ["--project", str(config.parent)]
        if claims is not None:
            environment.update(claims, GITHUB_ACTIONS="true", GITHUB_REF="refs/tags/" + TAG,
                               GITHUB_SHA=git(root, "rev-parse", "HEAD"))
        with chdir(root), patch.dict(os.environ, environment):
            cli([*flags, "--out", str(base / "out"), command])
        out = base / "out" / command
        return Product(root, flags, config, next((out / "bundle").glob("*.zip")), out / "private")

    def run_kit(self, product, command, builder, repository, *extra):
        argv = ["releasekit", *product.flags, command, str(product.archive), "--builder", builder,
                "--repository", repository, "--public-key", str(self.public), *map(str, extra)]
        with patch.object(sys, "argv", argv), warnings.catch_warnings():
            # The module is already imported for the in-process calls above.
            warnings.simplefilter("ignore", RuntimeWarning)
            runpy.run_module("releasekit", run_name="__main__")

    def attest(self, product, builder="local", repository=PRODUCT, *extra, evidence=None):
        self.run_kit(product, "attest", builder, repository, "--key", self.key,
                     "--evidence", evidence or product.private, *extra)

    def verify(self, product, builder="local", repository=PRODUCT, *extra):
        self.run_kit(product, "verify-attestation", builder, repository, *extra)

    def assert_refused(self, message, action, product, *args, **options):
        folder = product.archive.parent
        before = {path.name: digest(path) for path in folder.iterdir()}
        with self.assertRaises(SystemExit) as stop:
            action(product, *args, **options)
        self.assertRegex(str(stop.exception), "(?s)^STOP: .*(" + message + ")")
        self.assertEqual({path.name: digest(path) for path in folder.iterdir()}, before)

    def expected_statement(self, product, kind, hosted):
        source, ref = "https://github.com/" + PRODUCT, "refs/tags/" + TAG
        manifest = digest(EXAMPLE / "release.json")
        inputs = [{"name": "policy.json", "digest": {"sha256": digest(EXAMPLE / "policy.json")}}]
        if kind == "multi":
            manifest = sha(encode(read(EXAMPLE / "release.json")))
            inputs.append({"name": "sources.json", "digest": {"sha256": digest(product.config)}})
            inputs += [{"name": "component:" + item["id"], "digest": {"gitCommit": item["commit"]}}
                       for item in read(product.config)["sources"]]
        else:
            inputs.append({"name": "release.json", "digest": {"sha256": manifest}})
        builder, metadata = LOCAL_BUILDER, {}
        if hosted:
            builder = f"https://github.com/{KIT}/.github/workflows/reusable-assurance.yml@{SHA}"
            metadata = {"metadata": {"invocationId": RUN}}
        return {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": NAME, "digest": {"sha256": digest(product.archive)}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": BUILD_TYPE,
                    "externalParameters": {"repository": source, "ref": ref},
                    "internalParameters": {"releaseManifest": {"sha256": manifest}},
                    "resolvedDependencies": [
                        {"uri": f"git+{source}@{ref}",
                         "digest": {"gitCommit": git(product.root, "rev-parse", "HEAD")}}, *inputs]},
                "runDetails": {
                    "builder": {"id": builder, "version": {"ai-release-kit": __version__}}, **metadata}}}

    def test_signed_claims_verify_without_private_evidence(self):
        for kind in ("single", "multi"):
            for builder, claims in (("local", None), (HOSTED, CLAIMS)):
                with self.subTest(kind=kind, builder=builder):
                    product = self.product(kind, claims)
                    self.attest(product, builder)
                    self.assertEqual(opened(product.bundle.read_bytes()),
                                     self.expected_statement(product, kind, builder == HOSTED))
                    shutil.rmtree(product.private)
                    self.output.truncate(0)
                    self.verify(product, builder)
                    self.assertIn(digest(product.archive), self.output.getvalue())
                    self.assertEqual(RUN in self.output.getvalue(), builder == HOSTED)

    @unittest.skipUnless(os.getenv("KIT_TEST_COSIGN") == "1", "set KIT_TEST_COSIGN=1 for Cosign")
    def test_cli_with_real_cosign(self):
        self.key, self.public = self.work / "release.key", self.work / "release.pub"
        password = {"COSIGN_PASSWORD": os.urandom(24).hex()}
        with patch.dict(os.environ, password):
            subprocess.run(["cosign", "generate-key-pair", "--output-key-prefix", "release"],
                           cwd=self.work, check=True, capture_output=True, timeout=60)
        for kind, builder, claims in (("single", "local", None), ("multi", HOSTED, CLAIMS)):
            with self.subTest(kind=kind), patch("releasekit.cosign", cosign):
                product = self.product(kind, claims)
                with patch.dict(os.environ, password):
                    self.attest(product, builder)
                shutil.rmtree(product.private)
                self.verify(product, builder)
                self.assert_refused("does not match|run link", self.verify, product, builder, "test/other")

    def test_private_details_stay_out_of_the_bundle(self):
        product = self.product("multi", CLAIMS)
        self.attest(product, HOSTED)
        receipt = read(product.private / "receipt.json")
        private = [item[key] for item in read(product.config)["sources"]
                   for key in ("review", "repository")]
        private += [c["owner"] for c in read(EXAMPLE / "release.json")["components"]]
        private += [receipt[key] for key in
                    ("reviews_sha256", "source_map_sha256", "created_utc", "status")]
        private += [platform.python_version(), str(self.work), "private half"]
        for value in private:
            self.assertNotIn(value, product.bundle.read_text())

    def test_only_selected_repositories_appear_in_the_signed_statement(self):
        for builder, claims in (("local", None), (HOSTED, CLAIMS)):
            with self.subTest(builder=builder):
                product = self.product("multi", claims)
                self.attest(product, builder)
                statement = opened(product.bundle.read_bytes())
                names = re.findall(r"github\.com/([\w-]+/[\w.-]+)", json.dumps(statement))
                self.assertEqual(set(names), {PRODUCT, KIT} if claims else {PRODUCT})

    def test_receipt_records_minimal_builder_facts(self):
        facts = {"kit_version": __version__, "os": platform.system(), "arch": platform.machine(),
                 "python": platform.python_version()}
        github = {"repository": PRODUCT, "workflow_repository": KIT, "workflow_sha": SHA,
                  "run_id": "4815", "run_attempt": "2"}
        for claims, expected in ((None, None), (CLAIMS, github)):
            with self.subTest(claims=claims):
                receipt = read(self.product(claims=claims).private / "receipt.json")
                self.assertEqual(receipt["builder"], {**facts, "github": expected})
                self.assertEqual(receipt["run_id"], expected and "4815")
                self.assertEqual(set(receipt), {
                    "commit", "version", "created_utc", "release_sha256", "policy_sha256",
                    "reviews_sha256", "zip_sha256", "run_id", "status", "builder"})

    def test_incomplete_github_metadata_builds_a_candidate_but_never_signs(self):
        cases = [(name, "") for name in CLAIMS]
        cases += [("GITHUB_REPOSITORY", "https://github.com/" + PRODUCT),
                  ("KIT_WORKFLOW_REPOSITORY", "kit"), ("KIT_WORKFLOW_SHA", "main"),
                  ("GITHUB_RUN_ID", "0"), ("GITHUB_RUN_ATTEMPT", "2\n")]
        for name, value in cases:
            with self.subTest(name=name, value=value):
                product = self.product(claims={**CLAIMS, name: value})
                github = read(product.private / "receipt.json")["builder"]["github"]
                self.assertEqual(list(github.values()).count(None), 1)
                self.assert_refused("do not sign this build as local", self.attest, product)
                self.assert_refused("incomplete GitHub", self.attest, product, HOSTED)
        with self.subTest("no Actions marker"), patch.dict(os.environ, GITHUB_RUN_ID="4815"):
            self.assert_refused("do not sign this build as local", self.attest, self.product())

    def test_repository_name_alone_is_not_a_workflow_run(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY=PRODUCT):
            product = self.product()
        self.attest(product)
        self.assertIn(PRODUCT, self.output.getvalue())

    def test_approval_job_can_verify_a_different_tagged_checkout(self):
        product = self.product("multi", CLAIMS)
        self.attest(product, HOSTED)
        self.assertIn("No approved sources.json digest", self.errors.getvalue())
        with patch.dict(os.environ, GITHUB_ACTIONS="true", GITHUB_REF="refs/heads/main", GITHUB_SHA=SHA):
            self.verify(product, HOSTED)
            with self.assertRaisesRegex(GateError, "CI tag or commit mismatch"):
                cli([*product.flags, "--out", str(self.work / "mismatch"), "candidate"])
            git(product.root, "commit", "--allow-empty", "-qm", "Newer commit")
            self.assert_refused("tag does not resolve", self.verify, product, HOSTED)

    def test_expiry_blocks_new_signatures_but_preserves_history(self):
        expires = datetime.now(timezone.utc) + timedelta(days=5)
        product = self.product(exception_until=expires.date().isoformat())
        self.attest(product)
        self.verify(product)
        self.assertEqual(self.errors.getvalue(), "")
        with patch("releasekit.core.datetime") as clock:
            clock.now.return_value = expires
            self.verify(product)
            self.assertIn(f"1 expired policy exception as of {expires.date()} UTC", self.errors.getvalue())
            cli([*product.flags, "verify", str(product.archive)])
            product.bundle.unlink()
            self.assert_refused("expired", self.attest, product)
            for command in ("candidate", "check", "scan"):
                with self.subTest(command=command), self.assertRaisesRegex(GateError, "expired"):
                    cli([*product.flags, "--out", str(self.work / "expired"), command])

    def test_local_git_replacements_cannot_change_the_tagged_inputs(self):
        product = self.product()
        original = git(product.root, "rev-parse", "HEAD")
        edit(product.config, lambda data: data.update(supplier="Different team"))
        git(product.root, "commit", "-qam", "Different inputs")
        changed = git(product.root, "rev-parse", "HEAD")
        git(product.root, "reset", "--soft", original)
        git(product.root, "replace", original, changed)
        with self.assertRaisesRegex(GateError, "dirty working tree|uncommitted"):
            cli([*product.flags, "--out", str(self.work / "replaced"), "candidate"])

    def test_builder_and_repository_must_match(self):
        local, hosted = self.product(), self.product(claims=CLAIMS)
        others = [("kit repository or commit", f"{KIT}@{'b2' * 20}", PRODUCT),
                  ("kit repository or commit", f"example/fork@{SHA}", PRODUCT),
                  ("product repository", HOSTED, "example/other")]
        self.assert_refused("built locally", self.attest, local, HOSTED)
        self.assert_refused("do not sign this build as local", self.attest, hosted)
        for message, builder, repository in others:
            with self.subTest(builder=builder, repository=repository):
                self.assert_refused(message, self.attest, hosted, builder, repository)
        self.attest(local)
        self.attest(hosted, HOSTED)
        self.assert_refused("run link", self.verify, local, HOSTED)
        self.assert_refused("does not match", self.verify, local, "local", "example/other")
        self.assert_refused("does not match", self.verify, hosted)
        for _, builder, repository in others:
            with self.subTest(builder=builder, repository=repository):
                self.assert_refused("does not match|run link", self.verify, hosted, builder, repository)

    def test_receipt_cannot_contradict_the_recorded_run(self):
        def change_run(data):
            data["builder"]["github"]["run_id"] = "9999"

        def change_attempt(data):
            data["builder"]["github"]["run_attempt"] = 2

        for claims, builder, change in (
                (None, "local", lambda data: data.update(run_id="4815")),
                (CLAIMS, HOSTED, change_run), (CLAIMS, HOSTED, change_attempt)):
            with self.subTest(builder=builder, change=change.__name__):
                product = self.product(claims=claims)
                edit(product.private / "receipt.json", change)
                self.assert_refused("run ID|GitHub Actions metadata", self.attest, product, builder)

    def test_malformed_identities(self):
        signed, unsigned = self.product(), self.product()
        self.attest(signed)
        cases = [(builder, PRODUCT) for builder in (
            "", "LOCAL", KIT, KIT + "@main", f"{KIT}@{SHA.upper()}", HOSTED + "\n",
            "https://github.com/" + HOSTED, "example/kit.git@" + SHA)]
        cases += [("local", repository) for repository in (
            "", "product", PRODUCT + ".git", "example/../product", PRODUCT + "\n",
            "https://github.com/" + PRODUCT)]
        for case in cases:
            with self.subTest(case):
                self.assert_refused("OWNER/", self.attest, unsigned, *case)
                self.assert_refused("OWNER/", self.verify, signed, *case)

    def test_altered_evidence_is_never_signed(self):
        def receipt(key, value):
            return lambda folder: edit(folder / "receipt.json", lambda r: r.update({key: value}))

        def write(name, data):
            return lambda folder: (folder / name).write_bytes(data)

        def link(folder):
            (folder / "receipt.json").rename(folder / "moved.json")
            (folder / "receipt.json").symlink_to("moved.json")

        shared = [(f"receipt {key} does not match", receipt(key, "0" * 40)) for key in (
            "commit", "version", "release_sha256", "policy_sha256", "reviews_sha256",
            "zip_sha256", "status")]
        shared += [
            ("receipt expects", receipt("note", "unexpected")),
            ("receipt builder expects", receipt("builder", None)),
            ("receipt builder expects", receipt("builder", {"kit_version": __version__})),
            ("receipt builder", lambda folder: edit(
                folder / "receipt.json", lambda r: r["builder"].update(python=None))),
            ("another kit version", lambda folder: edit(
                folder / "receipt.json", lambda r: r["builder"].update(kit_version="0.0.1"))),
            ("receipt reviews_sha256", write("reviews.json", b"[]\n")),
            ("linked private receipt.json", link),
            ("missing or linked private receipt.json", lambda folder: (folder / "receipt.json").unlink()),
            ("missing or linked private reviews.json", lambda folder: (folder / "reviews.json").unlink()),
            ("receipt expects", write("receipt.json", b"[]")),
            ("Expecting property name", write("receipt.json", b"{")),
            ("duplicate JSON key", write("receipt.json", b'{"commit": 1, "commit": 2}')),
            ("recursion", write("receipt.json", b"[" * 200_000))]
        multi = [
            ("pin status", receipt("sources_pin_verified", "false")),
            ("source map differs", write("source-map.json", b"{}\n")),
            ("missing or linked private source-map", lambda folder: (folder / "source-map.json").unlink()),
            ("receipt source_map_sha256", receipt("source_map_sha256", "0" * 64)),
            ("receipt sources_sha256", receipt("sources_sha256", "0" * 64))]
        for kind, cases in (("single", shared), ("multi", shared + multi)):
            product = self.product(kind)
            for number, (message, change) in enumerate(cases):
                with self.subTest(message, kind=kind):
                    evidence = product.private.with_name(f"case-{number}")
                    shutil.copytree(product.private, evidence)
                    change(evidence)
                    self.assert_refused(message, self.attest, product, "local", PRODUCT,
                                        "--bundle", product.bundle.with_name(f"case-{number}.json"),
                                        evidence=evidence)
            self.attest(product)

    def test_scan_reports_must_match_the_private_review(self):
        product = self.product()
        for name in ("runtime.syft.json", "runtime.grype.json", "runtime.observed.json"):
            for change in ("remove", "replace", "link"):
                with self.subTest(name=name, change=change):
                    private = self.work / f"{name}-{change}"
                    shutil.copytree(product.private, private)
                    path = private / name
                    path.unlink()
                    if change == "replace":
                        path.write_bytes(b"{}")
                    elif change == "link":
                        path.symlink_to(product.private / name)
                    self.assert_refused(name, self.attest, product, "local", PRODUCT,
                                        "--bundle", private / "reject.json", evidence=private)
                    self.assertFalse((private / "reject.json").exists())
        self.attest(product)

    def test_external_plan_pin_applies_to_signing_and_verification(self):
        product = self.product("multi")
        with patch.dict(os.environ, KIT_APPROVED_SOURCES_SHA256="f" * 64):
            self.assert_refused("approved sources", self.attest, product)
        with patch.dict(os.environ, KIT_APPROVED_SOURCES_SHA256=digest(product.config)):
            self.attest(product)
            self.verify(product)
        with patch.dict(os.environ, KIT_APPROVED_SOURCES_SHA256="f" * 64):
            self.assert_refused("approved sources", self.verify, product)

    def test_an_updated_review_digest_cannot_clear_a_block(self):
        for reason, change in (
                ("incomplete", lambda rows: rows.pop()),
                ("different component", lambda rows: rows[0].update(id="other")),
                ("blocking findings", lambda rows: rows[0]["findings"].append({"decision": "block"}))):
            with self.subTest(reason=reason):
                product = self.product()
                reviews = product.private / "reviews.json"
                edit(reviews, change)
                edit(product.private / "receipt.json", lambda r: r.update(reviews_sha256=digest(reviews)))
                self.assert_refused(reason, self.attest, product)

    def test_checkout_must_match_the_signed_tag(self):
        def untracked(product):
            (product.root / "notes.txt").write_text("draft")

        def edited(product):
            product.config.write_bytes(product.config.read_bytes() + b"\n")

        def committed(product):
            edited(product)
            git(product.root, "commit", "--quiet", "-am", "Newer inputs")

        def retagged(product):
            committed(product)
            git(product.root, "tag", "--force", TAG)

        for kind in ("single", "multi"):
            for change, message in ((untracked, "dirty"), (edited, "dirty"),
                                    (committed, "tag does not resolve"),
                                    (retagged, "does not match|source map differs")):
                with self.subTest(kind=kind, change=change.__name__):
                    signed, unsigned = self.product(kind), self.product(kind)
                    self.attest(signed)
                    change(signed)
                    change(unsigned)
                    self.assert_refused(message, self.verify, signed)
                    self.assert_refused(message, self.attest, unsigned)

    def test_inputs_swapped_while_loading_are_refused(self):
        def swapping(load, config, change):
            pending = [config.read_bytes()]

            def wrapper(*args, **options):
                if not pending:
                    return load(*args, **options)
                edit(config, change)
                try:
                    return load(*args, **options)
                finally:
                    config.write_bytes(pending.pop())
            return wrapper

        for kind, loader, message, change in (
                ("single", "releasekit.core.load_project", "after loading",
                 lambda manifest: manifest.update(supplier="Someone else")),
                ("multi", "releasekit.sources.assemble", "after assembly",
                 lambda plan: plan["sources"][0].update(review="OTHER"))):
            signed, unsigned = self.product(kind), self.product(kind)
            self.attest(signed)
            for action, product in ((self.verify, signed), (self.attest, unsigned)):
                with self.subTest(kind=kind, action=action.__name__), \
                     patch(loader, swapping(pkgutil.resolve_name(loader), product.config, change)):
                    self.assert_refused(message, action, product)

    def test_only_the_scanned_candidate_archive_is_accepted(self):
        product, demo = self.product(), self.product(command="demo")

        def target(folder, name=NAME):
            (self.work / folder).mkdir()
            return product._replace(archive=self.work / folder / name)

        renamed, disguised = target("renamed", "other-candidate.zip"), target("disguised")
        repacked = target("repacked")
        shutil.copyfile(product.archive, renamed.archive)
        shutil.copyfile(demo.archive, disguised.archive)
        repack(product.archive, repacked.archive)
        for message, case in (("archive named", renamed), ("mismatch|invalid ZIP", disguised),
                              ("receipt zip_sha256", repacked)):
            with self.subTest(message):
                self.assert_refused(message, self.attest, case)
        self.attest(product)
        shutil.copyfile(product.bundle, renamed.bundle)
        self.assert_refused("archive named", self.verify, renamed)

    def test_signature_is_checked_before_zip_parsing(self):
        product = self.product()
        self.attest(product)
        corrupt = product._replace(archive=self.work / "corrupt" / NAME)
        corrupt.archive.parent.mkdir()
        with ZipFile(product.archive) as bundle:
            start = bundle.getinfo("sbom.cdx.json").header_offset + 30 + len("sbom.cdx.json")
        data = bytearray(product.archive.read_bytes())
        data[start:start + 8] = b"\xff" * 8
        corrupt.archive.write_bytes(data)
        self.assert_refused("decompressing", self.attest, corrupt)
        shutil.copyfile(product.bundle, corrupt.bundle)
        self.assert_refused("simulated subject", self.verify, corrupt)

    def test_changes_while_signing_leave_no_bundle(self):
        def failed(product):
            raise OSError("simulated signing failure")

        def edited(product):
            product.config.write_bytes(product.config.read_bytes() + b"\n")

        def replaced(product):
            repack(product.archive, self.work / "repacked.zip")
            (self.work / "repacked.zip").replace(product.archive)

        for change, message in ((failed, "signing failure"), (edited, "dirty"),
                                (replaced, "release changed while signing")):
            for kind in ("single", "multi"):
                with self.subTest(kind=kind, change=change.__name__):
                    product = self.product(kind)

                    def sign(*args):
                        bundle = fake_sign(*args)
                        change(product)
                        return bundle

                    with patch.object(self.adapter, "sign", sign), self.assertRaises(SystemExit) as stop:
                        self.attest(product)
                    self.assertRegex(str(stop.exception), "^STOP: .*" + message)
                    self.assertCountEqual([path.name for path in product.archive.parent.iterdir()],
                                          [NAME, NAME + ".sha256", "sbom.cdx.json"])

    def test_bundle_path_can_be_chosen(self):
        product, bundle = self.product(), self.work / "provenance.json"
        self.attest(product, "local", PRODUCT, "--bundle", bundle)
        self.assertFalse(product.bundle.exists())
        self.verify(product, "local", PRODUCT, "--bundle", bundle)
        self.assert_refused("No such file", self.verify, product)
        with patch.object(self.adapter, "sign", side_effect=AssertionError("signed first")):
            self.assert_refused("missing directory", self.attest, product, "local", PRODUCT,
                                "--bundle", self.work / "absent/provenance.json")

    def test_existing_bundle_is_never_replaced(self):
        product = self.product()

        def raced(*args):
            product.bundle.write_text("another signer")
            return fake_sign(*args)

        with patch.object(self.adapter, "sign", raced), self.assertRaisesRegex(SystemExit, "^STOP: "):
            self.attest(product)
        self.assertEqual(product.bundle.read_text(), "another signer")
        with patch.object(self.adapter, "sign", side_effect=AssertionError("signed first")):
            self.assert_refused("already exists", self.attest, product)
            product.bundle.unlink()
            product.bundle.symlink_to("absent")
            with self.assertRaisesRegex(SystemExit, "already exists"):
                self.attest(product)
        self.assertFalse((product.archive.parent / "absent").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX shell required to observe Git")
    def test_only_the_signing_adapter_sees_the_key_password(self):
        product, log, observed = self.product("multi"), self.work / "git.log", []
        script(self.work / "bin/git", f'echo "${{COSIGN_PASSWORD-unset}}" >> {shlex.quote(str(log))}\n'
                                      f'exec {shlex.quote(shutil.which("git"))} "$@"\n')

        def sign(*args):
            observed.append(os.environ["COSIGN_PASSWORD"])
            return fake_sign(*args)

        path = f"{self.work / 'bin'}{os.pathsep}{os.environ['PATH']}"
        with patch.dict(os.environ, PATH=path, COSIGN_PASSWORD="synthetic"), \
             patch.object(self.adapter, "sign", sign):
            self.attest(product)
        self.assertEqual(observed, ["synthetic"])
        self.assertEqual(set(log.read_text().splitlines()), {"unset"})

    def test_signed_claims_must_be_exact(self):
        def run_details(**values):
            return lambda s: s["predicate"]["runDetails"].update(values)

        def link(value):
            return run_details(metadata={"invocationId": value})

        product = self.product("multi", CLAIMS)
        self.attest(product, HOSTED)
        original = product.bundle.read_bytes()
        cases = {
            "unknown field": lambda s: s.update(note="unexpected"),
            "unknown run detail": run_details(byproducts=[]),
            "unknown metadata": lambda s: s["predicate"]["runDetails"]["metadata"].update(startedOn="now"),
            "other subject name": lambda s: s["subject"][0].update(name="other.zip"),
            "second subject": lambda s: s["subject"].append(s["subject"][0]),
            "missing component": lambda s: s["predicate"]["buildDefinition"]["resolvedDependencies"].pop(),
            "other kit version": lambda s: s["predicate"]["runDetails"]["builder"].update(version={}),
            "missing run": lambda s: s["predicate"]["runDetails"].pop("metadata"),
            "other run repository": link(RUN.replace(PRODUCT, "example/other")),
            "run link suffix": link(RUN + "\n"), "run link type": link(["run"]),
            "predicate list": lambda s: s.update(predicate=[]),
            "predicate missing": lambda s: s.pop("predicate")}
        for name, change in cases.items():
            with self.subTest(name):
                statement = opened(original)
                change(statement)
                product.bundle.write_bytes(seal(statement, self.public))
                self.assert_refused("does not match|run link", self.verify, product, HOSTED)
        product.bundle.write_bytes(original)
        self.verify(product, HOSTED)


class WorkflowIdentityTest(unittest.TestCase):
    def test_gate_receives_the_kit_identity(self):
        workflow = (ROOT / ".github/workflows/reusable-assurance.yml").read_text(encoding="utf-8")
        steps = re.split(r"(?m)^ {6}- ", workflow)
        gate, = [step for step in steps if "id: gate\n" in step]
        shared, = [step for step in steps if "env: &settings\n" in step]

        self.assertIn("env: *settings\n", gate)
        self.assertIn("KIT_WORKFLOW_REPOSITORY: ${{ job.workflow_repository }}", shared)
        self.assertIn("KIT_WORKFLOW_SHA: ${{ job.workflow_sha }}", shared)


if __name__ == "__main__":
    unittest.main()
