"""Local-key Cosign adapter. Signs and verifies one SLSA statement per archive, offline."""
import base64
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .core import GateError, digest, encode, exact, require, unique_keys

STATEMENT = "https://in-toto.io/Statement/v1"
PROVENANCE = "https://slsa.dev/provenance/v1"


def local_key(path, name):
    # Cosign also accepts KMS, URL and environment references.
    require(isinstance(path, Path) and path != Path("-") and path.is_file(),
            f"{name} must be a local regular file")
    return str(path.resolve())


def run(work, *args, password=None):
    binary = shutil.which("cosign")
    require(binary, "install the reviewed Cosign version on PATH")
    env = {"HOME": str(work)}
    if password is not None:
        env["COSIGN_PASSWORD"] = password
    result = subprocess.run([Path(binary).resolve(), *args], env=env, cwd=work, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120)
    reason = result.stderr.decode(errors="replace").strip().rpartition("\n")[2]
    require(result.returncode == 0, f"cosign {args[0]} failed: {reason!r}")


def without_services(work, kind):
    path = str(work / (kind + ".json"))
    run(work, kind, "create", "--no-default-fulcio", "--no-default-rekor", "--no-default-tsa",
        "--no-default-oidc" if kind == "signing-config" else "--no-default-ctfe", "--out", path)
    return path


def strict_json(data):
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
        encode(value)
        return value
    except (ValueError, RecursionError) as err:
        raise GateError("invalid JSON in Sigstore bundle") from err


def check(statement, name, checksum):
    exact(statement, "_type subject predicateType predicate", "statement")
    require(statement["_type"] == STATEMENT and statement["predicateType"] == PROVENANCE,
            "expected an in-toto v1 statement with SLSA v1 provenance")
    # Cosign accepts a statement when any one of its subjects matches.
    require(statement["subject"] == [{"name": name, "digest": {"sha256": checksum}}],
            "expected this archive's name and SHA-256 as the only subject")


def payload(bundle):
    record = strict_json(bundle)
    exact(record, "mediaType verificationMaterial dsseEnvelope", "bundle")
    require(record["mediaType"] == "application/vnd.dev.sigstore.bundle.v0.3+json",
            "expected a Sigstore v0.3 bundle")
    exact(record["verificationMaterial"], "publicKey", "key verification material")
    envelope = record["dsseEnvelope"]
    exact(envelope, "payload payloadType signatures", "envelope")
    require(envelope["payloadType"] == "application/vnd.in-toto+json", "unexpected payload type")
    data = base64.b64decode(envelope["payload"])
    require(base64.b64encode(data).decode() == envelope["payload"], "ambiguous payload encoding")
    return data


def verify(archive, bundle, public_key):
    """Return the statement that public_key signed for this archive."""
    key = local_key(public_key, "public key")
    checksum = digest(archive)
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        signed = work / "bundle.json"
        signed.write_bytes(bundle)
        # By default Cosign refuses to read blobs over 128 MiB.
        run(work, "verify-blob-attestation", "--bundle", str(signed), "--key", key,
            "--trusted-root", without_services(work, "trusted-root"),
            "--rekor-threshold=0", "--timestamp-threshold=0", "--type", PROVENANCE,
            "--digest", checksum, "--digestAlg", "sha256")
    statement = strict_json(payload(bundle))
    check(statement, archive.name, checksum)
    return statement


def sign(archive, statement, key, public_key):
    """Return a Sigstore bundle. COSIGN_PASSWORD must hold the password for the local key."""
    private = local_key(key, "private key")
    local_key(public_key, "public key")
    require("COSIGN_PASSWORD" in os.environ, "set COSIGN_PASSWORD to the signing key password")
    check(statement, archive.name, digest(archive))
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        source, signed = work / "statement.json", work / "bundle.json"
        source.write_bytes(encode(statement))
        run(work, "attest-blob", "--statement", str(source), "--bundle", str(signed),
            "--key", private, "--signing-config", without_services(work, "signing-config"),
            "--trusted-root", without_services(work, "trusted-root"), "--yes",
            password=os.environ["COSIGN_PASSWORD"])
        bundle = signed.read_bytes()
    require(encode(verify(archive, bundle, public_key)) == encode(statement),
            "Cosign signed a different statement")
    return bundle
