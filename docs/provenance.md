# Private signed provenance

Sign a candidate ZIP with your own key, offline. `attest` writes one Sigstore bundle containing SLSA v1 provenance. `verify-attestation` checks it against a trusted checkout of the tagged product. The kit uploads nothing and writes to no public log.

Keep release approval separate from signing. The kit claims no SLSA level.

[Compare with GitHub attestations](github.md#sign-candidates-with-github-attestations) · [Review the private evidence](github.md#evidence-and-approval)

## Rehearse signing with three repositories

Use Linux x86_64, Bash, Git and Python 3.11 or later. Run every block in one shell from the kit root. The installers and the Grype database update need network access. The signing and verification steps run offline.

### 1. Install the tools

Skip the installers if you already have the reviewed scanners and Cosign v3.1.7 on `PATH`.

```bash
mkdir -p out
bash tools/install-scanners.sh "$PWD/out/scanners"
bash tools/install-cosign.sh "$PWD/out/cosign"
export PATH="$PWD/out/scanners:$PWD/out/cosign:$PATH"
```

### 2. Build a candidate

The example script creates a tagged product repository and two component repositories with synthetic origins. Do not push to those origins.

```bash
python3 tools/example_repos.py --dest out/signing
python3 -m releasekit \
  --sources out/signing/product/sources.json --repos out/signing/repos \
  --out out/signing/result candidate
ZIP=out/signing/result/candidate/bundle/scalar-predictor-v1.0.0-candidate.zip
```

Expect a warning that no approved `sources.json` digest was supplied. For a real release, [pin the reviewed plan](multi-repo.md#pin-a-reviewed-plan) before you build.

### 3. Create a test key

Run this block alone and enter a disposable password at the silent prompt. Wait for the shell prompt to return before pasting the next block.

```bash
KEYS=$(mktemp -d)
IFS= read -rs -p "Test key password " COSIGN_PASSWORD
```

Export the password for Cosign. These examples use its default ECDSA key pair.

```bash
export COSIGN_PASSWORD
cosign generate-key-pair --output-key-prefix "${KEYS:?}/signing"
```

For real releases, see [how to protect the key](#protect-the-key).

### 4. Sign the candidate

```bash
python3 -m releasekit \
  --sources out/signing/product/sources.json --repos out/signing/repos \
  attest "$ZIP" --repository example/product --builder local \
  --key "$KEYS/signing.key" --public-key "$KEYS/signing.pub" \
  --evidence out/signing/result/candidate/private
unset COSIGN_PASSWORD
```

Before signing, the kit checks the ZIP, clean tagged checkout and private receipt. It compares the source map with the checkout and receipt, matches raw reports to their review digests, checks the observed package lists against the manifest and rejects blocking decisions. Bring the full private evidence directory to the signing machine. The filesystem must support hard links so the kit can create `$ZIP.sigstore.json` without overwriting an existing file.

Read the signed statement before you share it.

```bash
python3 - "$ZIP.sigstore.json" <<'PY'
import base64, json, sys
bundle = json.load(open(sys.argv[1]))
print(json.dumps(json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"])), indent=2))
PY
```

### 5. Verify without the private evidence

This block copies the two public files, clones the product at its tag and checks both. It never reads the `private/` directory.

```bash
mkdir out/signing/download
cp "$ZIP" "$ZIP.sigstore.json" out/signing/download/
git -c advice.detachedHead=false clone --quiet --branch v1.0.0 \
  out/signing/product out/signing/checkout
python3 -m releasekit \
  --sources out/signing/checkout/sources.json --repos out/signing/repos \
  verify-attestation out/signing/download/scalar-predictor-v1.0.0-candidate.zip \
  --repository example/product --builder local --public-key "$KEYS/signing.pub"
```

Expect `Verified signed provenance` and the ZIP's SHA-256. Any failed check prints `STOP:` and returns a nonzero exit code.

Delete the test key when you finish.

```bash
rm -f -- "${KEYS:?}/signing.key" "$KEYS/signing.pub"
rmdir -- "$KEYS"
```

## Verify with Cosign alone

Recipients without access to the kit or the source repositories can authenticate the ZIP locally. Use a verified Cosign v3.1.7 binary and an independently trusted public key. In a new directory, place the ZIP next to its `.sigstore.json` file. Set the two paths below. This Bash example uses GNU `sha256sum` to handle ZIPs over 128 MiB.

```bash
ZIP=scalar-predictor-v1.0.0-candidate.zip
PUBLIC_KEY=/trusted/signing.pub
ZIP_SHA256=$(sha256sum < "$ZIP")
cosign trusted-root create --no-default-fulcio --no-default-rekor \
  --no-default-tsa --no-default-ctfe --out root.json
cosign verify-blob-attestation --bundle "$ZIP.sigstore.json" --key "$PUBLIC_KEY" \
  --trusted-root root.json --rekor-threshold=0 --timestamp-threshold=0 \
  --type https://slsa.dev/provenance/v1 \
  --digest "${ZIP_SHA256%% *}" --digestAlg sha256
```

These options apply to the private key-based format only. It has no transparency log or trusted timestamp. Stop on any error. Cosign checks the signature, predicate type and a matching subject digest. It can accept additional subjects. [Read the signed statement](#4-sign-the-candidate) and compare its single filename, digest, repository, tag, commits and builder with your trusted release record. Full reconstruction of the claims and ZIP contents requires `verify-attestation` and the reviewed inputs.

## Sign a real release

1. Build the candidate from the reviewed tag. Build, sign and verify with the same kit version.
2. Review the scan results and the private evidence. For multiple repositories, supply the independently approved `KIT_APPROVED_SOURCES_SHA256` to each command. Check that `receipt.json` records `sources_pin_verified` as `true` if the candidate build required the pin.
3. Run `attest` on a trusted machine with your real `OWNER/PRODUCT`. Match GitHub's spelling and letter case.
4. Run `verify-attestation` from a separate clean checkout of the reviewed tag with the same kit version, Cosign v3.1.7 and your independently trusted public key. For a multi-repository release, supply the pinned component clones too.
5. Obtain human approval, then publish the ZIP and its bundle through your release process.

Choose the options that match your product. Global options go before the command name.

| Product | Options before `attest` or `verify-attestation` |
| --- | --- |
| Single project | `--project project` |
| Multiple repositories | `--sources product/sources.json --repos PATH_TO_CLONES` |

If a [registry-pinned model](registry.md) has no weights in its payload directory, also pass `--pins STORE` before the command name. Both commands read the weights from `STORE/blobs/` without contacting the registry. `attest` checks the copy of each pin file in the private evidence. `verify-attestation` needs only the weights, so you can keep the pin file from verifiers.

For public component repositories, a verifier can create the clones with [`fetch-sources`](multi-repo.md#3-assemble-by-commit). If the bundle is not beside the ZIP, pass `--bundle PATH` after the command name.

### Verify a historical release

A verification job can run on another branch or in a separate repository. Check out the product tag in a clean directory and select it with `--project` or `--sources`. Verification still requires the tag to point to the checked-out commit. `verify` and `verify-attestation` can check recorded archives after a policy exception expires. For a new build or signature the exception must still be valid. Run `check` and a fresh scan before making a new release decision.

### Protect the key

- Keep the private key and its password outside every repository, CI, candidate directory and evidence archive. Store them separately, for example in a password manager and on an encrypted offline drive.
- Set `COSIGN_PASSWORD` only while you sign. Do not type the password into a command, because the shell may save it in its history.
- Send the public key through a trusted channel, separate from the download. A key that arrives with the ZIP proves nothing about the signer.
- Replace the key after loss or exposure and tell your users. The signature has no trusted timestamp, so it cannot show that you signed before the exposure.

## Choose the builder

Your key signs the statement in both cases. The builder value records where you say the build ran.

| | `--builder local` | `--builder OWNER/KIT@COMMIT` |
| --- | --- | --- |
| Build location | A maintainer's machine | The kit's reusable workflow on GitHub Actions |
| Checked before signing | The receipt has no GitHub metadata | The receipt names the same product, kit repository and full kit commit |
| Signed run link | None | The GitHub run and attempt |
| You still trust | The key holder and the build machine | The key holder and the private receipt |

For a GitHub build, download the candidate, then [decrypt the sealed evidence](github.md#evidence-and-approval) and extract it into a restricted directory. Pass that directory to `--evidence`. Use the reviewed 40-character kit commit in `--builder`.

The receipt is unsigned. Someone who can rewrite all the private records can change the recorded run. `verify-attestation` prints the run link as `Signer recorded`. Open the link and compare the run with your release review. If you need GitHub itself to sign the build identity, use [GitHub attestations](github.md#sign-candidates-with-github-attestations).

Verifiers must take the repository, tag and builder from a trusted release record. Values copied from the bundle check nothing.

## Candidate v1

The `buildType` identifier is `urn:uuid:2a3e356c-626d-488a-80b1-e0372bb00766`. It identifies this specification without exposing the kit host. Incompatible changes require a new identifier. Distribute this guide alongside the statement since the URN has no web address.

A v1 build checks the tagged product inputs, scans the software components and packages the selected files with their SBOM and checksums into one candidate ZIP. The kit does not compile source code. The statement has these claims.

| Field | Signed value |
| --- | --- |
| `subject` | The candidate filename and ZIP SHA-256 |
| `externalParameters` | The product `repository` URL and the version tag as `ref` |
| `internalParameters.releaseManifest` | SHA-256 of the release manifest. The kit generates this manifest for multi-repository products. |
| `resolvedDependencies` | The product commit and the `policy.json` digest. A single project adds the `release.json` digest. A multi-repository product adds the `sources.json` digest and each component commit. |
| `runDetails.builder` | The builder `id` and the kit version |
| `runDetails.metadata.invocationId` | The run link, for GitHub builds only |

`verify-attestation` recomputes every value except the run link from the checkout, the ZIP and your options. An extra or changed claim fails. For the run link, it checks the format and the product repository.

The private receipt stays with the release team. It adds the build time, operating system, architecture, Python version, scan review digest and pin result. Multi-repository evidence also has a source map with component repository names and review references. Evidence for a registry-pinned model also has its private pin file. The bundle omits these private records. It includes the product repository and tag, component IDs and commits. It does not name the model registry or reference. The release manifest digest covers the pin ID in `model.revision`. For a GitHub build the `builder.id` names the selected kit repository, workflow and exact commit. Review that disclosure before you share it.

## Local

The `builder.id` identifier `urn:uuid:ea320526-7d12-4f91-bf48-3403918e31b3` records the key holder's statement that the build ran outside GitHub Actions on a machine they control. The verifier relies on the signer for the machine identity, its isolation and the product repository name.
