# <img src="assets/readme/mark.svg" alt="Kit logo" align="left" width="36" height="36">AI Release Kit

[![Python 3.11+](assets/readme/python.svg)](#try-the-vulnerability-dashboard)
[![License Apache-2.0](assets/readme/license.svg)](LICENSE)
[![CycloneDX 1.6](assets/readme/cyclonedx.svg)](docs/profile.md#read-the-output)
[![OpenVEX 0.2.0 subset](assets/readme/openvex.svg)](docs/vex.md#how-matching-works)

Build a ZIP with your application, model weights and a CycloneDX software bill of materials (SBOM). Use the Python CLI or GitHub Actions to check dependencies and track vulnerabilities across releases.

[Dashboard demo](#try-the-vulnerability-dashboard) · [Build a ZIP](#try-the-example) · [GitHub Actions](docs/github.md) · [v0.5.0](CHANGELOG.md#050) · [한국어](README.ko.md)

<picture>
  <source media="(max-width: 600px)" srcset="assets/readme/dashboard-mobile.png">
  <img src="assets/readme/dashboard.png" width="100%" alt="Demo dashboard showing 13 findings across five fictional releases. Seven findings block three releases.">
</picture>

## Try the vulnerability dashboard

Run these commands from the repository root with **Python 3.11+** and a POSIX shell (WSL on Windows). The dashboard demo uses fictional findings and reviews. It runs offline without a scanner.

```bash
python3 tools/example_monitor.py out/try
python3 -m releasekit --out out/try \
  dashboard out/try/evidence \
  --vex out/try/review.openvex.json
```

Open `out/try/dashboard/dashboard.html` in a browser. Select the release name **fernwick-chat-2.1** and expand `DEMO-2026-001`. The same advisory appears in three releases with three different review statuses.

<details>
<summary>Why does a finding marked “Fixed” still block the release?</summary>

The reviewer recorded a backported patch. The package still reports version `1.4.0`, so the scanner flags it as critical. In the dashboard, choose **Show all 3 findings for this advisory** to compare releases.

<picture>
  <source media="(max-width: 600px)" srcset="assets/readme/finding-mobile.png">
  <img src="assets/readme/finding.png" width="100%" alt="Expanded DEMO-2026-001 finding. The reviewer backported the 1.4.2 fix to fernwick-chat-2.1, but the scanner still flags demo-tokenizer 1.4.0.">
</picture>

</details>

Of the **13 findings across five releases**, five still need review. The demo blocks findings rated High, Critical or Unknown. A review never hides a finding or lifts a block. The kit uses a [subset of OpenVEX 0.2.0](docs/vex.md#how-matching-works) to record each decision for one advisory, package and SBOM.

To repeat the demo, replace `out/try` with a fresh directory in both commands. For real releases, [run `monitor` or rebuild the dashboard from saved evidence](docs/vex.md#create-the-reports). Keep those reports private.

## Try the example

Build and verify a ZIP for a small Python predictor, its local library and a two-parameter model. This example also runs offline.

```bash
python3 -B examples/linear/payload/runtime/predict.py 3.5
python3 -m releasekit check
python3 -m releasekit demo
python3 -m releasekit verify --demo out/demo/bundle/*.zip
```

Expect `score=8.000`. The `-B` flag keeps Python cache files out of the payload. Open `out/demo/bundle/` to inspect the three files.

| File | What to check |
| --- | --- |
| `*.zip` | The predictor, library, model, `sbom.cdx.json` and `SHA256SUMS` |
| `sbom.cdx.json` | The same [CycloneDX inventory](docs/profile.md#read-the-output) as the one inside the ZIP |
| `*.zip.sha256` | The SHA-256 of the ZIP itself |

**Demo output is unscanned. Do not publish it.** A candidate requires live scans, a clean Git checkout and an exact version tag.

To build again, choose a fresh directory with `python3 -m releasekit --out out/second demo`.

### Rehearse with three repositories

With Git 2.29+, create separate local repositories for the application, model and product. This [offline rehearsal](examples/multi-repo/README.md) needs no token. Never push to the example origins.

```bash
python3 tools/example_repos.py
python3 -m releasekit --sources out/example/product/sources.json \
  --repos out/example/repos --out out/example/result demo
python3 -m releasekit --sources out/example/product/sources.json \
  --repos out/example/repos --out out/example/result \
  verify --demo out/example/result/demo/bundle/*.zip
```

The ZIP has the same SHA-256 as the single-project demo. Commit pins and review references stay in `out/example/result/demo/private/source-map.json`.

## Adopt it

Run `python3 -m releasekit --help` to list commands. The CLI uses the Python standard library. Live checks use Syft to discover packages and Grype to find known vulnerabilities. Grype may download a vulnerability database.

1. **Describe what ships.** Copy [`examples/linear`](examples/linear) to `project/` and replace the example files. Keep the original for tests. Export `KIT_PROJECT=project` in your shell. Give each independently versioned model its own component.
2. **Review the inventory.** [Install Syft and Grype](docs/profile.md#prepare-the-reviewed-inventory). Run `inventory` on each built software component. Update `release.json` with the reviewed packages, then run `lock` and check the diff. Set `allowed_licenses` and the `block_at` severity threshold in [`policy.json`](examples/linear/policy.json).
3. **Check the build.** Run `check` and `scan` locally and on pull requests. Configure [protected tags, reviewers and private evidence](docs/github.md#before-enabling-public-workflows).
4. **Prepare the release.** Tag the reviewed commit. Run [`candidate` and `verify`](docs/github.md#local-release-rehearsal) and optionally [sign the ZIP](#sign-a-candidate). A maintainer reviews the findings, model and data rights, records [approval](templates/release-review.md) and publishes through your team's usual channel.
5. **Watch supported versions.** [Enroll the public SBOM](supported/README.md), run `monitor --require-enrolled` and [check the monitored count](docs/github.md#check-the-monitored-count). The flag makes an empty index fail.

### GitHub Actions

By default, this repository's `v*` tags scan the example and upload nothing. To build product candidates, set the GitHub repository variable `KIT_PROJECT` or `KIT_SOURCES`. Each `v*` tag must then match the product version exactly.

For a central kit, [pin its full commit SHA in the caller](docs/github.md#choose-a-caller). The [caller template](templates/caller.yml) checks the candidate artifact ID and deploys nothing. Read the [handoff requirements](docs/github.md#hand-off-a-candidate) before connecting a publisher.

### Multi-repository releases

Use `export-component` to prepare each source. Pin exact commits in `sources.json`. The kit can [stay private within your organization](docs/github.md#share-a-private-kit). The component repositories that `fetch-sources` retrieves from GitHub must be public. See the [multi-repository guide](docs/multi-repo.md).

### Pin a model from a registry

[`pin-model`](docs/registry.md) resolves a Hugging Face revision or MLflow alias, downloads one weight file and proposes its SHA-256 in `release.json`. Pass a digest from the training job or publisher with `--sha256`. Without it, an MLflow pin trusts the first download. Review the model card, license and manifest diff before committing. Use `fetch-models` to restore the reviewed bytes.

Only those two commands contact a model registry, and they send a token only with `--auth`. Protect the private `KIT_PINS` store. If you [commit a store for GitHub Actions](docs/github.md#supply-registry-pinned-models), everyone with repository access can read its contents. **Everyone who receives the ZIP receives the weights**, even when the registry is private.

### Sign a candidate

Candidates are unsigned by default. You can sign [SLSA provenance offline with your own key](docs/provenance.md) or use [GitHub attestations](docs/github.md#sign-candidates-with-github-attestations) on a supported plan. For public repositories, GitHub signing creates a permanent public log entry.

<details>
<summary>Sign and verify a local candidate with Cosign v3.1.7</summary>

Use the same kit version for building, signing and verifying. Start from a clean product checkout at the exact tag with `KIT_PROJECT` set. Replace the example paths and repository below. Get the public key through a trusted channel separate from the download. Keep your private key outside the repository, CI and evidence directory. [Export `COSIGN_PASSWORD` at a silent prompt](docs/provenance.md#3-create-a-test-key) for signing only.

```bash
ZIP=out/candidate/bundle/YOUR-RELEASE-NAME-v1.0.0-candidate.zip

python3 -m releasekit attest "$ZIP" \
  --repository YOUR-ORG/YOUR-PRODUCT --builder local \
  --key /secure/signing.key --public-key /trusted/signing.pub \
  --evidence out/candidate/private
unset COSIGN_PASSWORD

python3 -m releasekit verify-attestation "$ZIP" \
  --repository YOUR-ORG/YOUR-PRODUCT --builder local \
  --public-key /trusted/signing.pub
```

For a GitHub build, use `--builder OWNER/KIT@COMMIT` with the reviewed 40-character SHA. Signing needs the [decrypted candidate evidence](docs/github.md#evidence-and-approval). Verification uses the trusted checkout, public key, ZIP and signature. It needs no private evidence. For multiple repositories, supply the pinned clones with `--sources` and `--repos` before the command. Provide pinned weights in the payload or `KIT_PINS`.

Recipients without the kit can [check the signature and ZIP digest with Cosign alone](docs/provenance.md#verify-with-cosign-alone) and compare the claims with their release record.

</details>

## What is covered

The kit targets file-based releases. Each model component holds one complete `json`, `safetensors`, `onnx` or `gguf` weight file. A Docker archive can represent one image. For a hosted service, [keep a separate deployment record](docs/operations.md#hosted-ai-platforms).

The kit checks hashes, declared licenses, package inventory and scan results. A person decides whether to ship. The kit does not publish, evaluate model safety, establish full training lineage or guarantee that every dependency or vulnerability is known. It claims no SLSA level. See [signing trust](SECURITY.md#signing-trust) and [team responsibilities](docs/operations.md).

**Upgrading from before 0.2.1?** [Rescan the original payload](CHANGELOG.md#021) for mixed-language releases. An old SBOM cannot reveal missing packages.

## Contributing

Run `python3 -m unittest discover -s tests -v` from the kit root. See [local checks](CONTRIBUTING.md#local-checks) for prerequisites and the optional Cosign tests.

[Validation results](docs/validation.md) · [Security reporting](SECURITY.md) · [Changelog](CHANGELOG.md) · [Standards](docs/references.md) · [Apache License 2.0](LICENSE)
