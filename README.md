# AI Release Kit v0.5.0

[한국어 안내](README.ko.md) · [Team responsibilities](docs/operations.md) · [Inventory format](docs/profile.md) · [Model registries](docs/registry.md) · [Vulnerability reviews](docs/vex.md) · [GitHub setup](docs/github.md)

A starter repository for teams shipping AI software. Build one CycloneDX 1.6 bill of materials for the release that users receive. Keep the application, packages, model weights and any shipped data identifiable even when they follow different release schedules.

The included example is a Python predictor with a local library and a two-parameter model. It runs offline. The live path adds Syft for package discovery and Grype for vulnerability checks. The CLI uses the Python standard library. No commercial account, cloud platform or organizational directory is required.

## What changed in 0.5.0

- [Try the vulnerability dashboard offline](#try-the-vulnerability-dashboard) with fictional releases. You need no scanner.
- `monitor` now writes a private `dashboard.html` and `report.json` beside its scan evidence. The new `dashboard` command rebuilds both from saved evidence without a new scan.
- Both commands accept `--vex FILE` for [reviewed OpenVEX records](docs/vex.md). Each record covers one advisory and one package in one enrolled SBOM. A record never hides a finding or lifts a block.

## Model registry pins since 0.4.0

- [Pin a model from Hugging Face or MLflow](#pin-a-model-from-a-registry). `pin-model` downloads one weight file and proposes its SHA-256 for review. `fetch-models` restores the same bytes later.
- Registry names, versions and paths stay in a private store. The public SBOM carries the weight SHA-256 and a hash of the private record.
- Registry use is optional. Only `pin-model` and `fetch-models` contact a model registry.

## Signing options since 0.3.0

- [Sign a candidate offline](#sign-a-candidate) with your own key. `attest` writes SLSA provenance to a file beside the ZIP, and `verify-attestation` checks it against your reviewed checkout.
- On supported GitHub plans, an opt-in workflow can [sign with GitHub attestations](docs/github.md#sign-candidates-with-github-attestations) instead. In a public repository, each signature leaves a permanent public record.
- Signing is optional. The standard caller still builds unsigned candidates.

Version 0.2.2 added [private kit sharing](docs/github.md#share-a-private-kit) within a GitHub.com organization, scan-only tags with `candidate_on_tag: false`, artifact ID checks in the [caller template](templates/caller.yml) and the [monitored count](docs/github.md#check-the-monitored-count).

**Rescan mixed-language releases made before 0.2.1.** A local Syft setting could limit discovery to one ecosystem. Run `scan` against the original payload and reconcile the packages. Rescanning an old SBOM alone cannot recover missing entries. Run `python3 tools/check_scanner_coverage.py` with the pinned Syft to test Python and npm detection together.

See [GitHub setup](docs/github.md) to pin a reviewed product plan, encrypt private evidence, or require at least one supported release.

## Multi-repository releases

The [offline multi-repository example](examples/multi-repo/README.md) creates two component repositories and a tagged product repository. A product maintainer selects exact commits. The kit combines the reviewed files into one release and keeps a private map of the sources. The same bytes and declared components give the same public archive as the single-project example.

Use [the reusable GitHub workflow](docs/github.md) from other repositories. Pin a reviewed 40-character kit commit SHA in the caller. The workflow stages its own kit files from that commit. Tests run in the staged kit, while the product inventory and tag are checked in the caller checkout. The [multi-repository guide](docs/multi-repo.md) covers source selection, private evidence and trust limits.

The kit can stay private when trusted private repositories in the same organization call it. No personal access token or deploy key is needed. Read [the access and log implications](docs/github.md#share-a-private-kit) first. Component repositories fetched through `sources.json` must still be public.

## Try the example

From this directory, use Python 3.11 or newer. The commands below use a POSIX shell. On Windows, use WSL or supply the exact ZIP path in place of a shell wildcard.

```bash
python3 -B examples/linear/payload/runtime/predict.py 3.5
python3 -m releasekit check
python3 -m releasekit demo
python3 -m releasekit verify --demo out/demo/bundle/*.zip
python3 -m unittest discover -s tests -v
```

Expect `score=8.000`. The ZIP contains the same payload, `sbom.cdx.json` and `SHA256SUMS`. Inspect the standalone SBOM and external ZIP checksum in `out/demo/bundle/`. Use `-B` when running Python from a staged directory to prevent cache files from entering the payload. Each run preserves earlier output. To repeat a build, choose a fresh directory with `python3 -m releasekit --out out/second demo`.

The registry tests use synthetic data and never contact Hugging Face or an external MLflow server. The suite skips the live signing tests by default. To include them, put a verified Cosign v3.1.7 on `PATH` and set `KIT_TEST_COSIGN=1`. The installer needs Linux x86_64 and network access. The signing tests run offline with disposable keys.

```bash
mkdir -p out
bash tools/install-cosign.sh "$PWD/out/cosign"
export PATH="$PWD/out/cosign:$PATH"
KIT_TEST_COSIGN=1 python3 -m unittest discover -s tests -v
```

**Demo output is unscanned.** The filename and the SBOM identify it as a demo. A candidate requires live scans, a clean Git checkout and an exact version tag. Publication remains a separate maintainer decision. The caller template's `handoff` job checks the candidate artifact ID and deploys nothing. See [how to connect a publisher](docs/github.md#hand-off-a-candidate).

### Try the vulnerability dashboard

See how reviews appear beside scan findings before you install a scanner or enroll a release. Both commands run offline with the Python standard library. Every product, advisory and review is fictional.

```bash
python3 tools/example_monitor.py out/try
python3 -m releasekit --out out/try dashboard out/try/evidence --vex out/try/review.openvex.json
```

Open `out/try/dashboard/dashboard.html` in a browser. It shows 13 findings across five releases, and five findings have no review yet. `draft.openvex.json` in the same folder is the next version to review.

The demo blocks at `High`. Three releases reach that threshold. `fernwick-chat-2.1` stays blocked even though its blocking findings are reviewed as `fixed` and `not_affected`. For your own releases, `monitor` takes the threshold from `block_at` in `policy.json`.

To repeat the demo, replace `out/try` with a new directory in both commands. The [vulnerability review guide](docs/vex.md) covers [real reports](docs/vex.md#create-the-reports), [draft reviews](docs/vex.md#review-a-draft) and [file privacy](docs/vex.md#protect-the-files).

### Rehearse with three repositories

Use Git 2.29+ and a fresh output directory. This creates local commits only and requires no token.

```bash
python3 tools/example_repos.py
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result demo
python3 -m releasekit --sources out/example/product/sources.json --repos out/example/repos --out out/example/result verify --demo out/example/result/demo/bundle/*.zip
```

Compare `out/example/result/demo/private/source-map.json` with the public files under `out/example/result/demo/bundle/`. Commit pins and review references remain in the source map. These synthetic repositories are for offline use only.

## How a change reaches users

```mermaid
flowchart TD
    A["Stage the exact files"] --> B["Compare versions and hashes"]
    B --> C["Scan software and review licenses"]
    B --> D["Review model and data provenance"]
    C --> E{"Release checks passed?"}
    D --> E
    E -->|No| F["Fix or document a scoped exception"]
    F --> A
    E -->|Yes| G["Verify the ZIP and CycloneDX inventory"]
    G --> H["Maintainer approves and publishes"]
    H --> I["Recheck supported versions"]
    I -->|Affected| A
```

The diagram includes human decisions. Automation checks file integrity, declared package licenses, scanner results and package contents. A maintainer evaluates model behavior, data rights, residual risk and disclosure scope. Record that decision using the [release review](templates/release-review.md).

## Adopt it

1. Keep `examples/linear` intact for tests. Copy it to `project/`, replace the example files, and set `KIT_PROJECT=project` in your shell and GitHub repository variables.
2. Start with one independently delivered application or library. Give a separately versioned model its own component. Map the files you actually distribute. See [the profile and limits](docs/profile.md).
3. Run `inventory` on each built software component. Review the proposed packages, update `release.json`, then run `lock` and review the file diff. Set your license list, vulnerability threshold and review process.
4. Run `scan` locally and on pull requests. Configure private reporting, protected tags and reviewers before opening the repository. Use the [GitHub checklist](docs/github.md).
5. Tag the reviewed commit. Verify the candidate and [sign it](#sign-a-candidate) if your users need provenance. Obtain approval, then publish through your chosen channel. Add each supported public SBOM to the [monitoring index](supported/README.md), then [check the monitored count](docs/github.md#check-the-monitored-count).

In this repository, `v*` tags mark kit versions until you set the GitHub variable `KIT_PROJECT` or `KIT_SOURCES`. Those tag runs check the kit and scan the bundled example, with no product candidate or upload. Setting either variable enables candidates and requires each `v*` tag to match the product version exactly. See [caller settings](docs/github.md#choose-a-caller) for the reusable workflow's `candidate_on_tag` input.

| Stage | Command after `python3 -m releasekit` | Result |
| --- | --- | --- |
| Inspect a new build | `inventory project/payload/runtime` | Proposed packages and raw Syft JSON |
| Prepare a component | `export-component runtime --dest out/app-input` | Reviewed descriptor and payload for a source repository |
| Pin a registry model | `--pins ../model-store pin-model` with a [reference and file](#pin-a-model-from-a-registry) | Private pin and weights, plus a proposed `release.json` change |
| Restore pinned models | `--pins ../model-store fetch-models` | Weights that match the reviewed pins |
| Stage public Git inputs | `--sources product/sources.json fetch-sources --dest out/repos` | Pinned objects for the selected product |
| Refresh file hashes | `lock` | Rewrites the selected manifest for review |
| Check declared inputs | `check` | Offline integrity and policy validation |
| Rehearse packaging | `demo` | Unscanned example or preview |
| Check current software | `scan` | Live component reports under `out/scan/private/` |
| Prepare a tagged release | `candidate` | Verified bundle plus separate local review evidence |
| Compare a candidate | `verify path/to/archive.zip` | Checks against trusted project files and regenerated SBOM |
| Sign a candidate offline | `attest path/to/archive.zip` with [signing options](#sign-a-candidate) | New `archive.zip.sigstore.json` beside the ZIP |
| Check signed provenance | `verify-attestation path/to/archive.zip` with [trusted values](#sign-a-candidate) | Signature and claims checked against the tagged checkout |
| Follow supported releases | `monitor --require-enrolled` | Rechecks enrolled SBOMs with Grype, writes a private dashboard and fails on an empty index |
| Review saved findings offline | `dashboard out/monitor` with an optional [`--vex` file](docs/vex.md) | Private reports under `out/dashboard/` |

## Pin a model from a registry

If your weights are in Hugging Face or MLflow, `pin-model` downloads one weight file and proposes its SHA-256 in `release.json`. An MLflow alias becomes a version number, and a Hugging Face branch or tag becomes a full commit SHA. Later builds use the reviewed bytes even if the alias or branch moves.

Start with a reviewed model component in your `project/` copy. If `payload/model/` holds different weights, move them outside the project first. Keep the store outside the checkout. Set the two directories, then choose **one** of the registry commands. Replace the server address and uppercase placeholders with your own values.

```bash
unset KIT_SOURCES KIT_REPOS
export KIT_PROJECT=project
export KIT_PINS=../model-store
```

**MLflow**

```bash
export MLFLOW_TRACKING_URI=https://mlflow.example.com
python3 -m releasekit pin-model model models:/NAME/VERSION \
  --file PATH/IN/MODEL/model.safetensors --sha256 EXPECTED_SHA256
```

**Hugging Face**

```bash
python3 -m releasekit pin-model model hf://OWNER/MODEL@REVISION \
  --file model.safetensors --sha256 EXPECTED_SHA256
```

Get the expected SHA-256 from the training job or publisher, separately from the registry. Without `--sha256`, an MLflow pin trusts the first download and the command prints a warning. Review the `release.json` diff, model card, license and component version before you commit. The pin fixes the bytes. A maintainer still decides whether the model is safe and may be redistributed.

To restore weights on another machine, check out the reviewed project and set `KIT_PROJECT` and `KIT_PINS` there. Transfer `pins/` privately into `$KIT_PINS/`, then run `python3 -m releasekit fetch-models`. For MLflow, set the same `MLFLOW_TRACKING_URI` first. Only `pin-model` and `fetch-models` contact a model registry. They ignore tokens unless you add `--auth`, which reads `HF_TOKEN` or `MLFLOW_TRACKING_TOKEN` from the environment.

| Location | What it contains |
| --- | --- |
| Public ZIP and SBOM | The weights in the ZIP, their SHA-256, the reviewed model fields and a `pin-sha256:` value |
| Private `KIT_PINS` store | The registry name, version or commit, remote file path and license claim in `pins/`, and the downloaded weights in `blobs/` |

**Keep the store private.** A private registry does not keep the weights private after release. Everyone who receives the ZIP receives the weights.

The GitHub workflows never contact a model registry. If a release uses a pinned model, set the optional `model_pins` input to a store directory committed in the caller repository. Everyone who can read that repository can read the pins, so use a private repository if the registry details are confidential. Commit the weights as ordinary files in `blobs/` or the payload. Git LFS pointers do not work. Callers that use only local models need no change.

The [registry guide](docs/registry.md) covers a complete example, repinning, recovery and limits.

## Sign a candidate

Candidates are unsigned by default. Sign them if your users need to check who signed a release and which source commits it names. Choose by where the signing identity comes from and what may become public.

| | Private provenance | GitHub attestations |
| --- | --- | --- |
| Signing identity | Your own key, kept offline | The GitHub Actions workflow. You store no key. |
| Availability | Local and GitHub-built candidates | Public repositories on current GitHub plans. Private and internal repositories need GitHub Enterprise Cloud. |
| Public record | None. The kit never uploads the signature file. | **Permanent public log entry for a public repository.** Private repositories use GitHub's own service without a public log. |
| Verify with | `verify-attestation`, offline | `gh attestation verify`, with network access |
| Setup | [Private provenance](docs/provenance.md) | [Attested caller](docs/github.md#sign-candidates-with-github-attestations) |

For private provenance, use Cosign v3.1.7 and a clean product checkout at the exact version tag. Keep the private key outside the repository, CI and the evidence directory. [Enter and export `COSIGN_PASSWORD` at a silent prompt](docs/provenance.md#3-create-a-test-key) for `attest` only. The commands read the project from `KIT_PROJECT`. For a multi-repository release, put `--sources` and `--repos` before the command name.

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

Candidates must be built, signed and verified with the same kit version. For a GitHub-built candidate, replace `local` with the reviewed `OWNER/KIT@COMMIT` and use the full 40-character commit. Signing also needs the candidate's private evidence, so [retain an encrypted copy](docs/github.md#evidence-and-approval) and decrypt it on the signing machine.

Use the same kit version and Cosign v3.1.7 to verify the ZIP and its signature file against the tagged checkout. A multi-repository verifier also needs the pinned component clones. Fetch them before going offline. For a [pinned model](#pin-a-model-from-a-registry), signing and verification need the weights in the payload or the `KIT_PINS` store. You can verify without private evidence. Get the public key through a trusted channel, separate from the download. Take the repository, tag and builder from your release review.

Recipients without access to the source or kit can [verify the signature and ZIP digest with Cosign alone](docs/provenance.md#verify-with-cosign-alone). They must compare the signed claims with their release record separately.

**Publication still requires approval.** A signature shows that the key holder or GitHub workflow signed these claims about this ZIP. A maintainer must still review the scan findings, model and data rights, and approve publication. The kit claims no SLSA level. See [the signing trust limits](SECURITY.md#signing-trust).

## What is covered

This starter targets file-based releases. A Docker archive can represent one image. Registry support covers one complete `json`, `safetensors`, `onnx` or `gguf` weight file per model component. For a hosted platform, keep a deployment ledger that joins immutable images, serving configurations and model revisions. [The operating guide](docs/operations.md) explains that workflow. The kit does not query production, publish releases, evaluate model safety or enforce a human's identity. It cannot prove the absence of undiscovered dependencies or vulnerabilities.

Software inventory and model provenance serve different purposes. The example uses CycloneDX model components and custom properties, with a model card as supporting evidence. It does not claim a full training lineage or automatic compliance with any regulation.

[Validation and live trial](docs/validation.md) · [Changelog](CHANGELOG.md) · [Security reporting](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache License 2.0](LICENSE) · [External references](docs/references.md)
