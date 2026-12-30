# Changelog

## 0.5.0

- `monitor` now writes a private [vulnerability dashboard](docs/vex.md) and `report.json` alongside the scan records, including after a blocking result. Filter by release, severity, review status or decision. Expand a finding to compare the same advisory across packages and releases.
- Run `dashboard EVIDENCE` offline to review a saved monitor directory. You can [try five fictional releases](docs/vex.md#try-it-offline) without Grype. Replaying evidence never approves a release or refreshes its scan.
- Both commands accept `--vex FILE` for a reviewed subset of OpenVEX 0.2.0. Each statement applies to one SBOM digest, advisory ID and versioned package URL. A review expires after 90 days or when severity or suggested fixes change. Invalid, unmatched or stale reviews fail the command. No status suppresses a finding or an existing block.
- The [monitor workflow](docs/github.md#supply-a-reviewed-vex-file) accepts `vex`. The supplied callers use `KIT_VEX`. The workflow rejects links in parent directories, parent steps and control characters in input paths. Set `KIT_EVIDENCE_PUBLIC_KEY` to retain encrypted reports.
- Keep enrolled SBOMs in regular files with flat `*.cdx.json` names and lowercase SHA-256 digests. A malformed index stops monitoring. A changed SBOM, an unusable finding identity or incomplete evidence marks that release unchecked. `monitor` saves nonempty Grype diagnostics privately as `*.grype.stderr`.
- The public bundle layout and release manifest remain unchanged. Use the kit version that built the ZIP for verification. The SBOM records that version, so ZIP digests change in 0.5.0.

## 0.4.0

- [Pin a model](docs/registry.md) from Hugging Face Hub or MLflow Model Registry. `pin-model` resolves a commit or numbered version and downloads one weight file for review. A reviewer can supply an independent SHA-256. The kit warns when an MLflow pin trusts the first download.
- `fetch-models` restores missing weights for a project or a reviewed multi-repository plan. It checks origin, size and SHA-256. A complete store works offline. Existing release commands need no registry connection or client SDK.
- The new [private model store](docs/registry.md#settings-and-stored-files) keeps registry details out of generated public metadata. The ZIP contains the weights. The SBOM records their SHA-256 and the private pin digest. Keep the exact pin file for review and signing.
- Both [assurance workflows](docs/github.md#supply-registry-pinned-models) accept a caller-relative `model_pins` directory. Calls without registry models need no change. The workflows use no registry credentials.
- Use the kit version that built an archive to verify it. SBOMs identify the kit version, so 0.4.0 produces different ZIP digests from 0.3.0. The release and source plan formats are unchanged. The `pin-sha256:` revision prefix now selects registry-backed models.

## 0.3.0

- [Private provenance](docs/provenance.md) adds `attest` and `verify-attestation`. A local key signs an in-toto statement with SLSA v1 provenance for one candidate ZIP. Cosign v3.1.7 runs offline. The signature file stays separate from the distribution.
- Private receipts record the kit version and build environment. Signing checks the tagged checkout, reviews, scanner files and any source map. Both commands enforce `KIT_APPROVED_SOURCES_SHA256` when supplied. Verification needs the trusted checkout and public key. Review records stay private.
- [GitHub attestations](docs/github.md#sign-candidates-with-github-attestations) are optional. The new caller grants signing permissions to an isolated job. Check the plan and public log before enabling it. The standard caller stays read-only and produces unsigned candidates.
- The standard assurance workflow reports the candidate ZIP name and SHA-256 after matching the files to the receipt. An attested publisher must require a successful job, artifact ID and attestation ID. Human release approval remains separate.
- `verify` and `verify-attestation` can check recorded archives after a policy exception expires. Expired exceptions still block new builds and signatures. A verifier in GitHub Actions can check a clean product tag in a separate checkout.
- A kit-only CI job runs [real signing tests](docs/validation.md#signing-checks) with disposable keys. The default offline suite needs no Cosign installation.
- Generated SBOMs identify kit version 0.3.0. Use the original kit and inputs to check older archives. Rebuild candidates with 0.3.0 to use the new receipt format.

## 0.2.2

- The local caller scans the example on kit tags. Setting `KIT_PROJECT` or `KIT_SOURCES` enables product candidates. The reusable workflow defaults to `candidate_on_tag: true`. Set it to `false` for scans only. Only pushes of lowercase `v*` tags can build candidates.
- Both reusable workflows load the kit from their own commit with GitHub.com's `$/` syntax. A private kit can serve [trusted private callers in the same organization](docs/github.md#share-a-private-kit) without a separate checkout credential. Multi-repository component fetches still require public sources.
- A successful candidate upload must return a positive decimal artifact ID. The [caller template](templates/caller.yml) validates the ID again in a read-only `handoff` job. Publishers can depend on that job. Scans leave the ID empty.
- Monitoring reports `Supported releases scanned: N` after all enrolled SBOMs pass. Use `require_enrolled: true` to block an empty list.
- Multi-repository scans retain the private source map even if a scanner fails or blocks the candidate. A changed map stops packaging.
- The offline suite exercises the production tag gate, the candidate upload file list and both ID checks. See the [validation guide](docs/validation.md) for hosted checks.
- Generated SBOMs identify kit version 0.2.2. Verify older archives with their original kit and inputs.

## 0.2.1

- Fixed a scanner coverage bug. An inherited Syft cataloger selection could hide npm packages in a mixed Python and npm release. The adapters now pass only selected environment variables and check the cataloger request in Syft's report. CI runs a mixed inventory check with the installed Syft.
- To reassess earlier releases, rescan the original payload with the reviewed inventory. A rescan of the old SBOM cannot find packages omitted from that SBOM.
- Multi-repository candidates can check the exact product plan against `KIT_APPROVED_SOURCES_SHA256`. The receipt records whether the pin matched. An unset pin leaves review verification to the maintainer.
- The reusable workflows can retain encrypted tag and monitoring evidence with `KIT_EVIDENCE_PUBLIC_KEY`. They never upload the plaintext reports.
- Empty monitoring lists now produce a warning. Use `monitor --require-enrolled` to fail instead. Nonempty runs write a private summary even when an enrolled file fails its digest check.
- The public SBOM records kit version 0.2.1. Use the original kit and inputs to verify a historical ZIP.

## 0.2.0

- A reusable GitHub.com workflow checks a caller's product from a separate, pinned kit checkout.
- A second reusable workflow checks the consumer's supported SBOMs on a schedule or on demand.
- Multi-repository projects select exact Git commits and component versions in a product plan. A separate source map links review references and file-set hashes to the release receipt.
- The offline example creates a runtime repository, a model repository and a tagged product repository on the local machine.
- Scanner adapters reject explicit path exclusions and fix-state filters. Grype results that omit a severity are treated as unknown.
- Single-project manifests and policy files from 0.1.0 remain usable. Regenerated SBOMs identify the current kit version. Verify historical archives using the original kit version and original inputs.

## 0.1.0

- Initial software and model inventory, scan policy, package verification, example release and monitoring index.
