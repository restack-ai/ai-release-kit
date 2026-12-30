# Changelog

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
