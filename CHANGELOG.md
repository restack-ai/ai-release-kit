# Changelog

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
