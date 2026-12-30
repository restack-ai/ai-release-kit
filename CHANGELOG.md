# Changelog

## 0.2.0

- A reusable GitHub.com workflow checks a caller's product from a separate, pinned kit checkout.
- A second reusable workflow checks the consumer's supported SBOMs on a schedule or on demand.
- Multi-repository projects select exact Git commits and component versions in a product plan. A separate source map links review references and file-set hashes to the release receipt.
- The offline example creates a runtime repository, a model repository and a tagged product repository on the local machine.
- Scanner adapters reject explicit path exclusions and fix-state filters. Grype results that omit a severity are treated as unknown.
- Single-project manifests and policy files from 0.1.0 remain usable. Regenerated SBOMs identify the current kit version. Verify historical archives using the original kit version and original inputs.

## 0.1.0

- Initial software and model inventory, scan policy, package verification, example release and monitoring index.
