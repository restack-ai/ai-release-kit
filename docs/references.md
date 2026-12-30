# Standards and implementation references

| Reference | How this starter uses it |
| --- | --- |
| [CycloneDX 1.6 JSON reference](https://cyclonedx.org/docs/1.6/json/) | JSON format selected for the public inventory |
| [CycloneDX ML-BOM](https://cyclonedx.org/capabilities/mlbom/) | Model and data transparency concepts |
| [Official CycloneDX schemas](https://github.com/CycloneDX/specification/tree/52dc6af1178c975df9b4e880ed34fee682daa7de/schema) | Input for the CI schema validation step |
| [Syft formats](https://oss.anchore.com/docs/guides/sbom/formats/) | Native Syft JSON for the private inventory |
| [Grype scan targets](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/) | Inspect native and CycloneDX inventories |
| [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use) | Review triggers, permissions and dependency pinning |
| [Private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately) | Set up a confidential reporting route |
| [Artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) | Optional publisher identity and build provenance |
| [Reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows) | Share the release checks with a pinned caller |
| [GitHub Actions job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context) | Identify the kit revision independently of the calling repository |
| [Git tree inspection](https://git-scm.com/docs/git-ls-tree) and [Git object access](https://git-scm.com/docs/git-cat-file) | Read selected files at the pinned revision |
| [SPDX License List](https://spdx.org/licenses/) | Identify approved license IDs |

The kit is an engineering starting point. Each adopting project chooses its release requirements, risk decisions, notification process and retention periods.
