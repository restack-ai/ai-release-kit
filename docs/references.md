# Standards and implementation references

| Reference | How this starter uses it |
| --- | --- |
| [CycloneDX 1.6 JSON reference](https://cyclonedx.org/docs/1.6/json/) | JSON format selected for the public inventory |
| [CycloneDX ML-BOM](https://cyclonedx.org/capabilities/mlbom/) | Model and data transparency concepts |
| [Official CycloneDX schemas](https://github.com/CycloneDX/specification/tree/52dc6af1178c975df9b4e880ed34fee682daa7de/schema) | Input for the CI schema validation step |
| [Syft formats](https://oss.anchore.com/docs/guides/sbom/formats/) | Native Syft JSON for the private inventory |
| [Grype scan targets](https://oss.anchore.com/docs/guides/vulnerability/scan-targets/) | Inspect native and CycloneDX inventories |
| [OpenVEX specification](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md) | Format of the [reviewed VEX file](vex.md). The kit accepts a strict subset of version 0.2.0. |
| [OpenVEX JSON schema](https://github.com/openvex/spec/blob/93139bd2c65390b504e47f82f11c50451289f93a/openvex_json_schema.json) | Schema at a fixed commit for checking VEX files with other tools |
| [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use) | Review triggers, permissions and dependency pinning |
| [Private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately) | Set up a confidential reporting route |
| [Artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) | Supported plans for the opt-in [attested workflow](github.md#sign-candidates-with-github-attestations) |
| [Attestation storage and transparency](https://docs.github.com/en/actions/concepts/security/artifact-attestations) | Public log behavior to review before opting in |
| [`actions/attest` v4.2.2](https://github.com/actions/attest/tree/1e69f48acb82d1966a394da916b4c1698aa569d6) | Pinned Action that signs the candidate ZIP digest |
| [`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify) | Verify the repository, tag, commits and signing workflow |
| [SLSA provenance v1](https://slsa.dev/spec/v1.0/provenance) | Predicate format of the attestation |
| [Reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows) | Share the release checks with a pinned caller |
| [GitHub Actions job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context) | Identify the kit revision independently of the calling repository |
| [Git tree inspection](https://git-scm.com/docs/git-ls-tree) and [Git object access](https://git-scm.com/docs/git-cat-file) | Read selected files at the pinned revision |
| [MLflow REST API](https://mlflow.org/docs/latest/api_reference/rest-api.html) | Resolve a registered model version or alias for a [registry pin](registry.md) |
| [MLflow tracking server](https://mlflow.org/docs/latest/self-hosting/architecture/tracking-server/) | Serve model files through the artifact proxy that the kit requires |
| [Hugging Face Hub API](https://huggingface.co/docs/hub/api) | Resolve a model revision to a full commit and read its file metadata |
| [Hugging Face access tokens](https://huggingface.co/docs/hub/security-tokens) | Create a read-only token for `--auth` |
| [SPDX License List](https://spdx.org/licenses/) | Identify approved license IDs |

The kit is an engineering starting point. Each adopting project chooses its release requirements, risk decisions, notification process and retention periods.
