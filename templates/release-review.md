# Release review

Keep this completed record in a restricted workspace. Publish only approved facts.

| Field | Value |
| --- | --- |
| Product, version and distribution channel | |
| Release maintainer and backup | |
| Tag, immutable commit and reviewed PR | |
| Build job, platform and contributing source revisions | |
| Artifact, SBOM and policy SHA-256 values | |
| Registry pin IDs and private pin file location, if used | |
| Signed with private provenance, GitHub attestation or neither | |
| Expected product repository and builder, with full kit commit for GitHub builds | |
| Kit version used to build, sign and verify | |
| Public key SHA-256 and trusted source, or GitHub attestation ID | |
| Evidence location and retention decision | |
| Private VEX file location, version and approver, if used | |
| Prior version and rollback procedure | |
| Support through and security contact | |

## Component decisions

| Component and version | Supplier and origin | Owner | Inventory and license review | Findings and exception expiry | Evidence and reviewer |
| --- | --- | --- | --- | --- | --- |
| | | | | | |

## Approval checklist

- [ ] Every shipped file or deployed image is mapped to a reviewed component.
- [ ] Native scan completeness, tool versions and vulnerability database age were checked.
- [ ] Notices, source obligations, model terms and data rights are satisfied.
- [ ] For each registry-pinned model, the reviewer checked the private pin file, its `digest_basis` and the weight SHA-256. The publisher confirmed any `first-download` digest.
- [ ] The pin files and weights are stored for the support window. Everyone who can read them or the candidate is authorized.
- [ ] The exact model and application were evaluated together. Sensitive content was removed from public files.
- [ ] The tagged commit, package contents, public SBOM and checksum agree.
- [ ] If signed, `verify-attestation` or `gh attestation verify` passed for this exact ZIP with the expected values above. The public key did not come from the download.
- [ ] Any signature file or permanent public log entry was approved for disclosure. The signature was not treated as release approval.
- [ ] Open risks have an authorized decision, expiry and remediation owner.
- [ ] No VEX statement was used as a policy exception or release approval. Any VEX file planned for publication was approved for disclosure.
- [ ] Rollback and alert routing have been tested. Supported versions will be monitored.

| Decision | Person | Time in UTC | Evidence |
| --- | --- | --- | --- |
| Approve, hold or reject | | | |
| Distribution or deployment completed | | | |
| Monitoring enrollment confirmed | | | |
| First findings review after enrollment completed | | | |
