# Security policy

## Report privately

Use **Security → Report a vulnerability** on the GitHub repository if available. If that option is missing, ask a maintainer for a private contact route without disclosing the vulnerability. Keep sensitive details out of issues, pull requests, public logs and discussions.

Include the affected version or commit, component name, observed impact, relevant hashes and a minimal safe reproduction when possible. Remove secrets, personal information, private model weights and customer data.

## Support and response

This template ships with no supported production release enrolled. Each adopting project publishes its support window and maintains the [support index](supported/README.md). Maintainers should enable private reporting, assign a primary responder and backup, and test the channel before inviting reports.

A maintainer acknowledges receipt privately, assesses affected builds and coordinates remediation and disclosure. For active incidents, contact the designated incident lead immediately and confirm receipt. Track decisions using the [restricted incident template](templates/incident.md).

## Trust boundary

Run the tool in a trusted checkout on an isolated machine. Treat release manifests, workflow code, scanner binaries and policy as trusted inputs only after review. Do not run arbitrary pull request code with production access. The ZIP checker compares contents to a local checkout. It cannot authenticate its own source code or distinguish approved changes from unauthorized edits to the trusted baseline.

## Signing trust

Signing is optional. A valid signature shows that the key holder or GitHub workflow signed the recorded claims about one ZIP. It does not show human approval, safe contents or an SLSA level.

For [private provenance](docs/provenance.md), apply these rules.

- Keep the private key and its password outside the repository, CI, candidate files and evidence. Sign on a trusted machine with a reviewed Cosign binary.
- Distribute the public key through a trusted channel, separate from the ZIP and signature file. A key supplied with the download cannot establish who signed it.
- Take the product repository, version tag and builder from the release review. For a GitHub build, name the exact kit repository and commit. Never copy these values from the files you are checking.
- Protect the private evidence until signing. `attest` compares the receipt with the candidate and checkout, but the receipt is unsigned. Someone who can rewrite all the private records can change the recorded run or builder. For a `local` build, the repository and builder are the signer's own assertions.
- Review the signature file before you share it. It names the product repository, tag, commits, file digests and kit version. Multi-repository builds include component IDs and commits. Local build identifiers use repository-neutral URNs. For a GitHub build it also names the kit repository and commit, workflow and run. The kit never uploads it.
- Replace the trusted public key if the private key is lost or exposed. The signature has no trusted timestamp, so it cannot prove that signing happened before the exposure.

[GitHub attestations](docs/github.md#sign-candidates-with-github-attestations) rely on GitHub's identity and signing service instead of your key. For a public repository, the ZIP name, digest, repository names, workflow paths, tag and commit enter a permanent public log. Deleting the attestation does not remove that entry. Approve this disclosure before the first test tag.

## Vulnerability reviews

A [VEX file](docs/vex.md) records your decisions about findings in supported releases. A statement cannot hide a finding, change a scan result or approve a release.

- Use monitor evidence and VEX files only from a source you trust. The kit checks their structure and consistency. It does not authenticate the evidence, the author or the decision. Protect the file with repository review rules.
- Treat monitor evidence, reports, drafts and VEX files as private. Keep any `*.grype.stderr` files from monitoring with the private evidence. The `scan` and `candidate` commands still send scanner diagnostics to the job log. They name vulnerable packages, reviewers and mitigations, and can describe unfixed weaknesses. The standalone `dashboard.html` contains all the report data, so share it as carefully as the evidence.
- Use a team name as the `author` if individual reviewers should stay private. Keep personal data, credentials and embargoed details out of the notes.
- A VEX file committed for [hosted monitoring](docs/github.md#supply-a-reviewed-vex-file) is visible to everyone who can read that repository. In a public repository, it is public.
- The workflow uploads monitoring reports only as an encrypted artifact, and only if you set `KIT_EVIDENCE_PUBLIC_KEY`. Decrypt and open them on a restricted machine.
- Approve any VEX file for publication as a separate decision. The kit does not publish one.

## Model registry access

Only `pin-model` and `fetch-models` contact a [model registry](docs/registry.md). Run them on a trusted machine. The supplied workflows accept no registry token.

- The kit sends a token only when you pass `--auth`. It sends `HF_TOKEN` to `huggingface.co` and drops it before a download redirect to another host. It sends `MLFLOW_TRACKING_TOKEN` to the server in `MLFLOW_TRACKING_URI`. Use a read-only token limited to the models you need. Verify the tracking server before `pin-model`. On a later download, `fetch-models` checks the tracking server digest in the reviewed pin before its first request for that model.
- Treat the pin file as private. It names the model, version, file path, size, digest and license claim. For MLflow it can also hold a run or model ID. The file omits tokens and the tracking server address, but anyone with the file can check a suspected address against `tracking_sha256`. Limit access even when you keep the store in a private repository.
- Expect the `pin-sha256:` value in `model.revision`, the weight file name and the weight SHA-256 to become public in the SBOM. A random value in the pin file stops readers from testing guesses against the pin ID. The weight SHA-256 can still match a copy published elsewhere.
- The candidate ZIP contains the weights. Confirm that everyone who can download it may receive the model.
- A matching pin identifies the bytes. Review the publisher, license, safety and approval separately. If the pin says `first-download`, confirm the SHA-256 with the publisher through another channel.

## Cross-repository inputs

Admit only approved public source repositories to the product plan. Keep sensitive
decisions outside public plans and use public-safe review references. Verify commit
ownership and approval independently. Review updates to component descriptors,
payloads, kit revision pins and the product policy. See the [multi-repository
trust boundary](docs/multi-repo.md) before enabling automatic fetches.

Sharing a private kit through GitHub Actions gives other private repositories in
the organization access to it. Their outside collaborators can gain indirect
access and view run logs. Enable it only when you trust all of those repositories.
See [how to share a private kit](docs/github.md#share-a-private-kit).
