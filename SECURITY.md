# Security policy

## Report privately

Use **Security → Report a vulnerability** on the GitHub repository if available. If that option is missing, ask a maintainer for a private contact route without disclosing the vulnerability. Keep sensitive details out of issues, pull requests, public logs and discussions.

Include the affected version or commit, component name, observed impact, relevant hashes and a minimal safe reproduction when possible. Remove secrets, personal information, private model weights and customer data.

## Support and response

This template ships with no supported production release enrolled. Each adopting project publishes its support window and maintains the [support index](supported/README.md). Maintainers should enable private reporting, assign a primary responder and backup, and test the channel before inviting reports.

A maintainer acknowledges receipt privately, assesses affected builds and coordinates remediation and disclosure. For active incidents, contact the designated incident lead immediately and confirm receipt. Track decisions using the [restricted incident template](templates/incident.md).

## Trust boundary

Run the tool in a trusted checkout on an isolated machine. Treat release manifests, workflow code, scanner binaries and policy as trusted inputs only after review. Do not run arbitrary pull request code with production access. The ZIP checker compares contents to a local checkout. It cannot authenticate its own source code or distinguish approved changes from unauthorized edits to the trusted baseline.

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
