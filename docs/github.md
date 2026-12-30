# GitHub setup

## Choose a caller

**Use this repository directly.** [The local caller](../.github/workflows/assurance.yml) invokes [the reusable workflow](../.github/workflows/reusable-assurance.yml) from the same commit. It runs the bundled example until you set the repository variable `KIT_PROJECT` to your own project directory. For a release assembled from public repositories, set `KIT_SOURCES` to the path of the reviewed sources file, such as `product/sources.json`. This takes precedence over `KIT_PROJECT`.

With neither variable configured, a `v*` tag marks a version of the kit. The local caller runs the checks and scans the bundled example, with no product candidate or upload. Setting either variable opts this caller into product tag gating. A `v*` tag must then match the product version in the manifest exactly before a candidate is built.

The `v0.2.0` and `v0.2.1` tags predate this behavior and the `candidate_on_tag` input. Rerunning a workflow for either tag uses the old workflow. To set the input, pin a reviewed kit revision whose reusable workflow declares it.

**Use a central kit from another public project.** Host the reviewed kit in a public GitHub.com repository. Copy [the caller template](../templates/caller.yml) into the consumer repository as `.github/workflows/assurance.yml`. Replace `YOUR-ORG/ai-release-kit` with the host repository and `REPLACE_WITH_REVIEWED_COMMIT_SHA` with the verified 40-character commit SHA from that repository. Set the inputs in the caller file, check the default branch filter, and submit a test pull request. No kit source files, deployment secrets or personal access tokens are needed in the consumer.

| Caller setting | Meaning |
| --- | --- |
| `with.project` | Project path relative to the caller checkout. The reusable workflow defaults to `project`. |
| `with.sources` | Optional path to a [multi-repository release definition](multi-repo.md) in the caller checkout. A nonempty value selects this mode, with the product policy beside that file. |
| `with.candidate_on_tag` | Assurance only. Optional boolean, default `true`. Existing consumers that omit it keep building candidates on `v*` tag pushes. With `false`, tag pushes still run the checks and scan, and `artifact_id` is empty. |
| `with.require_enrolled` | Monitoring only. Set this boolean to `true` to fail when no releases are enrolled. The default is `false`. |
| `needs.assurance.outputs.artifact_id` | Candidate artifact ID for a successful version-tag push with `candidate_on_tag` enabled. Empty in all other runs. Use only from a downstream job that declares `needs: assurance`. |

Pass the settings as workflow inputs. The caller's workflow-level environment variables do not propagate to reusable workflows. A nonempty, literal `sources` input keeps a missing variable from silently selecting the single-project example. Prefer this in production. The `uses` reference must be a literal. Check both repositories’ Actions settings for access to the referenced workflows and Actions. The caller's repository token grants read-only contents access. The shared kit must be publicly readable for the cross-repository checkout in this example.

### Execution boundary

Both jobs check out the kit and the caller in separate locations. The platform supplies the kit's repository and exact revision via `job.workflow_repository` and `job.workflow_sha`. The job stops if those fields are unavailable. This version targets GitHub.com hosted runners. GitHub Enterprise Server does not expose these fields.

- Unit tests run in the kit checkout, with no consumer-specific kit settings. Run your application's tests in a separate job.
- Inventory and release commands run in the caller checkout so tag and Git checks apply to the product. The CLI resolves from the kit via `PYTHONPATH` with Python's safe-path option. Dependency installation and schema validation use isolated Python in the kit checkout.
- In multi-repository mode, both jobs fetch pinned public sources to a temporary directory. Keep private repositories and credentials out of this route. The offline example repositories are intended for local rehearsal.
- Output and scanner binaries stay in runner temporary storage outside the caller checkout. The candidate artifact contains only the distribution ZIP, its checksum and public SBOM. A separate, optional artifact contains encrypted evidence. No deployment or release permissions are granted.

See GitHub's [job context and workflow identity](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context), [workflow inputs and outputs](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows), [caller permissions and YAML anchors](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations) and [secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Before enabling public workflows

- Decide who owns the repository and confirm the right to publish the code, license, notices, example data and model artifacts. This starter uses Apache-2.0 for its original contents. Third-party material retains its own licenses.
- Keep secrets, private URLs, embargoed details, proprietary assets and restricted datasets outside the repository. Treat Actions logs and uploaded artifacts as public. An ignored directory is only a local convenience.
- Enable private vulnerability reporting and verify the contact route in [SECURITY.md](../SECURITY.md). Copy [the ownership example](../templates/CODEOWNERS.example) to `.github/CODEOWNERS` after replacing all placeholders with real accounts or teams.
- Configure rules for your default branch and `v*` tags. Require the check and scan jobs, owner reviews for workflow and policy changes, and restricted tag creation. For privileged releases, require an independent decision. Test the rules with a harmless pull request.
- Default to GitHub-hosted ephemeral runners for untrusted contributions. Do not provide deployment credentials to pull requests. The included workflows request read-only repository contents, disable persisted checkout credentials and pin external Actions to full commit SHAs.
- Ensure staged files are present on both runners. External or private build inputs require an explicit trusted staging step with digest verification. Protect the caller, source pins, policy and kit update process through review rules.

## Trigger behavior

| Event | What runs | What users can download |
| --- | --- | --- |
| Pull request, push to main, or manual assurance run | Offline tests, manifest checks, demo verification, CycloneDX schema validation and live package scan | No workflow artifact |
| Push of a `v*` tag with candidates disabled, including this repository with neither variable set | The same checks and live package scan | No workflow artifact |
| Push of a `v*` tag matching the product version, with candidates enabled | Offline checks, live scans, tag and commit checks, candidate verification and schema validation | Candidate ZIP, checksum and public SBOM for seven days. Optional encrypted evidence uses the repository retention period. |
| Monday at 04:17 UTC or manual monitoring | Grype scan of enrolled public SBOMs | Optional encrypted monitoring reports |

Pull request, branch and manual runs never create candidates, whatever the value of `candidate_on_tag`.

A candidate can be downloaded by users who have access to the workflow run. Only use this workflow with material cleared for that audience. For embargoed releases, build and store candidates in a separate private environment. Uploading an artifact does not create a GitHub Release.

## Add scheduled monitoring

The [local schedule](../.github/workflows/monitor.yml) calls [reusable monitoring](../.github/workflows/reusable-monitor.yml) independently of assurance. When using a central kit, copy [the monitoring caller](../templates/caller-monitor.yml) to `.github/workflows/monitor.yml` in the consumer. Use the same reviewed kit repository, full commit SHA and `project` or `sources` input as the assurance caller. Commit the schedule to the consumer’s default branch.

Keep `supported/index.json` and the published `*.cdx.json` files in that consumer’s `supported/` directory. Start the index with `{}` and follow the [enrollment steps](../supported/README.md) after publication. Run monitoring manually to confirm the expected releases are enrolled. An empty index emits a warning. After the first enrollment, set the caller repository variable `KIT_REQUIRE_ENROLLED` to `true` for the supplied callers. Custom callers can set `with.require_enrolled` directly.

Monitoring reads `policy.json` from the selected project or beside the selected sources file. It runs Grype on published inventories without fetching component repositories. A nonempty run records the threshold, enrolled digests and per-file failures in `summary.json`. A maintainer must triage failures. The job does not open a public issue.

## Local release rehearsal

For the single-project example, use a clean checkout with the reviewed tag pointing to HEAD after installing the scanners. For multiple input repositories, follow the [assembly instructions](multi-repo.md). Keep output under ignored `out/`. Preserve LF line endings and avoid editing staged files during scans.

```bash
export KIT_PROJECT=project
python3 -m releasekit candidate
python3 -m releasekit verify out/candidate/bundle/*.zip
(cd out/candidate/bundle && sha256sum --check *.zip.sha256)
```

The local candidate path requires the exact tag defined by the manifest. It checks tracked manifest and policy bytes, repository cleanliness and all staged hashes. When running on Actions it also checks the event ref and commit. The kit does not determine who created the tag or whether it was reviewed. Use repository rules and verify signed tags or provenance where appropriate.

For schema validation on CPython 3.12, Linux x86_64, use a clean virtual environment and the same steps as CI.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r tools/requirements.txt
python tools/validate_bom.py out/candidate/bundle/sbom.cdx.json
```

The schema helper downloads two fixed upstream JSON schemas and verifies their SHA-256 values. For offline use with the validation dependencies installed, pass `--schemas DIR` containing the two pinned files listed in [the helper](../tools/validate_bom.py). The default CLI has no Python package dependencies. A local candidate alone does not run the optional schema helper.

## Evidence and approval

Local files in `out/candidate/private/` include the Syft and Grype reports, observed packages, policy decisions and a receipt. For multiple repositories, `source-map.json` records component commits and review references. To bind the candidate to an independently reviewed plan, set the caller repository variable [`KIT_APPROVED_SOURCES_SHA256`](multi-repo.md#pin-a-reviewed-plan).

The hosted runner discards local reports when the job ends. To keep an encrypted copy, use a dedicated review key and the following procedure.

1. On a trusted reviewer machine, verify the encryption key fingerprint. Run `gpg --armor --export "$FINGERPRINT"` to export one public key. Keep the private key off the runner.
2. Set the caller repository variable `KIT_EVIDENCE_PUBLIC_KEY` to the entire armored public key, including the header and footer. Restrict who can change this variable and the caller workflow.
3. Run a test tag with candidates enabled or a monitoring job. Download the separate `sealed-candidate-*` or `sealed-monitor-*` artifact. Unzip it in a restricted directory.
4. Recover and inspect the archive on the reviewer machine. Check the receipt's `zip_sha256` against the distribution ZIP.

```bash
umask 077
gpg --output evidence.tar --decrypt evidence.tar.gpg
tar -tf evidence.tar
```

Only `evidence.tar.gpg` enters the sealed artifact. The workflows also attempt to seal partial reports after a failed candidate scan or monitoring check. An absent key emits a warning when records exist. Encryption or upload failure blocks the candidate upload. Pull requests, branch pushes, manual assurance runs and tag pushes with candidates disabled do not export evidence.

[Users with repository read access can download workflow artifacts](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts). Use this option only when those users may receive ciphertext. Copy the archive to approved storage before the repository's artifact retention period expires. Encryption protects the reports in storage. Verify the publisher and the approver separately.

Keep a record of final sign-off, the source commit, tag, build inputs, CI run, release digest and observed deployment. A squash merge is compatible with this process when the tagged commit is the build source and the associated pull request is retained. A permanent development branch is optional.

## Extensions to implement deliberately

1. Add secret scanning, static analysis, separate build-tool inventory, model evaluation and data checks as required checks on pull requests.
2. Add signature or attestation checks for upstream sources. A matching commit and content hash establish the selected bytes. Publisher identity requires a separate trusted check.
3. Add a protected publishing job that verifies the exact candidate digest and human approval. Limit write and identity permissions to that job. Consider GitHub artifact attestations or Sigstore and document verification for users.
4. Add per-platform image reconciliation, model registry audit records and deployment rollback tests for a hosted inference service.
5. Route monitoring failures to a private incident process. Record triage decisions and publish an advisory or VEX document when justified.

Review Action updates from Dependabot. Also review scanner versions and archive hashes in the installer, schema revisions and wheel hashes. Test an update with a representative image, a real package inventory and a known safe synthetic finding before merging it.
