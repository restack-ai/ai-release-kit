# GitHub setup

## Choose a caller

**Use this repository directly.** [The local caller](../.github/workflows/assurance.yml) invokes [the reusable workflow](../.github/workflows/reusable-assurance.yml) from the same commit. It runs the bundled example until you set the repository variable `KIT_PROJECT` to your own project directory. For a release assembled from public repositories, set `KIT_SOURCES` to the path of the reviewed sources file, such as `product/sources.json`. This takes precedence over `KIT_PROJECT`. If the release uses registry-pinned models, set `KIT_PINS` to the [committed model store](#supply-registry-pinned-models).

With neither variable configured, a `v*` tag marks a version of the kit. The local caller runs the checks and scans the bundled example, with no product candidate or upload. Setting either variable opts this caller into product tag gating. A `v*` tag must then match the product version in the manifest exactly before a candidate is built.

The `v0.2.0` and `v0.2.1` tags predate this behavior and the `candidate_on_tag` input. Rerunning a workflow for either tag uses the old workflow. To set the input, pin a reviewed kit revision whose reusable workflow declares it. The [differences from v0.2.0 and v0.2.1](#differences-from-v020-and-v021) are listed below.

**Use a central kit from another project.** Host the reviewed kit in a GitHub.com repository. A public kit works for any caller whose Actions policy allows it. For a private kit, first [share it within your organization](#share-a-private-kit). Copy [the caller template](../templates/caller.yml) into the consumer repository as `.github/workflows/assurance.yml`. Replace `YOUR-ORG/ai-release-kit` with the host repository and `REPLACE_WITH_REVIEWED_COMMIT_SHA` with the verified 40-character commit SHA from that repository. Set the inputs in the caller file, check the default branch filter, and submit a test pull request. No kit source files, deployment secrets, deploy keys or personal access tokens are needed in the consumer.

| Caller setting | Meaning |
| --- | --- |
| `with.project` | Project path relative to the caller checkout. The reusable workflow defaults to `project`. |
| `with.sources` | Optional path to a [multi-repository release definition](multi-repo.md) in the caller checkout. A nonempty value selects this mode, with the product policy beside that file. |
| `with.model_pins` | Assurance only, available from v0.4.0. Optional path to a [committed model store](#supply-registry-pinned-models) in the caller checkout. Empty by default. |
| `with.candidate_on_tag` | Assurance only. Optional boolean, default `true`. Existing consumers that omit it keep building candidates on `v*` tag pushes. With `false`, tag pushes still run the checks and scan, and `artifact_id` is empty. |
| `with.require_enrolled` | Monitoring only. Set this boolean to `true` to fail when no releases are enrolled. The default is `false`. |
| `with.vex` | Monitoring only, available from v0.5.0. Optional path to a [reviewed VEX file](#supply-a-reviewed-vex-file) in the caller checkout. Empty by default. |
| `needs.assurance.outputs.artifact_id` | Candidate artifact ID for a successful version-tag push with `candidate_on_tag` enabled. Empty in all other runs. Use only from a downstream job that declares `needs: assurance`. |
| `needs.assurance.outputs.bundle_name` | Candidate ZIP filename inside the artifact, available from v0.3.0. Empty for scans. |
| `needs.assurance.outputs.bundle_sha256` | Lowercase SHA-256 of that ZIP, available from v0.3.0. Empty for scans. |
| `needs.handoff.outputs.artifact_id` | The same ID after the caller template's `handoff` job checks its format. Use this value in a [separate publisher](#hand-off-a-candidate). |

Pass the settings as workflow inputs. The caller's workflow-level environment variables do not propagate to reusable workflows. A nonempty, literal `sources` input keeps a missing variable from silently selecting the single-project example. Prefer this in production. The `uses` reference must be a literal. Check both repositories’ Actions settings for access to the referenced workflows and Actions. The caller's repository token grants read-only contents access.

### Share a private kit

The reusable workflows stage their own kit with `uses: $/.github/actions/stage-kit`. [GitHub resolves `$/`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepsuses) to the repository and commit of the running reusable workflow. The 40-character SHA in the caller therefore selects both the workflow and the kit files. This works on GitHub.com without a personal access token or deploy key.

Other repositories can call a private kit only if they are private and the kit's Actions settings allow it. Public repositories need a public kit.

1. Confirm that you trust every private repository in the organization, including its outside collaborators. The setting in the next step does not select individual repositories.
2. In the kit repository, open **Settings → Actions → General**. Under **Access**, select **Accessible from repositories in the 'ORGANIZATION-NAME' organization**, then save.
3. Pin the reviewed kit SHA in a private test caller and open a pull request.

[GitHub warns about this setting](https://docs.github.com/en/actions/how-tos/reuse-automations/share-with-your-organization). Outside collaborators on a calling repository gain indirect access to the private kit and can view the logs of runs that use it. GitHub gives the runner a read token for the kit repository that expires after one hour. Kit test output and file names can appear in those logs. Keep secrets and confidential material out of the kit.

This access covers the kit only. `fetch-sources` reads component repositories over HTTPS without credentials, so every repository in `sources.json` must be public. Sharing a private component repository through Actions settings does not change that.

### Supply registry-pinned models

The workflows never contact a model registry. If a model component has a [registry pin](registry.md), commit its reviewed store to the caller repository and set `model_pins`. Pin a kit revision from v0.4.0 or later.

```yaml
with:
  project: project
  model_pins: model-store
```

| Path in the store | Needed for |
| --- | --- |
| `pins/PIN_ID.json` | Every candidate with a pinned model. `PIN_ID` is the value after `pin-sha256:` in `model.revision`. |
| `blobs/WEIGHT_SHA256` | Weights that are absent from the component's payload directory. |

The path must be a directory below the checkout root with a `pins` directory inside. The job rejects absolute paths, `..` and symbolic links. Without `model_pins`, a pull request or branch run warns that the pins were not checked if the payload holds the weights. It fails if the weights are missing. A tagged candidate always needs the pins.

**Check who can read the repository first.** Anyone with read access can see the pin files and copy the weights, and Git history keeps both after you delete them. A public repository makes both public. A candidate also contains the weights, and users with access to the run can download it for seven days.

Preserve the exact bytes before adding the store to Git. In the caller's `.gitattributes`, adjust `model-store` to match your directory.

```gitattributes
model-store/pins/*.json -text
model-store/blobs/* -text
```

Check a fresh clone with `python3 -m releasekit --project project --pins model-store check` using a trusted kit. If Git already converted line endings, restore the original bytes and stage them again. Commit ordinary files. The workflow does not fetch Git LFS objects, and [GitHub blocks files larger than 100 MiB](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github). For a larger model, or a store that must stay out of GitHub, build the candidate on a trusted machine and sign it with [private provenance](provenance.md).

### Hand off a candidate

[The caller template](../templates/caller.yml) includes a `handoff` job. It runs only on a tag push with a nonempty candidate ID, and it has no token permissions. It checks that the ID is a positive decimal number. **It does not approve, publish or deploy anything.**

If you add a separate publisher to the same workflow, make `handoff` its prerequisite.

- Declare `needs: handoff` and select the artifact by `needs.handoff.outputs.artifact_id`.
- Leave out `always()` and similar status overrides. The publisher is then skipped whenever `handoff` is skipped or fails.
- Verify the ZIP checksum, the reviewed digest and the human approval in the publisher. The handoff checks none of them.
- Grant write or identity permissions to the publisher job only.

With `candidate_on_tag: false`, the checks and scan still run. The ID stays empty and `handoff` is skipped. The local caller also scans successfully if both product variables disappear. Never treat a successful scan alone as permission to publish. Existing callers can copy the `handoff` job from the template.

The upload finishes before the workflow can check its ID. If the ID is missing or invalid, the job fails and withholds the output. The uploaded files may still be downloadable during the seven-day retention period.

### Differences from v0.2.0 and v0.2.1

| Behavior | `v0.2.0` and `v0.2.1` | Since `v0.2.2` |
| --- | --- | --- |
| Kit files | Checked out with the caller's token. A call from another repository needs a public kit. | Staged through `$/`. The kit can be public or shared privately. |
| `candidate_on_tag` | Not declared. Every `v*` tag push attempts a candidate. Remove the input from the caller when you pin these tags. | Optional, default `true`. |
| `artifact_id` | Passed on from the upload step without a format check. | Checked before output. An invalid ID fails the job. |
| Monitored count | Not printed. | Printed when every enrolled release passes. |

`require_enrolled` is available from `v0.2.1`. Changing the pinned SHA changes the workflow and the kit together, so test the new pin in a pull request.

### Execution boundary

The standard caller and the optional [attested caller](#sign-candidates-with-github-attestations) use the same two assurance jobs. For a release handoff, require a successful result and the [expected IDs](#use-the-ids). A ZIP name and digest can be available before an upload completes.

Both jobs stage the kit and check out the caller in separate locations. The platform supplies the kit's repository and exact revision via `job.workflow_repository` and `job.workflow_sha`. The job stops if those fields are unavailable. This version targets GitHub.com hosted runners. GitHub Enterprise Server does not expose these fields or support `$/`.

- Unit tests run in the staged kit, with no consumer-specific kit settings. Run your application's tests in a separate job.
- Inventory and release commands run in the caller checkout so tag and Git checks apply to the product. The CLI resolves from the kit via `PYTHONPATH` with Python's safe-path option. Dependency installation and schema validation use isolated Python in the staged kit.
- In multi-repository mode, both jobs fetch pinned public sources to a temporary directory. Keep private repositories and credentials out of this route. The offline example repositories are intended for local rehearsal.
- Output and scanner binaries stay in runner temporary storage outside the caller checkout. The candidate artifact contains only the distribution ZIP, its checksum and public SBOM. A separate, optional artifact contains encrypted evidence. No deployment or release permissions are granted.

See GitHub's [job context and workflow identity](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context), [workflow inputs and outputs](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows), [caller permissions and YAML anchors](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations) and [secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Sign candidates with GitHub attestations

This opt-in workflow adds a signed SLSA build provenance attestation to each candidate. GitHub Actions supplies the signing identity, so you store no signing key. The kit claims no SLSA level for the result.

To keep release details out of GitHub's signing service, use [private provenance](provenance.md) instead. You sign offline with your own key, and nothing goes to a public log. The verifier then needs your public key from a trusted channel.

### Check the plan and what becomes public

- Public repositories can use attestations on every current GitHub plan. Private and internal repositories [need GitHub Enterprise Cloud](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). GitHub Enterprise Server is not supported.
- **A public repository signs in public, and you cannot undo it.** GitHub writes the attestation to [an immutable, publicly readable transparency log](https://docs.github.com/en/actions/concepts/security/artifact-attestations). Deleting the attestation on GitHub does not remove the log entry. Treat the ZIP name, its digest, the repository names, the workflow paths, the tag and the commit as permanently public.
- A private repository uses GitHub's own Sigstore instance, which has no transparency log.

Test tags in a public repository also leave permanent log entries. Decide who approves this before you add the workflow.

For private repositories on GitHub Free, Pro or Team, keep the standard caller and use [private provenance](provenance.md). An unsupported signing request cannot produce a usable attestation. Since the candidate upload runs first, an unsigned artifact may still be available after a signing failure.

### Add the attested caller

Pin a kit revision that contains `reusable-attested.yml`. It is available from `v0.3.0`.

1. In the standard caller, `.github/workflows/assurance.yml`, delete the `tags: ['v*']` line. Keep the pull request, branch and manual triggers. If both callers run on tags, each one builds its own candidate and only one is signed.
2. Copy [the attested caller template](../templates/caller-attested.yml) to `.github/workflows/release.yml` in the same repository.
3. Replace `YOUR-ORG/ai-release-kit` and `REPLACE_WITH_REVIEWED_COMMIT_SHA`. Use the same reviewed 40-character commit in both callers.
4. Set the same `project` or `sources` input in both callers, and the same `model_pins` if you use it. The attested workflow always builds a candidate on a `v*` tag, so it has no `candidate_on_tag` input.
5. Move any publisher that depends on the standard `handoff` job into the attested caller and [use its IDs](#use-the-ids). The standard `handoff` job no longer runs on tags.
6. Before you merge, try both callers in a test repository with a disposable version tag. [Verify the signed ZIP](#verify-the-signed-zip) there. The kit's offline tests do not contact GitHub's signing service.

### What is signed

The signed subject is the inner `*-candidate.zip` file, identified by its name and SHA-256. GitHub packs that ZIP, its checksum file and `sbom.cdx.json` into an outer artifact named `candidate-RUN_ID-ATTEMPT`. The outer artifact has a different digest and is not signed. The SBOM copy inside the candidate ZIP is covered by the ZIP digest.

Before the upload, the workflow checks that the bundle directory contains exactly those three files. The checksum file and the private receipt must match the ZIP, and the standalone SBOM must be identical to the copy inside it.

Private reports and the sealed evidence artifact are not signed or sent to the signing service. The signing job receives only the artifact ID, the ZIP name and the ZIP digest.

The attestation identifies the workflow, repository and commit that signed the ZIP. It does not record human approval or show that the contents are safe.

### Permission boundaries

| Job | Token permissions | Work |
| --- | --- | --- |
| Caller job `attested` | `attestations: write`, `contents: read`, `id-token: write` | Sets the upper limit for the called workflow. Runs no steps. |
| Called job `produce` | `contents: read` | Tests, scans, builds and uploads the candidate. |
| Called job `attest` | `attestations: write`, `id-token: write` | Checks the reported subject and signs it. Does not check out code or download the candidate. |

The pinned kit commit decides how these permissions are used. Review it before you change the pin. If a cloud provider trusts identity tokens from this repository, restrict that trust to your deployment workflow.

### Use the IDs

| Result | `artifact_id` | `attestation_id` |
| --- | --- | --- |
| Candidate built and signed | Positive decimal ID | Positive decimal ID |
| Run without a version tag push | Empty | Empty |
| Candidate, subject check or signing failed | Empty, and the run fails | Empty, and the run fails |

A publisher must require a successful `attested` job and both IDs. If you widen the caller's triggers, a branch or manual run can succeed with empty IDs. This condition skips the publisher in that case.

```yaml
needs: attested
if: needs.attested.result == 'success' && needs.attested.outputs.artifact_id != '' && needs.attested.outputs.attestation_id != ''
```

Select the artifact by `needs.attested.outputs.artifact_id`. Leave out `always()` and similar status overrides. Grant publication permissions to the publisher job only. It must still verify the ZIP and the human approval.

The upload finishes before signing starts. After a signing failure, users with access to the run can still download the unsigned candidate for up to seven days. If only the final ID check fails, an attestation may already exist. Rerunning the signing job creates another attestation.

### Verify the signed ZIP

Use GitHub CLI and sign in with `gh auth login`. For a private product, the account needs read access to the repository. The command below was checked against the options in version 2.108.0.

Take the repositories, commits and version from your release review. Do not copy them from the run or the downloaded artifact. For an annotated tag, use the full commit SHA it points to as `PRODUCT_COMMIT`. Replace every placeholder, then run the commands in an empty directory.

```bash
PRODUCT_REPO=YOUR-ORG/YOUR-PRODUCT
PRODUCT_COMMIT=REPLACE_WITH_REVIEWED_PRODUCT_COMMIT_SHA
KIT_REPO=YOUR-ORG/ai-release-kit
KIT_COMMIT=REPLACE_WITH_REVIEWED_COMMIT_SHA
VERSION=v1.0.0
ZIP="YOUR-RELEASE-NAME-$VERSION-candidate.zip"
RUN_ID=REPLACE_WITH_RUN_ID
ARTIFACT="candidate-$RUN_ID-1"

gh run download "$RUN_ID" --repo "$PRODUCT_REPO" --name "$ARTIFACT"

gh attestation verify "$ZIP" \
  --repo "$PRODUCT_REPO" \
  --predicate-type https://slsa.dev/provenance/v1 \
  --source-ref "refs/tags/$VERSION" \
  --source-digest "$PRODUCT_COMMIT" \
  --signer-workflow "$KIT_REPO/.github/workflows/reusable-attested.yml" \
  --signer-digest "$KIT_COMMIT" \
  --deny-self-hosted-runners
```

`gh run download` extracts the outer artifact into the current directory. If the candidate was built on a later attempt, change the `1` at the end of `ARTIFACT`.

The verification passes only if the reviewed kit commit signed this ZIP on a GitHub-hosted runner, for the expected repository, tag and product commit. If `gh attestation verify` returns a nonzero exit code, do not publish or use the ZIP. The command fetches the attestation over HTTPS, so it needs network access.

## Before enabling public workflows

- In the kit repository, also require `cosign-tests` on pull requests. This job runs on the unconfigured kit. Consumer repositories using the standard caller do not run it.
- Decide who owns the repository and confirm the right to publish the code, license, notices, example data and model artifacts. This starter uses Apache-2.0 for its original contents. Third-party material retains its own licenses.
- Keep secrets, private URLs, embargoed details, proprietary assets and restricted datasets outside the repository. Treat Actions logs and uploaded artifacts as public. An ignored directory is only a local convenience.
- Enable private vulnerability reporting and verify the contact route in [SECURITY.md](../SECURITY.md). Copy [the ownership example](../templates/CODEOWNERS.example) to `.github/CODEOWNERS` after replacing all placeholders with real accounts or teams.
- Configure rules for your default branch and `v*` tags. Require the check and scan jobs, owner reviews for workflow and policy changes, and restricted tag creation. For privileged releases, require an independent decision. Test the rules with a harmless pull request.
- Default to GitHub-hosted ephemeral runners for untrusted contributions. Do not provide deployment credentials to pull requests. The included workflows request read-only repository contents, disable persisted checkout credentials and pin external Actions to full commit SHAs. Only the opt-in [attested workflow](#permission-boundaries) requests write permissions, to sign candidates.
- Ensure staged files are present on both runners. External or private build inputs require an explicit trusted staging step with digest verification. Protect the caller, source pins, policy and kit update process through review rules.

## Trigger behavior

| Event | What runs | What users can download |
| --- | --- | --- |
| Pull request, push to main, or manual assurance run | Offline tests, manifest checks, demo verification, CycloneDX schema validation and live package scan | No workflow artifact |
| Push of a `v*` tag with candidates disabled, including this repository with neither variable set | The same checks and live package scan | No workflow artifact |
| Push of a `v*` tag matching the product version, with candidates enabled | Offline checks, live scans, tag and commit checks, candidate verification and schema validation | Candidate ZIP, checksum and public SBOM for seven days. Optional encrypted evidence uses the repository retention period. |
| Monday at 04:17 UTC or manual monitoring | Grype scan of enrolled public SBOMs | Optional encrypted monitoring reports |

Only a push of a lowercase `v*` tag can create a candidate. Pull request, branch and manual runs never create candidates. A custom caller that passes an uppercase `V*` tag runs a scan and receives an empty ID.

A candidate can be downloaded by users who have access to the workflow run. Only use this workflow with material cleared for that audience. For embargoed releases, build and store candidates in a separate private environment. Uploading an artifact does not create a GitHub Release.

## Add scheduled monitoring

The [local schedule](../.github/workflows/monitor.yml) calls [reusable monitoring](../.github/workflows/reusable-monitor.yml) independently of assurance. When using a central kit, copy [the monitoring caller](../templates/caller-monitor.yml) to `.github/workflows/monitor.yml` in the consumer. Use the same reviewed kit repository, full commit SHA and `project` or `sources` input as the assurance caller. Commit the schedule to the consumer’s default branch.

Keep `supported/index.json` and the published `*.cdx.json` files in that consumer’s `supported/` directory. Start the index with `{}` and follow the [enrollment steps](../supported/README.md) after publication. Run monitoring manually to confirm the expected releases are enrolled. An empty index emits a warning. After the first enrollment, set the caller repository variable `KIT_REQUIRE_ENROLLED` to `true` for the supplied callers. Custom callers can set `with.require_enrolled` directly.

Monitoring reads `policy.json` from the selected project or beside the selected sources file. It runs Grype on published inventories without fetching component repositories. A nonempty run records the threshold, enrolled digests and per-file failures in `summary.json`. A maintainer must triage failures. The job does not open a public issue.

### Check the monitored count

A successful job alone does not show that a release was scanned. An empty index also succeeds when both `require_enrolled` and the VEX input are unset.

1. Count the entries in the consumer's `supported/index.json`.
2. Open the **Recheck public SBOMs enrolled in the caller** step in the run log. Find `Supported releases scanned: N`.
3. Confirm that `N` equals the number of entries. Compare the file names in the log with your support records, because the kit cannot detect a release that nobody enrolled.

The count appears only when every enrolled release passes. With a VEX file, every statement must also be current and match a finding. Otherwise the job fails without a count. Read the per-file lines and the `STOP` message in the log. If you retained evidence, check `failures` in `summary.json` and the release's `error` in `report.json`. By default an empty index prints a warning and no count. It fails with `require_enrolled` or a VEX file.

### Supply a reviewed VEX file

Monitoring can compare its findings with your recorded decisions in an [OpenVEX file](vex.md). Pin a kit revision from v0.5.0 or later. Older revisions do not declare the `vex` input.

**Check who can read the caller repository first.** Anyone with read access can see the author, the review notes and the affected packages. Git history keeps them after you delete the file. If those readers may not see the reviews, leave `KIT_VEX` unset and [compare the file on a reviewer machine](#replay-monitoring-evidence).

1. Run monitoring without a VEX file and recover the [encrypted reports](#evidence-and-approval).
2. [Review the draft](vex.md#review-a-draft) on a restricted machine.
3. Commit the approved file to the caller repository through a reviewed pull request.
4. Set the caller repository variable `KIT_VEX` to its path, such as `security/product.openvex.json`. The supplied callers pass it on. Custom callers can set `with.vex` directly.
5. Run monitoring manually and check the result.

The path must be relative to the checkout root and name a regular `.json` file. The job rejects absolute paths, `..`, control characters and symbolic links in any part of the path. From v0.5.0, the same rules apply to the selected project or sources path, its `policy.json` and `supported/index.json`, except for the `.json` suffix.

A VEX file never hides a finding or turns a failing scan into a passing one. The job also fails if the file is invalid, a statement matches no finding, or a review is stale. A review becomes stale after 90 days, or earlier if the finding's severity or suggested fix versions change.

When a complete scan confirms the last finding is gone, archive the review and unset `KIT_VEX` or remove `with.vex` from a custom caller. An empty statement list fails validation.

The run log shows the `KIT_VEX` path, the enrolled file names and the finding counts. Keep confidential names out of them.

### Test monitoring outside production support

Use a separate test repository so that a trial release never enters your production support index.

1. Build a candidate there from public, redistributable inputs with a disposable version tag.
2. Enroll its `sbom.cdx.json` in that repository's `supported/` directory only. Monitoring rejects a demo SBOM.
3. Set `KIT_REQUIRE_ENROLLED` to `true`, run monitoring manually and check the count.
4. Empty the test index to `{}`, remove the SBOM file and run again. Confirm that the job fails.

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

Local files in `out/candidate/private/` include the Syft and Grype reports, observed packages, policy decisions and a receipt. For multiple repositories, `source-map.json` records component commits and review references. For each registry-pinned model, `COMPONENT_ID.pin.json` is an exact copy of the private pin file. To bind the candidate to an independently reviewed plan, set the caller repository variable [`KIT_APPROVED_SOURCES_SHA256`](multi-repo.md#pin-a-reviewed-plan).

The hosted runner discards local reports when the job ends. To keep an encrypted copy, use a dedicated review key and the following procedure.

1. On a trusted reviewer machine, verify the encryption key fingerprint. Run `gpg --armor --export "$FINGERPRINT"` to export one public key. Keep the private key off the runner.
2. Set the caller repository variable `KIT_EVIDENCE_PUBLIC_KEY` to the entire armored public key, including the header and footer. Restrict who can change this variable and the caller workflow.
3. Run a test tag with candidates enabled or a monitoring job. Download the separate `sealed-candidate-*` or `sealed-monitor-*` artifact. Unzip it in a restricted directory.
4. Recover and inspect the archive on the reviewer machine. Check the receipt's `zip_sha256` against the distribution ZIP.

```bash
umask 077
gpg --output evidence.tar --decrypt evidence.tar.gpg
tar -tvf evidence.tar
```

For a candidate, check the file list against the expected reports. For monitoring, use the [list below](#replay-monitoring-evidence). Reject links, absolute paths and unexpected entries. Extract the reviewed archive into a new private directory. For [offline signing](provenance.md#sign-a-real-release), use `--evidence evidence` from its parent directory.

```bash
mkdir -m 700 evidence && tar --no-same-owner --no-same-permissions -xf evidence.tar -C evidence
```

Only `evidence.tar.gpg` enters the sealed artifact. The workflows also attempt to seal partial reports after a failed candidate scan or monitoring check. An absent key emits a warning when records exist. Encryption or upload failure blocks the candidate upload. Pull requests, branch pushes, manual assurance runs and tag pushes with candidates disabled do not export evidence.

[Users with repository read access can download workflow artifacts](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts). Use this option only when those users may receive ciphertext. Copy the archive to approved storage before the repository's artifact retention period expires. Encryption protects the reports in storage. Verify the publisher and the approver separately.

### Replay monitoring evidence

A complete `sealed-monitor-*` archive contains these files. A failed run can omit some of them.

| File | Contents |
| --- | --- |
| `summary.json` | Threshold, enrolled digests and per-file failures |
| `*.cdx.json.grype.json` | Native Grype report for each release |
| `*.cdx.json.grype.stderr` | Private diagnostics, only if Grype wrote to standard error |
| `*.cdx.json.review.json` | Policy result for each finding |
| `report.json` and `dashboard.html` | All findings with any matching reviews, including the VEX author and notes |
| `draft.openvex.json` | Next VEX version to review, if a finding is unreviewed or stale and any supplied file is valid |
| `reviewed.openvex.json` | The supplied VEX data with normalized formatting, if every statement is current and matches a finding |

Open `evidence/dashboard.html` in a browser on the reviewer machine. To compare the same scan with another VEX file, run a trusted kit from v0.5.0 or later. Set `EVIDENCE` to the extracted directory and `VEX` to the private file.

```bash
python3 -m releasekit --out out/replay dashboard "$EVIDENCE" --vex "$VEX"
```

The command runs offline and leaves the evidence unchanged. It shows the findings from the original scan and checks review age against the current time. Run monitoring again to find newer advisories. Keep the replay as private as the evidence. To practice with fictional data, use the [offline demo](vex.md#try-it-offline).

Keep a record of final sign-off, the source commit, tag, build inputs, CI run, release digest and observed deployment. A squash merge is compatible with this process when the tagged commit is the build source and the associated pull request is retained. A permanent development branch is optional.

## Extensions to implement deliberately

1. Add secret scanning, static analysis, separate build-tool inventory, model evaluation and data checks as required checks on pull requests.
2. Add signature or attestation checks for upstream sources. A matching commit and content hash establish the selected bytes. Publisher identity requires a separate trusted check.
3. Add a protected publishing job that verifies the exact candidate digest and human approval. Limit publication permissions to that job. Require [a verified attestation](#verify-the-signed-zip) or [private provenance](provenance.md), and document verification for users.
4. Add per-platform image reconciliation, model registry audit records and deployment rollback tests for a hosted inference service.
5. Route monitoring failures to a private incident process. Record triage decisions in the [reviewed VEX file](vex.md). The kit does not publish it. Approve and publish an advisory or VEX document separately when justified.

Review Action updates from Dependabot. Check the pinned versions and SHA-256 hashes in the [scanner installer](../tools/install-scanners.sh) and [Cosign installer](../tools/install-cosign.sh), along with schema revisions and wheel hashes. Test scanner updates with a representative image, a real package inventory and a known safe synthetic finding. Run the [live signing tests](../CONTRIBUTING.md#local-checks) before merging a Cosign update.
