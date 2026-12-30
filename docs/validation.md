# Validation for 0.5.0

Run `python3 -m unittest discover -s tests -v` in a clean extraction. Check the output for skipped tests and see [local requirements](../CONTRIBUTING.md#local-checks). The reusable assurance workflow runs this suite from the staged kit on each invocation.

| Test | What it covers |
| --- | --- |
| [Kit staging](../tests/test_stage_kit.py) | Copies the kit without a Git checkout. Refuses a missing workflow identity or an occupied destination. |
| [Tag routing](../tests/test_gate.py) | Runs the shipped [gate](../tools/gate-release.sh) and CLI against a temporary Git repository with two tags on the same commit. Checks the caller settings, failure path and public upload paths. |
| [Artifact handoff](../tests/test_handoff.py) | Runs both ID checks. Empty, malformed and non-ASCII IDs must leave the output empty. |
| [Monitoring](../tests/test_adoption.py) | Counts successful rechecks. An empty index or a failing scan cannot produce a successful count. |
| [Monitor CLI](../tests/test_monitor_cli.py) and [workflow](../tests/test_monitor_workflow.py) | Check the exit status, evidence retention, input locations and optional VEX path. |
| [Evidence replay](../tests/test_triage.py) and [OpenVEX](../tests/test_vex.py) | Reconcile scanner rows, exercise all four review statuses and reject inconsistent evidence. Check the exact 90-day boundary and changes to severity and suggested fixes. |
| [Dashboard](../tests/test_dashboard.py) and [example](../tests/test_example_monitor.py) | Check data escaping, the page's content security policy and the built-in fictional records. |
| [Registry HTTP](../tests/test_registry_http.py) and [resolution](../tests/test_registries.py) | Check redirects, token handling, sizes, exact source identities and truncated transfers with local fixtures. |
| [Pin rules](../tests/test_pins.py) and [model store](../tests/test_registry.py) | Check the private record, license claim, content hashes, safe replacement and cache reuse. |
| [Registry CLI](../tests/test_model_commands.py) and [release](../tests/test_pinned_release.py) | Restore files in both layouts and replay reviews without registry access. Exercise the Git checkout, failed scans and signing. |
| [Workflow model inputs](../tests/test_registry_workflow.py) | Check input forwarding and run the caller path checks against regular and linked directories. |
| [Private provenance](../tests/test_provenance.py) | Compares the signed claims with the tagged product checkout and checks each private input before signing. Exercises both product layouts. |
| [Cosign](../tests/test_cosign.py) | Checks the bundle format, key handling and subject. The live tests exercise real signatures with temporary keys and a 129 MiB input. |
| [GitHub attestations](../tests/test_attested.py) | Checks the signing job's input validation and permissions, plus the binding between the uploaded files and receipt. |

The offline suite uses scanner fixtures. It checks selected workflow settings as text. Use the [hosted trial](#first-github-hosted-trial) to verify GitHub expression evaluation, private kit sharing and the artifact ID returned by the service. Use a separate test repository and keep trial SBOMs out of your production support index.

`actionlint` 1.7.12 flags the [`$/` action syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepsuses) and the [job workflow identity fields](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context). In the assurance and monitoring jobs, check that the hosted log records the expected kit repository and full commit SHA.

## Vulnerability review checks

1. Run the [offline demo](vex.md#try-it-offline) in a new folder. The page should show 13 findings across five releases. Check that the seven blocking findings remain visible even when a reviewer reported `fixed` or `not_affected`.
2. Open the page offline. Select a chart segment, expand a finding with the keyboard and compare its advisory across releases. Reset the filters. At a phone width, check the finding details, notes and full package URLs.
3. Replay the original evidence using the unedited draft as `--vex`. Expect a rejected document, a nonzero exit and a report with no applied reviews. Verify a copy with an expired statement and confirm the affected review is marked stale. Keep the original file unchanged.
4. In a separate test checkout, enroll known SBOMs and use the pinned Grype. Check a passing release, a blocking release and an incorrect digest. Compare the raw matches, per-file reviews and dashboard entries. The failed scan should have unknown coverage and leave its siblings visible.
5. Repeat with a reviewed VEX file. Check that the review changes no per-file decisions. A blocking monitor run still fails. A complete offline replay can succeed with historical blocking findings. A stale or unmatched statement fails both commands.
6. If the caller retains [sealed reports](github.md#replay-monitoring-evidence), recover both a passing and a failing run. Check the encrypted artifact digest, decrypt on a trusted machine and replay the same evidence. Review times are evaluated again. Keep the HTML and JSON private.

### Monitoring trial for 0.5.0

We tested the code at `8788690` in a private GitHub repository. A temporary commit added three test callers, one synthetic SBOM, test policies and reviews. Each caller passed the review path directly to `with.vex`. We supplied a disposable public encryption key directly to the sealing step. The trial used the same repository for the caller and the kit.

Grype 0.124.0 reported five matches. With a Critical threshold the reviewed scan passed. Lowering the threshold to High blocked one finding despite a `not_affected` review. Supplying a duplicate statement at the Critical threshold also failed the job. Each run uploaded one encrypted archive. We verified its digest, decrypted it and reproduced the HTML byte for byte from the stored report. Offline replay produced the same JSON apart from the assessment time.

## Registry checks

1. Run the [local MLflow example](registry.md#try-it-with-a-local-mlflow-server). Check the reviewed weight SHA-256 against the store and the ZIP. Move the alias to another version, copy just `pins/` to a new store, then run `fetch-models` against the original project. Expect the original version. Overwriting the original artifact must stop recovery into an empty store.
2. Repeat with a [Hub model](registry.md#pin-from-hugging-face) that you may download. Check the full commit and digest. A wrong independent digest must leave the manifest unchanged. Keep transfer tests separate from product releases.
3. Disconnect the registry. With a complete store, run `check`, `demo` and `verify --demo` in both layouts. The same descriptors, pins and bytes must give the same ZIP. Change the stored weights when there is no payload copy. Both layouts must refuse them. The single-project `lock` command must refuse them too.
4. Build a tagged candidate with current scanners. Inspect the public SBOM, the ZIP members and the separate private evidence. The archive must contain the weights. Only the private evidence should contain the pin file. Repeat the [signing checks](#signing-checks) with a missing or altered pin. Signing must stop.
5. In a private test caller, [stage a synthetic model store](github.md#supply-registry-pinned-models). Verify the tag handoff, public files and decrypted pin. Keep production models and credentials out of this test.

We exercised the CLI with a public Hub model and disposable MLflow 3.0.0 and 3.19.0 servers. The older server used chunked transfer without a length header. The kit recovered the size from its artifact listing. The trials covered run artifacts and logged models. They did not test private Hub access or direct cloud object stores.

In a separate test, we put MLflow 3.19.0 behind a local HTTPS gateway. When we pointed `fetch-models --auth` at a second gateway, the client stopped before making a connection.

A temporary tag in the private kit repository exercised a caller based on `d80a35d`. The test supplied the example weights only through `model_pins` and embedded a disposable encryption recipient in the test workflow. We matched the downloaded ZIP to the handoff, checked the weights and SBOM, and compared the decrypted pin with the caller’s original file. We signed the candidate locally with a disposable key. Verification used the tagged checkout, the public key, the signature bundle and a store containing only the weights. This test used one repository.

## Signing checks

1. Run the [live signing tests](../CONTRIBUTING.md#local-checks) with Cosign v3.1.7. The kit's read-only `cosign-tests` job rejects a skipped or empty signing suite. Product workflows run the default offline suite.
2. Follow the [three-repository rehearsal](provenance.md#rehearse-signing-with-three-repositories) with real scanners. Verify again with a different public key, repository or builder. Each change must fail.
3. For a private GitHub trial, configure [encrypted evidence](github.md#evidence-and-approval) and push a matching test tag through the standard caller. Compare the downloaded ZIP with the receipt and compare the recorded kit SHA, run ID and attempt with the workflow run. Sign on a separate machine, then verify without the private directory.
4. For native signing, check the [plan and public log](github.md#check-the-plan-and-what-becomes-public) first. On a supported repository, verify a matching candidate with the [GitHub CLI](github.md#verify-the-signed-zip) and require both IDs. A scan-only run must return neither ID. A failed signing job must block publication even if an artifact is downloadable.

The local tests cannot establish GitHub's OIDC identity or issuance of a GitHub attestation. Record those results separately from local signatures and workflow simulations.

### Hosted signing trials for 0.3.0

We tested private calls between two repositories at kit commits `82fbf24` and `d593db4`. The second trial used the repository-neutral identifiers in the [build specification](provenance.md#candidate-v1). In each trial, the product workflow staged the pinned kit and ran the default suite. It skipped the nine tests that required Cosign. The kit pull request ran those tests in its own `cosign-tests` job.

Both product runs returned a candidate and sealed evidence. We signed each downloaded candidate offline with a disposable key and verified it against the product and kit commits.

In both trials a manual call through the attested workflow ran both assurance jobs and skipped signing. Native OIDC signing and GitHub attestation issuance remain unverified on a supported plan.

## Historical results for 0.2.1

These measurements were taken before v0.2.1 was published. Later hosted results and checks for the current tag behavior are [listed separately](#tag-behavior-regression).

The Linux runs used Python 3.11.13, 3.12.13 and 3.13.15 with Git 2.43.0. Run `python3 -m unittest discover -s tests -v` in a clean extraction. The offline tests use temporary Git repositories, synthetic scanner reports and a disposable OpenPGP key. The [three-repository example](../examples/multi-repo/README.md) exercises the public package and private source map.

| Check | Observed result |
| --- | --- |
| Unit and local integration suite | 62 tests passed on each interpreter without skips |
| Mixed Python and npm fixture | 0.2.0 accepted an incomplete candidate when the parent selected Python only. 0.2.1 found all three packages in both environments and stopped both incomplete candidates. |
| Reviewed plan pin | A changed review reference failed against the previously approved digest. A matching digest produced a receipt with `sources_pin_verified` set to `true`. |
| Evidence | Decrypted the sealed reports and matched the receipt to the candidate ZIP. An invalid key stopped the upload. |
| Same release represented by one and three repositories | Identical ZIP bytes and public SBOM in the same environment |
| Newer source HEAD and uncommitted changes | Only the pinned Git blobs entered the ZIP |
| Wrong version or origin, changed files, linked files, LFS pointers, changed product plan | Packaging stopped |
| Local callers using single and multiple repositories, PR and tag | Four cases passed. Only tags produced candidates. |
| Weekly scan with empty, enrolled and tampered support data for both project layouts | Six cases behaved as expected. A changed digest stopped the affected scan and left a failure record. |
| Workflow documents | Parsed with the GitHub workflow schema, checked Action input names and Bash syntax |
| Generated documents | Demo and candidate SBOMs passed the pinned CycloneDX 1.6 JSON schema |

We ran the ten workflow shell cases with scanner fixtures and again with Syft 1.58.0 and Grype 0.124.0. The live runs used a valid database built on 2026-12-30 at 06:20 UTC. Local Git objects replaced the fictional component remotes. The sample contains one synthetic Python package. The results cannot establish that a product has no vulnerabilities.

We also ran eight local `act` cases covering a PR, tag, empty index, required enrollment, enrolled SBOM, changed digest, missing key and invalid key. The emulator used local checkouts, Python setup, workflow identity and an artifact test server. The pinned upload action sent the public files and encrypted reports separately to that server. GitHub-hosted runners, repository controls and hosted retention were untested at that point.

## Repeat the scanner check

Use a new output directory on each run. These commands require Linux x86_64 and network access.

```bash
mkdir -p out
bash tools/install-scanners.sh "$PWD/out/scanners"
export PATH="$PWD/out/scanners:$PATH"
python3 tools/check_scanner_coverage.py
python3 -m releasekit scan
```

Compare the detected packages with the original release inputs. A previously published SBOM may omit packages that the earlier scanner configuration missed.

## Tag behavior regression

The first GitHub-hosted push to `main`, at commit `0ce8945`, passed 62 tests, CycloneDX 1.6 validation, and live Syft and Grype scans. The caller and kit were in the same private repository. Monitoring warned about an empty index and scanned no supported SBOM. The `v0.2.0` and `v0.2.1` tag runs failed because the bundled example required `v1.0.0`.

These runs predate `candidate_on_tag`. They did not cover calls from another repository, access controls, or hosted artifact retention. Repeat the cases below in a test repository after changing a caller or the reusable workflow. Use a kit revision that [supports the input](github.md#choose-a-caller) and disposable `v*` tags.

| Case | Setup | Expected result |
| --- | --- | --- |
| Kit tag | Local caller with `KIT_PROJECT` and `KIT_SOURCES` unset. Push a tag that differs from the example version. | Checks and scan pass. No artifacts. |
| Matching product tag | Set one variable to a test product. Push its exact version tag. | Candidate passes verification and uploads. `artifact_id` is set. |
| Mismatched product tag | Keep that variable. Push a different version tag. | Scan job fails at the candidate step. No candidate artifact. |
| Consumer default | Separate caller repository with `candidate_on_tag` omitted. Push matching and mismatched tags. | Same results as the two product tag cases. |
| Consumer opt-out | Set `candidate_on_tag: false` in that caller. Push a `v*` tag. | Checks and scan pass. No artifacts and an empty `artifact_id`. |
| Ordinary runs | Open a pull request, push to `main` and start a manual run, with candidates enabled. | Checks and scan run. No artifacts and an empty `artifact_id`. |

Use the [template handoff](github.md#hand-off-a-candidate) to compare the verified ID with the candidate artifact ID from the same run. The artifact must contain exactly the ZIP, its checksum and `sbom.cdx.json`. In every case without a candidate the handoff must be skipped. Record the kit commit, caller repository, event and result for each case.

## First GitHub-hosted trial

Use this trial for each new consumer repository.

1. Use public, redistributable inputs in a test repository. Enable the workflow with read-only permissions and a reviewed kit commit.
2. Open a test pull request. Confirm the scanner versions and effective policy. Compare detected packages and licenses against a known build. Verify that no candidate is uploaded for the PR.
3. Intentionally change a file in a test branch without updating its digest. Confirm that the gate stops. Revert the test change.
4. Select a clean reviewed commit with a matching test version tag. Verify the resulting ZIP, compare all public files, inspect the private records in a controlled run, and record the decision.
5. Enroll the test SBOM and trigger monitoring manually. Confirm who receives a failed-run notification. Verify [encrypted evidence recovery](github.md#evidence-and-approval) before relying on hosted retention.
