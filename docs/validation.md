# Validation for 0.2.1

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

We also ran eight local `act` cases covering a PR, tag, empty index, required enrollment, enrolled SBOM, changed digest, missing key and invalid key. The emulator used local checkouts, Python setup, workflow identity and an artifact test server. The pinned upload action sent the public files and encrypted reports separately to that server. GitHub-hosted runners, repository controls and hosted retention remain untested.

`actionlint` 1.7.12 reports the two `job.workflow_*` properties as unknown. GitHub.com documents both in its [reusable workflow example](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context). Keep the identity check enabled for hosted runs.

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

## First GitHub-hosted trial

1. Use public, redistributable inputs in a test repository. Enable the workflow with read-only permissions and a reviewed kit commit.
2. Open a test pull request. Confirm the scanner versions and effective policy. Compare detected packages and licenses against a known build. Verify that no candidate is uploaded for the PR.
3. Intentionally change a file in a test branch without updating its digest. Confirm that the gate stops. Revert the test change.
4. Select a clean reviewed commit with a matching test version tag. Verify the resulting ZIP, compare all public files, inspect the private records in a controlled run, and record the decision.
5. Enroll the test SBOM and trigger monitoring manually. Confirm who receives a failed-run notification. Verify [encrypted evidence recovery](github.md#evidence-and-approval) before relying on hosted retention.
