# Validation for 0.2.0

The offline release check used Python 3.12 and 3.13 and Git 2.56 on Linux. Run `python3 -m unittest discover -s tests -v` in a clean extraction. The tests create disposable Git repositories and use synthetic scanner data. For a hands-on check, follow the [three-repository example](../examples/multi-repo/README.md).

| Check | Observed result |
| --- | --- |
| Unit and local integration suite | 52 tests passed on each interpreter |
| Same release represented by one and three repositories | Identical ZIP bytes and public SBOM in the same environment |
| Newer source HEAD and uncommitted changes | Only the pinned Git blobs entered the ZIP |
| Wrong version or origin, changed files, linked files, LFS pointers, changed product plan | Packaging stopped |
| External caller using single and multiple repositories, PR and tag | Four simulated cases passed. Only tags produced candidates |
| Weekly scan with empty, enrolled and tampered support data for both project layouts | Six simulated cases behaved as expected. A changed digest stopped the affected scan |
| Workflow documents | Parsed with the GitHub workflow schema, checked Action input names and Bash syntax |
| Generated documents | Demo and simulated candidate SBOMs passed the pinned CycloneDX 1.6 JSON schema |

The simulations used separate local checkouts, fixture scanner executables and local schema copies. They exercised the workflow shell steps and CLI. They did not start hosted runners, contact source repositories, download release binaries, refresh a vulnerability database or publish a release. None of the tests establishes that an artifact has no vulnerabilities.

## First live trial

1. Use public, redistributable inputs in a test repository. Enable the workflow with read-only permissions and a reviewed kit commit.
2. Open a test pull request. Confirm the scanner versions and effective policy. Compare detected packages and licenses against a known build. Verify that no candidate is uploaded for the PR.
3. Intentionally change a file in a test branch without updating its digest. Confirm that the gate stops. Revert the test change.
4. Select a clean reviewed commit with a matching test version tag. Verify the resulting ZIP, compare all public files, inspect the private records in a controlled run, and record the decision.
5. Enroll the test SBOM and trigger monitoring manually. Confirm who receives a failed-run notification. Check the private evidence retention path before relying on it.
