# Review findings in supported releases

Use this guide to turn monitor results into an offline dashboard and to record your decisions in an [OpenVEX](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md) file. OpenVEX is a JSON format for stating whether a vulnerability affects a product.

A review records a human decision. It never hides a finding, changes a `block` result or approves a release. `scan` and `candidate` do not read the file. They still use the [reviewed exceptions](profile.md#handle-a-vulnerability) in `policy.json`.

## Try it offline

Run these commands from the kit root. Every product, advisory and review in the demo is fictional.

```bash
python3 tools/example_monitor.py out/try
python3 -m releasekit --out out/try dashboard out/try/evidence --vex out/try/review.openvex.json
```

Open `out/try/dashboard/dashboard.html` in a browser. Select a bar to filter the list. Open a finding to compare the same advisory across releases. The demo has eight current reviews and five more findings to assess. Its draft keeps the eight reviews and leaves the other notes blank.

## Create the reports

**After a scan.** `monitor` rescans the [enrolled SBOMs](../supported/README.md) and writes the reports beside its evidence in `OUT/monitor/`. It needs Grype and may update the vulnerability database over the network. Use a new `--out` for each run.

```bash
python3 -m releasekit --out out/week-01 monitor --require-enrolled --vex private/product.openvex.json
```

Omit `--vex` for the first review. Add `--project DIR` before `monitor` to use the threshold in another project's `policy.json`. Once the scans finish and `summary.json` exists, `monitor` writes the reports even if a release has blocking findings.

**From saved evidence.** `dashboard` reads one monitor directory and never changes it. It runs no scanner and uses no network. The output goes to a new `OUT/dashboard/`, which must be outside the evidence.

```bash
python3 -m releasekit --out out/replay dashboard out/week-01/monitor --vex private/product.openvex.json
```

The replay shows the findings from the day of the scan. It checks the age of each review against the current time.

| File | Contents |
| --- | --- |
| `report.json` | Every finding, its review and the state of each release |
| `dashboard.html` | The same report as one standalone page |
| `draft.openvex.json` | The next version to review. Written when a finding is unreviewed or stale and any supplied file is valid. |
| `reviewed.openvex.json` | The supplied JSON with normalized formatting. Written when all its statements are current and match a finding. Other findings can still be unreviewed. |

The page works offline in a browser with JavaScript enabled. It embeds the whole report. A filter only changes the view. For a script-free review, open `report.json`.

In report schema 1, `as_of` records when the kit assessed the reviews. Each release has a `result` of `clean`, `review` (all findings below threshold), `blocking` or `error` (incomplete). A missing scan date or database build time is `null`. An error has no usable findings. Investigate it in the private evidence before drawing any conclusion from the count.

Each finding has a scanner `decision` of `block` or `review` and a separate review `status`. A severity at or above the threshold blocks, as does an unknown severity. Status is one of the four values below, `unreviewed` if the report has no usable review, or `stale` if the decision needs another look. Repeat matches stay in the list and count individually.

## Review a draft

1. Fix incomplete releases first. A draft contains only findings from complete scans, so it omits your earlier statements about an incomplete release.
2. Copy the draft to a new file on a trusted machine. This checkout ignores the root `private/` directory. In another checkout, check its ignore rules first. If the directory already exists, confirm that only you can access it. Git ignore rules do not protect files already tracked.

	```bash
	(
	  umask 077
	  set -Ce
	  mkdir -p private
	  cat < out/week-01/monitor/draft.openvex.json > private/next.openvex.json
	)
	```

3. Find each statement with an empty `status_notes`. These statements are new or replace a stale review. For a stale review, read the old decision in the dashboard and check it again.
4. Set `status`, `status_notes` and the fields in the [status table](#choose-a-status). Set the statement's `timestamp` to the time of your decision. `date -u +%Y-%m-%dT%H:%M:%SZ` prints the current time.
5. If you cannot decide yet, keep `under_investigation` and write a note about the open question. You can also delete the statement, which leaves the finding unreviewed. If you delete the last one, omit `--vex` until you have a statement to supply.
6. Replace the `REVIEW-REQUIRED` author with the responsible person or team. Set the document `timestamp` to the current time, after your last statement edit.
7. Keep the document `@id` and `version` from the draft. Do not edit a statement's `@id`, `vulnerability` or `products`. Leave the other statements and their timestamps unchanged.
8. Check the file against the same evidence.

	```bash
	python3 -m releasekit --out out/week-01-check dashboard out/week-01/monitor --vex private/next.openvex.json
	```

9. Get the file approved through your normal review process. Archive the previous version, then use the approved file as the next `--vex` input.

The kit gives the first draft a document `@id` and version 1. Each later draft keeps the `@id` and adds 1 to the version of the file you supplied. If you change an approved file without a new draft, increase `version` and update the document `timestamp` yourself.

If all findings disappear, archive the review and omit `--vex`. When the same findings return, a fresh draft can reuse the archived document ID and start at version 1. Reassess the findings, set `version` above the last archived version and update the timestamps before approval.

## Choose a status

Every statement needs `status_notes` of 1 to 500 characters. Write the reason or a reference to your review record. Keep notes, actions and impact statements on one line. Use printable characters and ordinary spaces. Tabs, line breaks and nonbreaking spaces invalidate the entire document.

| `status` | Extra fields |
| --- | --- |
| `affected` | `action_statement` is required. Say what users should do. |
| `not_affected` | `justification` is required. `impact_statement` is optional. |
| `fixed` | None. Grype can still report the package, and the finding stays visible. |
| `under_investigation` | None |

`justification` must be one of `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary` or `inline_mitigations_already_exist`.

The example below records why the model loader cannot reach the affected code. Use the IDs and times from your own review.

```json
{
	"@id": "nih:sha-256;89d1128f5bdbd32babfeece14896f5df43c5e50c58de62948c00e0b4fa603857",
	"timestamp": "2026-12-30T10:00:00Z",
	"vulnerability": {"name": "DEMO-2026-002"},
	"products": [{
		"@id": "nih:sha-256;19895c1d996ec5e7e8b781f7b34d669f2c992b38b2f2086219cee6378482f310",
		"subcomponents": [{"@id": "pkg:pypi/demo-tensor-io@0.9.1"}]
	}],
	"status": "not_affected",
	"justification": "vulnerable_code_not_in_execute_path",
	"status_notes": "Traced the model loader with the runtime owners, REVIEW-02."
}
```

The kit accepts a strict subset of OpenVEX 0.2.0. It rejects the whole file for an unknown field, a repeated finding, a future timestamp, or a package URL without an exact version. Each statement covers one advisory and one package in one enrolled SBOM. The kit does not match advisory aliases or version ranges. The product `@id` is the SBOM's SHA-256 in the [RFC 6920 `nih` format](https://www.rfc-editor.org/rfc/rfc6920.html#section-7).

### How matching works

Use the generated draft. The kit checks the `@context` (`https://openvex.dev/ns/v0.2.0`), a document `@id` of the form `urn:uuid:…`, a named author, a positive integer version, a timestamp and a nonempty list of statements. Use RFC 3339 timestamps with an explicit offset or `Z`. No statement can postdate the document.

The exact SBOM digest, advisory ID and versioned package URL select the finding. The statement `@id` identifies the observations for that selection. The [implementation](../releasekit/vex.py) hashes the three identifiers plus the sorted, distinct pairs of severity and suggested fix versions. Reordered or repeated hits do not invalidate a review. Changing a severity or the set of fix versions does. The kit checks expiry from the **statement** timestamp, even if the document was edited more recently.

The observation ID does not authenticate the author's decision. Archive the original approved file. If you use a detached signature or digest, verify it against the original bytes. The kit reformats JSON when writing its review copy.

## Resolve problems

| Dashboard result | Meaning | Next step |
| --- | --- | --- |
| Stale | The review is 90 days old, or the finding's severity or suggested fix versions changed. | Review the statement again in the new draft. |
| Unmatched | No finding in a complete scan has the same SBOM, advisory and package. | Check for an incomplete or unenrolled release first. If the finding is gone, use the next draft or delete the statement and increase `version`. If no statements remain, archive the file and run without `--vex`. |
| Rejected | The file is invalid. No review was applied and no draft was written. | Correct the field named in the error. |
| Incomplete | The release has no usable scan evidence. Its findings are unknown. | Check the release's `error` in `report.json` and any scan failure in `summary.json`. Fix the cause and run `monitor` again. |

Both commands exit with 0 on success, 1 when they stop with a reason and 2 for invalid command-line arguments.

| Condition | `monitor` | `dashboard` |
| --- | --- | --- |
| Blocking findings, even with a current review | 1 | 0 |
| Incomplete release, or a rejected, stale or unmatched review | 1 | 1 |
| Unreviewed findings only, below the threshold | 0 | 0 |

These conditions still produce `report.json` and `dashboard.html`. An unusable `summary.json` or an existing output directory stops the command without a dashboard. An empty support index produces no reports. It fails with `--require-enrolled` or `--vex`.

## Protect the files

- Use evidence only from a source you trust. The kit checks that the files are consistent. It does not authenticate the evidence, the VEX file or its author.
- Keep evidence, reports, drafts and reviews private. Do not upload the raw evidence. The kit does not publish a VEX file. Approve and publish one separately.
- Do not pass the file to Grype with `--vex`. Grype can then remove findings from its results.
