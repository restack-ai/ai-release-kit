# Supported public releases

The initial index is empty. Until you enroll a release, the weekly job warns that it scanned no releases. After the first enrollment, set the caller repository variable `KIT_REQUIRE_ENROLLED` to `true` to fail on an empty index. A custom monitoring caller can pass `require_enrolled: true`. Keep an independent record of the support window and the security contact. Do not enroll private SBOMs in a public repository.

After publishing a reviewed candidate, copy its exact public SBOM here under a unique filename and add its SHA-256 to `index.json`. The following example runs at the repository root in a separate PR. Change the destination filename for each release.

```bash
python3 - <<'PY'
from pathlib import Path
import hashlib, json

folder = Path("supported")
target = folder / "scalar-predictor-v1.0.0.cdx.json"
index = folder / "index.json"
items = json.loads(index.read_text())
data = Path("out/candidate/bundle/sbom.cdx.json").read_bytes()
if target.exists() or target.name in items:
    raise SystemExit("release already enrolled")
target.write_bytes(data)
items[target.name] = hashlib.sha256(data).hexdigest()
index.write_text(json.dumps(items, indent=2, sort_keys=True) + "\n")
PY
python3 -m releasekit monitor --require-enrolled
```

After a successful recheck, compare `Supported releases scanned: N` with the number of entries in the index and your support records. The count appears only for a nonempty index when every scan passes. If you supply a VEX file, all its statements must also be current and match a finding. Keep [test candidates](../docs/github.md#test-monitoring-outside-production-support) in a separate test repository.

Review the digest against the publication record. The current severity threshold applies. Prior exceptions do not carry over. Inspect `out/monitor/summary.json` for the enrolled digests and per-file failures. Open `out/monitor/dashboard.html` to see every finding, then [review the VEX draft](../docs/vex.md#review-a-draft) if there is one. Use a new `--out` for each later run. Keep the reports private. For hosted jobs, configure [encrypted evidence export](../docs/github.md#evidence-and-approval). Rechecking published package identifiers can miss matches available from native scanner metadata. Rescan the original binaries and retained native reports for high-risk investigations.

At end of support, record the decision and remove both the file and the corresponding index entry in a reviewed change. If you use a VEX file, delete that release's statements, increase `version` and update the document `timestamp` in the same change. Leftover statements match no finding and fail the next run. If no statements remain, stop supplying the file and unset `KIT_VEX`. Retain historical evidence according to your policy.
