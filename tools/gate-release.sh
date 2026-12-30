#!/usr/bin/env bash
set -euo pipefail
export KIT_SYFT="$RUNNER_TEMP/scanners/syft" KIT_GRYPE="$RUNNER_TEMP/scanners/grype"
candidate=false
if [[ "$GITHUB_EVENT_NAME" == push && "$GITHUB_REF" == refs/tags/v* ]]; then
    if [[ "$KIT_CANDIDATE_ON_TAG" == true ]]; then
        candidate=true
    else
        echo '::notice::Product candidates are disabled for this v* tag. Only the checks and scan run.'
    fi
fi
echo "candidate=$candidate" >> "$GITHUB_OUTPUT"
if [[ "$candidate" == true ]]; then
    python -P -m releasekit --out "$RUNNER_TEMP/result" candidate
    python -P -m releasekit verify "$RUNNER_TEMP/result/candidate/bundle/"*.zip
else
    python -P -m releasekit --out "$RUNNER_TEMP/result" scan
fi
