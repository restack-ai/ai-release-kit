#!/usr/bin/env bash
# For a $/ action, GitHub downloads the whole repository at the commit of the running workflow.
set -euo pipefail
[[ -n "${KIT_REPO:-}" && "${KIT_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || {
    echo 'The reusable workflow needs GitHub.com job workflow identity.' >&2
    exit 1
}
root=$(cd -P -- "${GITHUB_ACTION_PATH:?}/../../.." && pwd)
for part in .github/workflows examples/linear releasekit templates tests tools; do
    [[ -d "$root/$part" ]] || {
        echo "The downloaded kit has no $part directory." >&2
        exit 1
    }
done
mkdir -- "${GITHUB_WORKSPACE:?}/kit"
cp -R -- "$root/." "$GITHUB_WORKSPACE/kit"
echo "Staged $KIT_REPO at $KIT_SHA"
