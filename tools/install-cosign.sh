#!/usr/bin/env bash
set -euo pipefail
if [[ "$(uname -s)-$(uname -m)" != Linux-x86_64 || $# != 1 ]]; then
    echo 'Usage on Linux x86_64: bash tools/install-cosign.sh NEW_DIR' >&2
    exit 2
fi
dest=$1
mkdir -- "$dest"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

curl --fail --silent --show-error --location --retry 3 --max-time 240 \
    --proto '=https' --proto-redir '=https' \
    https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64 \
    --output "$tmp/cosign"
echo "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe  $tmp/cosign" |
    sha256sum --check --strict -
install -m 0755 -- "$tmp/cosign" "$dest/cosign"
