#!/usr/bin/env bash
# Install reviewed Linux x86_64 archives into a fresh directory without root.
set -euo pipefail
if [[ "$(uname -s)-$(uname -m)" != Linux-x86_64 || $# -lt 1 || $# -gt 2 ]]; then
    echo 'Usage on Linux x86_64: bash tools/install-scanners.sh NEW_DIR [grype]' >&2
    exit 2
fi
[[ $# == 1 || "$2" == grype ]] || exit 2
dest=$1
mkdir -- "$dest"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

install_scanner() {
    local name="$1" version="$2" expected="$3"
    local archive="${name}_${version}_linux_amd64.tar.gz"
    curl --fail --silent --show-error --location --retry 3 --max-time 240 \
        --proto '=https' --proto-redir '=https' \
        "https://github.com/anchore/$name/releases/download/v$version/$archive" \
        --output "$tmp/$archive"
    printf '%s  %s\n' "$expected" "$tmp/$archive" | sha256sum --check --strict -
    tar -xOzf "$tmp/$archive" -- "$name" > "$dest/$name"
    chmod 0755 "$dest/$name"
}

# https://github.com/anchore/homebrew-grype/blob/aafc60704171c9f1c02bed6c52d76fced8aa7f81/Casks/grype.rb
install_scanner grype 0.124.0 eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
if [[ $# == 1 ]]; then
    # https://github.com/anchore/homebrew-syft/blob/fbeb093f7198b7b1c05e3780e78295bf7a8aa8a3/syft.rb
    install_scanner syft 1.58.0 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
fi
