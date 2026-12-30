#!/usr/bin/env bash
set -euo pipefail
umask 077
evidence=${1:?expected a private evidence directory}
[[ -d "$evidence" ]] || exit 0
if [[ -z "${KIT_EVIDENCE_PUBLIC_KEY:-}" ]]; then
    echo '::warning::Private evidence expires with this job. Set KIT_EVIDENCE_PUBLIC_KEY to retain an encrypted copy.'
    exit 0
fi
if [[ "$KIT_EVIDENCE_PUBLIC_KEY" != '-----BEGIN PGP PUBLIC KEY BLOCK-----'* ]]; then
    echo 'Expected an ASCII-armored OpenPGP public key.' >&2
    exit 1
fi

work=$(mktemp -d "${RUNNER_TEMP:?}/seal.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
printf '%s\n' "$KIT_EVIDENCE_PUBLIC_KEY" > "$work/recipient.asc"
tar -cf - -C "$evidence" . |
    gpg --no-options --batch --no-autostart --homedir "$work" --quiet \
        --recipient-file "$work/recipient.asc" --encrypt --output "$work/evidence.tar.gpg"
mv -- "$work/evidence.tar.gpg" "$RUNNER_TEMP/evidence.tar.gpg"
echo 'sealed=true' >> "${GITHUB_OUTPUT:?}"
