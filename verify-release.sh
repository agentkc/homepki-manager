#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
printf '\n=== SOURCE-ONLY SECRET SCAN ===\n'
if command -v gitleaks >/dev/null; then
    if gitleaks dir --help >/dev/null 2>&1; then
        gitleaks dir --redact --no-banner .
    else
        gitleaks detect --no-git --source . --redact --no-banner
    fi
else
    echo 'PUBLICATION HOLD: gitleaks unavailable; dedicated scan still required.'
fi
printf '\n=== SDK PROVENANCE ===\n'
upstream="$HOME/homelab-projects/homepki-manager/upstream-zoraxy"
revision=fd8eb763b943bb1dbedff39c0ef82cdef5e57aa6
if git -C "$upstream" cat-file -e "$revision^{commit}" 2>/dev/null; then
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    git -C "$upstream" archive "$revision" src/mod/plugins/zoraxy_plugin | tar -xf - -C "$tmp"
    diff -qr "$tmp/src/mod/plugins/zoraxy_plugin" mod/zoraxy_plugin
    echo 'Vendored SDK matches the pinned revision.'
    git -C "$upstream" ls-tree -r --name-only "$revision" | grep -Ei '(^|/)(license|copying|notice)(\.[^/]+)?$' | head -80 || true
    for name in LICENSE LICENSE.md LICENSE.txt COPYING; do
        if git -C "$upstream" cat-file -e "$revision:$name" 2>/dev/null; then
            echo "Upstream $name (first 12 lines):"
            git -C "$upstream" show "$revision:$name" | sed -n '1,12p'
        fi
    done
else
    echo 'PUBLICATION HOLD: pinned upstream checkout unavailable.'
fi
bash build.sh
printf '\nBUILD VERIFIED; PUBLICATION HOLD REMAINS UNTIL LICENSE AND LAB REVIEW.\n'
