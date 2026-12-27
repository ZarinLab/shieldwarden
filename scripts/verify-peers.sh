#!/usr/bin/env bash
set -euo pipefail
for role in merger storage; do
    case "$role" in
        merger) repo=smartsync ;;
        storage) repo=smartsync-shared-files ;;
    esac
    ref=$(jq -er --arg key "$role" '.[$key]' chart/waf-hop/charts/platform/files.json)
    [[ "$ref" == "ghcr.io/zarinlab/$repo@"* && "${ref#*@}" =~ ^sha256:[a-f0-9]{64}$ ]]
    cosign verify --certificate-identity "https://github.com/ZarinLab/$repo/.github/workflows/main.yml@refs/heads/main" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com "$ref" >/dev/null
done
