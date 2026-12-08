#!/usr/bin/env bash
# Build a filesystem mirror of providers from a committed, reviewed lock file.
# Review the diff and compare the version with HashiCorp's announcement before uploading.
# Usage: scripts/mirror-providers.sh path/to/terraform-config [linux_amd64 ...]
set -euo pipefail
cfg="${1:?terraform config dir}"; shift || true
platforms=("${@:-linux_amd64}")
args=(); for p in "${platforms[@]}"; do args+=("-platform=$p"); done
rm -rf mirror && mkdir mirror
( cd "$cfg" && terraform init -backend=false -lockfile=readonly >/dev/null )
( cd "$cfg" && terraform providers mirror "${args[@]}" "$OLDPWD/mirror" )
echo "Mirror written to ./mirror. CI uploads it to s3://<bucket>/providers/"
