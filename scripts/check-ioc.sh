#!/usr/bin/env bash
# Scans the repo and its refs for indicators published by Aikido for the
# December 2026 HashiCorp CI compromise. Exits 1 on any hit.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
hits=0

echo "== Branch names =="
if git branch -a --format='%(refname:short)' | grep -E '(^|/)(probe-[0-9]{4}-|ci/preview-env-|ci/envprobe-|ci/awsex-)'; then hits=1; fi

echo "== Suspicious files =="
if git ls-files | grep -E '(^|/)(zz-probe-.*\.yml|zz-6223-check\.yml|zz-.*-6726\.yml|zz_probe_[0-9]+_test\.go|ci-exfil-[0-9]+\.yml)$'; then hits=1; fi

echo "== Network indicators in tracked files =="
if git grep -nE '32\.197\.127\.15|82\.47\.0\.124|\.lhr\.life|webhook\.site/(b003ebe2|88fb5a7f|c77b265c|2468c25b)' -- . ':!scripts/check-ioc.sh' ':!docs' ':!README.md'; then hits=1; fi

if [ "$hits" -ne 0 ]; then echo "IOC match found"; exit 1; fi
echo "No indicators found"
