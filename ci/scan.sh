#!/usr/bin/env bash
# Scan the saved image from this build. Preserve the scanner's exit status.
set -euo pipefail
image=${1:-candidate.tar}
if [[ ! -s "$image" || ! -f "$image" ]]; then
  printf 'HOLD: missing or empty image archive %s\n' "$image" >&2
  exit 2
fi
exec trivy image --input "$image" \
  --scanners vuln --severity MEDIUM,HIGH,CRITICAL \
  --exit-code 10 --timeout 5m --no-progress
