#!/usr/bin/env bash
# Waits until an HTTP server answers at URL (any status counts: an x402 or
# MPP resource answers 402 before payment), failing after TIMEOUT seconds.
#
# Usage: scripts/wait_for_http.sh URL [TIMEOUT_SECONDS]
set -euo pipefail

url="${1:?usage: wait_for_http.sh URL [TIMEOUT_SECONDS]}"
timeout="${2:-60}"

for _ in $(seq 1 "$timeout"); do
  if curl --silent --output /dev/null --max-time 2 "$url"; then
    exit 0
  fi
  sleep 1
done
echo "::error::nothing answered at $url within ${timeout}s"
exit 1
