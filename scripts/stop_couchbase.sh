#!/usr/bin/env bash
set -euo pipefail

CB_CONTAINER="${CB_CONTAINER:-dcp-rs-couchbase}"
docker rm -f "${CB_CONTAINER}" >/dev/null 2>&1 || true
echo "Stopped and removed ${CB_CONTAINER}"
