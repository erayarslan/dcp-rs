#!/usr/bin/env bash
set -euo pipefail

CB_IMAGE="${CB_IMAGE:-couchbase/server:8.0.4}"
CB_CONTAINER="${CB_CONTAINER:-dcp-rs-couchbase}"
CB_USERNAME="${CB_USERNAME:-user}"
CB_PASSWORD="${CB_PASSWORD:-123456}"
CB_BUCKET="${CB_BUCKET:-dcp-test}"
CB_KV_PORT="${CB_KV_PORT:-11210}"
CB_REST_PORT="${CB_REST_PORT:-8091}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DATASET="${REPO_ROOT}/dcp/tests/data/travel-sample.zip"

docker rm -f "${CB_CONTAINER}" >/dev/null 2>&1 || true

echo "Starting ${CB_IMAGE} (${CB_CONTAINER}) on 127.0.0.1:${CB_KV_PORT}..."
docker run -d \
  --name "${CB_CONTAINER}" \
  -p "127.0.0.1:${CB_REST_PORT}:8091" \
  -p "127.0.0.1:${CB_KV_PORT}:11210" \
  -v "${DATASET}:/tmp/travel-sample.zip:ro" \
  "${CB_IMAGE}" >/dev/null

echo "Waiting for Couchbase REST API..."
for _ in $(seq 1 90); do
  if curl -sf "http://127.0.0.1:${CB_REST_PORT}/pools" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "Initializing Couchbase cluster..."
for _ in $(seq 1 30); do
  if docker exec "${CB_CONTAINER}" /opt/couchbase/bin/couchbase-cli cluster-init \
    -c 127.0.0.1:8091 \
    --cluster-username "${CB_USERNAME}" \
    --cluster-password "${CB_PASSWORD}" \
    --services data \
    --cluster-ramsize 1024 >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "Creating bucket ${CB_BUCKET}..."
docker exec "${CB_CONTAINER}" /opt/couchbase/bin/couchbase-cli bucket-create \
  -c 127.0.0.1:8091 \
  --username "${CB_USERNAME}" \
  --password "${CB_PASSWORD}" \
  --bucket "${CB_BUCKET}" \
  --bucket-type couchbase \
  --bucket-ramsize 512 \
  --bucket-replica 1 \
  --bucket-eviction-policy fullEviction \
  --wait >/dev/null

echo "Importing travel-sample dataset (31,591 documents)..."
docker exec "${CB_CONTAINER}" /opt/couchbase/bin/cbimport json \
  -c 127.0.0.1:8091 \
  --username "${CB_USERNAME}" \
  --password "${CB_PASSWORD}" \
  --bucket "${CB_BUCKET}" \
  --dataset file:///tmp/travel-sample.zip \
  --format sample >/dev/null

echo "Waiting for item count and bucket health to settle..."
READY_STREAK=0
for _ in $(seq 1 60); do
  BODY=$(curl -sf -u "${CB_USERNAME}:${CB_PASSWORD}" \
    "http://127.0.0.1:${CB_REST_PORT}/pools/default/buckets/${CB_BUCKET}" || true)
  COUNT=$(printf '%s' "${BODY}" | sed -n 's/.*"itemCount":\([0-9]*\).*/\1/p')
  HEALTHY=$(printf '%s' "${BODY}" | grep -c '"status":"healthy"' || true)
  if [ "${COUNT:-0}" -ge 31591 ] && [ "${HEALTHY:-0}" -ge 1 ]; then
    READY_STREAK=$((READY_STREAK + 1))
    if [ "${READY_STREAK}" -ge 2 ]; then
      echo "Couchbase ${CB_IMAGE} ready: ${COUNT} docs in bucket ${CB_BUCKET} (127.0.0.1:${CB_KV_PORT})"
      exit 0
    fi
  else
    READY_STREAK=0
  fi
  sleep 1
done

echo "Timed out waiting for 31591 docs in ${CB_BUCKET}" >&2
exit 1
