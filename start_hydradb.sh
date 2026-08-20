#!/usr/bin/env bash
set -e

DATA=/root/hydradb-data
mkdir -p "$DATA/store" "$DATA/cache"
printf '%s\n' 'local-development-token-32-bytes' > "$DATA/auth-token"

# The image runs as uid/gid 10001 (user "graph"), not root. Without this the
# bind mount is unwritable and every write fails as a suppressed Bolt error
# ("internal query execution error"), while the node still reports READY.
chown -R 10001:10001 "$DATA"

docker rm -f hydradb >/dev/null 2>&1 || true

docker run -d --name hydradb \
  -p 7687:7687 -p 8443:8443 -p 9090:9090 \
  -v "$DATA":/data \
  -e CLOUD_PROVIDER=local \
  -e LOCAL_PATH=/data/store \
  -e GRAPH_NAMESPACE=default \
  -e GRAPH_ID=default \
  -e GRAPH_CELL_ID=cell-0 \
  -e GRAPH_CELLS=cell-0 \
  -e GRAPH_NODE_ID=node-0 \
  -e GRAPH_BOLT_NODE_ADDRESSES=node-0=127.0.0.1:7687 \
  -e GRAPH_ADVERTISED_BOLT_ADDR=127.0.0.1:7687 \
  -e GRAPH_DATA_CACHE_DIR=/data/cache \
  -e GRAPH_AUTH_TOKEN_FILE=/data/auth-token \
  -e GRAPH_ALLOW_PLAINTEXT=true \
  -e RUST_MIN_STACK=33554432 \
  ghcr.io/hydra-db/hydradb:latest

echo "--- waiting for readiness ---"
for i in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:9090/readyz >/dev/null 2>&1; then
    echo "READY after ${i} attempts"
    break
  fi
  sleep 1
done

echo "--- STATUS ---"
docker ps --filter name=hydradb --format '{{.Status}}'
echo "--- READYZ ---"
curl -fsS http://127.0.0.1:9090/readyz && echo "" || echo "NOT READY"
echo "--- LOG TAIL ---"
docker logs hydradb 2>&1 | tail -15
