#!/usr/bin/env bash
# Empirically test whether HydraDB offers versioning / temporal (time-travel) reads.
TOKEN='local-development-token-32-bytes'
URL=http://127.0.0.1:8443/v1/graphs/default/query

q() {  # q '<json body>'
  curl -sS "$URL" \
    -H "Authorization: Bearer $TOKEN" \
    -H 'X-Graph-Namespace: default' \
    -H 'Content-Type: application/json' \
    --data "$1"
  echo
}

echo "=== T1: current value of package-c, and its read_epoch ==="
BEFORE=$(q '{"cell_id":"cell-0","query":"MATCH (c {id: 103}) RETURN c.version AS v"}')
echo "$BEFORE"
EPOCH=$(echo "$BEFORE" | grep -o '"read_epoch":[0-9]*' | cut -d: -f2)
echo "captured read_epoch = $EPOCH"

echo
echo "=== T2: overwrite package-c version 3.0.0 -> 3.1.0 ==="
q '{"cell_id":"cell-0","query":"MATCH (c {id: 103}) SET c.version = '"'"'3.1.0'"'"'"}'

echo
echo "=== T3: read current value (expect 3.1.0) ==="
q '{"cell_id":"cell-0","query":"MATCH (c {id: 103}) RETURN c.version AS v"}'

echo
echo "=== T4: attempt time-travel read at the OLD epoch ($EPOCH) ==="
echo "     (if versioning were first-class this would return 3.0.0)"
q '{"cell_id":"cell-0","read_epoch":'"$EPOCH"',"query":"MATCH (c {id: 103}) RETURN c.version AS v"}'

echo
echo "=== T5: is there any history/version-listing surface? ==="
echo "-- Cypher temporal syntax (Neo4j/SQL style):"
q '{"cell_id":"cell-0","query":"MATCH (c {id: 103}) AS OF SYSTEM TIME '"'"'2026-08-01'"'"' RETURN c.version"}'
echo "-- version-history procedure:"
q '{"cell_id":"cell-0","query":"CALL algo.history({node: 103}) YIELD version RETURN version"}'

echo
echo "=== T6: available algo.* procedures (probe an invalid one for the list) ==="
q '{"cell_id":"cell-0","query":"CALL algo.doesNotExist({}) YIELD path RETURN path"}'
