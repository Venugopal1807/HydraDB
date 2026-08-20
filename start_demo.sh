#!/usr/bin/env bash
# Supply Chain Blast Radius — one-command demo.
#
#   1. verify/start HydraDB
#   2. start the analysis API (FastAPI over the existing Python core)
#   3. start the UI (Vite)
#   4. print the URL
#
# Ctrl-C stops the API and the UI. HydraDB is left running so a re-run is fast.
# `--reset` is deliberately NOT part of this path.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-$REPO/.venv/bin/python}"
API_PORT="${API_PORT:-8000}"
UI_PORT="${UI_PORT:-5173}"

# Fall back to whatever interpreter has blastradius installed.
if [ ! -x "$PY" ]; then
  for cand in "$HOME/hydra-venv/bin/python" "$(command -v python3 || true)"; do
    if [ -x "$cand" ] && "$cand" -c "import blastradius" >/dev/null 2>&1; then
      PY="$cand"; break
    fi
  done
fi

step() { printf '\n\033[1;36m==>\033[0m %s\n' "$1"; }
fail() { printf '\n\033[1;31mERROR:\033[0m %s\n' "$1" >&2; exit 1; }

# A previous run that was interrupted can leave the API or the Vite server
# holding its port. Vite is started with --strictPort, so it would fail, unwind
# this script and take the API down with it -- a confusing way to discover a
# stale process. Reclaim the ports up front instead.
reclaim() {
  local port="$1" label="$2"
  local pids
  pids=$(ss -ltnp 2>/dev/null | grep ":$port " \
         | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
  [ -z "$pids" ] && return 0
  echo "    port $port already in use by $label (pid $(echo "$pids" | tr '\n' ' ')) — reclaiming"
  # shellcheck disable=SC2086
  kill $pids 2>/dev/null
  sleep 1
  pids=$(ss -ltnp 2>/dev/null | grep ":$port " \
         | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
  # shellcheck disable=SC2086
  [ -n "$pids" ] && kill -9 $pids 2>/dev/null
  sleep 1
  ss -ltnp 2>/dev/null | grep -q ":$port " \
    && fail "port $port is still held; stop that process and re-run."
  return 0
}

"$PY" -c "import blastradius" >/dev/null 2>&1 \
  || fail "blastradius is not importable by $PY.
  Install it first:
      python3 -m venv ~/hydra-venv
      ~/hydra-venv/bin/pip install -e '$REPO[api]'"

"$PY" -c "import fastapi, uvicorn" >/dev/null 2>&1 \
  || fail "the API extra is missing. Install it:
      $( dirname "$PY" )/pip install -e '$REPO[api]'"

command -v npm >/dev/null 2>&1 || fail "npm not found; the UI needs Node 18+."

# ------------------------------------------------------------ 0. stale ports
step "Checking ports"
reclaim "$API_PORT" "a previous API"
reclaim "$UI_PORT" "a previous UI"
echo "    :$API_PORT and :$UI_PORT available"

# ---------------------------------------------------------------- 1. HydraDB
step "Checking HydraDB"
if curl -fsS http://127.0.0.1:9090/readyz >/dev/null 2>&1; then
  echo "    already running"
else
  echo "    not running — starting it"
  bash "$REPO/start_hydradb.sh" >/tmp/blastradius-hydradb.log 2>&1 \
    || fail "start_hydradb.sh failed; see /tmp/blastradius-hydradb.log"
  curl -fsS http://127.0.0.1:9090/readyz >/dev/null 2>&1 \
    || fail "HydraDB did not become ready; see /tmp/blastradius-hydradb.log"
  echo "    started"
fi

# A ready node is not necessarily a usable one. Stopping or restarting the
# container while it holds a writer lease leaves SlateDB needing a conditional
# put that the local-filesystem backend does not implement; the node still
# reports READY and /readyz still passes, but every write fails with an opaque
# "internal query execution error". Probe for it here so the demo fails with
# the recovery instructions instead of a 500 three screens later.
PROBE=$("$PY" - <<'PYEOF' 2>&1
import sys
from blastradius import store
try:
    with store.connect() as d, store.session(d) as s:
        # Values must be read from the row map -- HydraDB rejects literals in
        # an UNWIND SET ("UNWIND vertex SET values must read fields from the
        # row map"), so this mirrors the form store.py actually uses.
        s.run("UNWIND $rows AS r MERGE (n {id: r.id}) "
              "SET n:Preflight, n.probe = r.probe",
              rows=[{"id": 999000, "probe": "preflight"}]).consume()
        s.run("MATCH (n:Preflight) DETACH DELETE n").consume()
except Exception as exc:
    print(f"{type(exc).__name__}: {exc}")
    sys.exit(3)
PYEOF
)
if [ $? -ne 0 ]; then
  printf '\n\033[1;31mERROR:\033[0m HydraDB is running but cannot serve writes.\n' >&2
  printf '  %s\n\n' "$PROBE" >&2
  cat >&2 <<RECOVER
  The store is wedged. This happens when the container is stopped or restarted
  while it holds a writer lease -- the node still reports READY, but SlateDB
  now needs a conditional put the local filesystem cannot do.

  Recover by discarding the store (the data rebuilds from the cached fixtures
  in about a second, so nothing is lost):

      docker rm -f hydradb && rm -rf /root/hydradb-data && bash start_demo.sh

  Note: 'blastradius --reset' cannot fix this -- it needs writes too.
RECOVER
  exit 1
fi
echo "    writes verified"

# ---------------------------------------------------------------- 2. the API
step "Starting analysis API on :$API_PORT"
[ -d "$REPO/ui/node_modules" ] || (cd "$REPO/ui" && npm install --no-fund --no-audit >/dev/null 2>&1)

"$PY" -m uvicorn api.main:app --host 127.0.0.1 --port "$API_PORT" \
  --app-dir "$REPO" >/tmp/blastradius-api.log 2>&1 &
API_PID=$!

cleanup() {
  printf '\n'
  step "Stopping"
  kill "$API_PID" "${UI_PID:-}" 2>/dev/null
  wait "$API_PID" 2>/dev/null
  echo "    HydraDB left running (docker stop hydradb to stop it)"
}
trap cleanup EXIT INT TERM

for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$API_PORT/api/health" >/dev/null 2>&1 && break
  kill -0 "$API_PID" 2>/dev/null || { cat /tmp/blastradius-api.log; fail "API died on startup"; }
  sleep 0.5
done
curl -fsS "http://127.0.0.1:$API_PORT/api/health" >/dev/null 2>&1 \
  || { tail -20 /tmp/blastradius-api.log; fail "API never became ready"; }

INTEGRITY=$(curl -fsS "http://127.0.0.1:$API_PORT/api/health" \
            | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["integrity"])')
echo "    ready — graph integrity: $INTEGRITY"
[ "$INTEGRITY" = "verified" ] || fail "HydraDB graph does not match the source model."

# ----------------------------------------------------------------- 3. the UI
step "Starting UI on :$UI_PORT"
(cd "$REPO/ui" && BLASTRADIUS_API="http://127.0.0.1:$API_PORT" \
  npm run dev -- --port "$UI_PORT" --strictPort >/tmp/blastradius-ui.log 2>&1) &
UI_PID=$!

for _ in $(seq 1 90); do
  curl -fsS "http://127.0.0.1:$UI_PORT/" >/dev/null 2>&1 && break
  sleep 0.5
done

cat <<BANNER

  ────────────────────────────────────────────────────────────
   Supply Chain Blast Radius

     UI    http://localhost:$UI_PORT
     API   http://localhost:$API_PORT/api/summary
     logs  /tmp/blastradius-{api,ui,hydradb}.log

   Ctrl-C to stop.
  ────────────────────────────────────────────────────────────

BANNER

wait "$UI_PID"
