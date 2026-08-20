# Blast Radius

Given a published npm package version, this tells you which dependency paths
reach a vulnerable package — and how many of them there are.

Setup is three commands; see [Quick start](#quick-start).

## What it answers

Given a published package/version and its resolved dependency graph, which
dependency paths can reach a vulnerable package?

A tree view tells you *that* you depend on something vulnerable. It does not
tell you how many independent ways you reach it, which is the number that
decides whether one upgrade fixes the problem or four do.

**This is dependency-graph exposure analysis. It is not source-code
reachability and not application runtime reachability.** Nothing here inspects
your code, your call graph, or what executes at runtime. A reported path means
the vulnerable version is present in the resolved dependency graph along that
route — not that the vulnerable function is ever called.

## Why it exists

`webpack@4.46.0` depends on the vulnerable `micromatch@3.1.10` directly. It also
reaches the same vulnerable version through two separate five-hop chains via
`watchpack` and `chokidar`.

Bump the direct dependency — the fix a dependency tree suggests — and two paths
are still open. The tree showed one edge; the graph has three routes. You cannot
see that without enumerating paths, and you cannot enumerate paths by reading a
lockfile top to bottom.

The second problem is bounded search. Path enumeration has limits, and a
truncated result looks exactly like a complete one. A tool that reports "3
paths" when it means "at least 3, we stopped looking" is worse than useless for
a decision about whether you are done patching. Most of the design here is about
refusing to make that mistake.

## How it works

```
deps.dev
   ↓        resolved dependency graphs, per root
validated dependency graph
   ↓        unresolved graphs rejected, not analysed
HydraDB
   ↓        batched ingest, then counted back and verified
live graph traversal
   ↓        algo.SPpaths — every path is enumerated here
Python analysis
   ↓        counts, groups, chokepoints, exactness
FastAPI
   ↓        routing and reshaping only
React UI
            renders finished results
```

**All traversal happens inside HydraDB.** `blastradius/traversal.py` is the only
module that enumerates paths, and it does so by calling HydraDB's native
`algo.SPpaths` procedure. There is no NetworkX, no recursive descent, no
in-memory adjacency map, and no recursive CTE anywhere in the package. The
application hands the database a source id and a target id and receives whole
path objects back — including the node properties, so even the human-readable
coordinate on each hop comes from the database rather than an application-side
lookup table.

Selecting a root in the UI issues a real `algo.SPpaths` call on the server. It
is not served from a cache.

## Exactness and bounds

`algo.SPpaths` is bounded twice over, and **neither bound announces itself**:

- `pathCount` caps how many paths come back. Easy to detect — the result is full.
- `maxLen` caps hop count. Hard to detect, and the obvious check is wrong.

"Did any returned path use the full hop budget?" is unsound. A graph with paths
of 2 and 10 hops searched at `maxLen=8` returns only the 2-hop path, so nothing
touches the budget even though a path was cut off.

So exactness is *established*, never assumed. When a shallow search looks
complete, it is re-run at `maxLen=16` — HydraDB's admission ceiling — and the
answer must not grow.

**EXACT** means: this is the complete set of paths of at most 16 hops. That is
the strongest claim the engine permits.

**LOWER BOUND** means: at least N paths exist, but a traversal or enumeration
limit stopped the search before the complete count was established.

A lower bound is a floor, never a count. `jest@26.6.3` reports **at least 64
paths** because the default `pathCount=64` was reached — 64 is the configured
bound, not a finding about jest. Independent brute-force enumeration over the
raw fixtures found **105 paths at the same 8-hop depth, and 194 at 12 and 16
hops**. Reporting "64 paths" would have been wrong by a factor of three.

Across a 50-row sweep of both bounds, no result claimed EXACT while paths were
hidden. HydraDB matched brute force on every cell of a 15-case comparison.

`maxLen` above 16 is rejected by the engine (`native_path_max_len rejected by
admission control`), and the CLI refuses it before issuing the query.

## Data validation

Two independent sources, and the pipeline refuses data it cannot trust.

**deps.dev supplies the dependency graphs.** Every response carries a per-node
`errors` field. A node with a non-empty `errors` array failed to resolve, which
means the dependencies beneath it are *missing rather than absent*. A graph with
a hole in it yields fewer exposure paths — and this product would label that
reduced count `exact`. That is a silent false negative, the one failure mode a
vulnerability tool must not have.

Such a response is therefore rejected outright, at two independent points: at
fetch time, before it can be cached, and again when a cached fixture is loaded.
The second is not redundant — a fixture can be hand-edited, truncated, or
carried over from a fetch that predated the check.

This defect was found in review as audit item B3 and is covered by
`tests/test_depsdev_errors.py`. The shipped fixtures carry **0 errors across
1384 nodes**, so the check is defensive, not a workaround.

**OSV.dev decides which resolved versions are vulnerable.** Version ranges are
never interpreted locally. Every version of an advisory-named package present in
the graph must carry an OSV verdict; a missing verdict is **UNKNOWN and raises**,
never "not affected".

After ingestion the graph is counted back out of HydraDB and compared against
the source model. A partial ingest fails loudly rather than reporting a smaller
blast radius.

## Real example

CVE-2024-4067 (`GHSA-952p-6rrq-rcjv`, MODERATE) — ReDoS in `micromatch`,
affecting all versions below 4.0.8. Five real npm roots, resolved by deps.dev:

| Root | Status | Exposure paths |
|---|---|---|
| `webpack@4.46.0` | EXPOSED | **3** (exact) — one direct, two 5-hop |
| `gulp@4.0.2` | EXPOSED | **6** (exact) — no single chokepoint |
| `jest@26.6.3` | EXPOSED | **at least 64** (LOWER BOUND) |
| `express@4.18.2` | NOT EXPOSED | 0 (exact) |
| `eslint@7.32.0` | NOT EXPOSED | 0 (exact) |

Version resolution, ruled by OSV:

| Version | Verdict |
|---|---|
| `micromatch@3.1.10` | VULNERABLE |
| `micromatch@4.0.8` | FIXED |

Both versions are present in the same fleet. The analysis keys on resolved
versions, not package names — which is why one is exposure and the other is not.

The webpack case, in full:

```
webpack@4.46.0 -> micromatch@3.1.10                                    [direct]
webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> chokidar@2.1.8 -> anymatch@2.0.0 -> micromatch@3.1.10
webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> chokidar@2.1.8 -> readdirp@2.2.1 -> micromatch@3.1.10
```

Bumping the direct dependency closes 1 of 3 paths. Two remain open.

`express` and `eslint` are genuine negatives, not staged ones — they are simply
not exposed to this advisory.

## Architecture

| Component | Role |
|---|---|
| `blastradius/` | Analysis core. Fixtures → graph model → ingest → traversal → analysis |
| HydraDB | Graph store **and** the traversal engine. `algo.SPpaths` enumerates every path |
| `api/` | FastAPI adapter. Routing and reshaping only — performs no analysis |
| `ui/` | React + TypeScript + Vite. Renders backend results; contains no graph algorithms |

Core modules:

| Module | Role |
|---|---|
| `fleet.py` | The advisory, the five roots, traversal bounds, connection settings |
| `fetch.py` | Live deps.dev + OSV calls; writes `fixtures/` |
| `model.py` | Fixtures → packages, edges, integer ids; graph validation |
| `store.py` | HydraDB connection and ingestion. Writes only |
| `traversal.py` | **The only module that traverses the graph** |
| `analyze.py` | Counting, grouping, chokepoints, exactness |
| `report.py` / `cli.py` | Text rendering and the command line |

Graph model:

```
(:Vulnerability {id, cve, advisory_id, summary, severity})
      |
      | AFFECTS
      v
(:Package {id, coord, name, version, ecosystem})
      ^
      | DEPENDS_ON        dependent -> dependency
      |
(:Package)   -- the five roots also carry :Project
```

Node `id` is a non-negative integer because HydraDB requires it. Ids are
assigned from sorted coordinates so runs are reproducible, and uniqueness is
asserted at load — a collision would silently merge two package versions.

Deduplicating on `name@version` across the five fixtures is what lets one
vulnerable version be reachable from several roots at once.

## Security model / trust boundary

The boundary sits between the backend and the browser.

- **The backend performs all traversal.** Every path is enumerated by HydraDB.
- **The frontend receives already-derived results.** Paths, counts, statuses,
  exactness labels and even the graph's node columns and rows arrive finished.
- **The UI does not calculate path counts.** `path_count_label` is pre-rendered
  server-side precisely so the browser cannot print a bounded count as an exact
  one.
- **The UI does not implement graph traversal.** It contains no adjacency logic.
- **Integrity verification happens before analysis.** The service refuses to
  start if HydraDB does not hold exactly the source model, so the UI can never
  render a partially ingested graph.

Silence HydraDB and the interface has nothing to show. That is the design, and
`tests/test_no_local_traversal.py` holds it in place with two adversarial
checks: a session wrapper that answers the path procedure with nothing (the
analysis must then find zero paths), and a count of `CALL algo.` invocations
that must match one per root/version pair plus one confirmation per exact
result.

A working "cheating" traversal — one that reads the edge set out of HydraDB and
enumerates paths in Python — is kept in the suite as a permanent negative
control. If the requirement tests ever stop failing against it, they have
rotted.

## Validation

**198 tests**, all passing against a running HydraDB:

| Group | Count |
|---|---|
| Core | 140 |
| API | 39 |
| UI-contract | 19 |

| Requirement | File |
|---|---|
| vulnerable versions represented correctly | `test_vulnerable_versions.py` |
| dependency relationships ingested correctly | `test_ingest.py` |
| HydraDB returns the expected paths | `test_traversal.py` |
| exactness vs lower bound, both bounds swept | `test_exactness.py` |
| webpack's validated exposure; negatives stay negative | `test_blast_radius.py` |
| repeated ingestion on one store | `test_repeated_ingest.py` |
| partial ingestion refuses analysis | `test_ingest_integrity.py` |
| missing OSV verdict raises | `test_missing_verdict.py` |
| deps.dev node errors rejected | `test_depsdev_errors.py` |
| no traversal outside HydraDB | `test_no_local_traversal.py` |
| operator errors arrive as guidance, not tracebacks | `test_cli_failure_states.py` |
| the API survives a dead Bolt connection | `test_api_connection_recovery.py` |
| API contracts and failure codes | `test_api.py` |
| the browser renders results and never derives them | `test_ui_is_render_only.py` |

The suite passes on a freshly wiped store and on a store that already holds the
graph. Repeated runs are the scenario that used to break, so both are checked.

`validation/interrupt_matrix.py` is the stricter form of the integrity check: it
interrupts a real ingest into a genuinely empty store at five different edge
batches. Ingest is not transactional — HydraDB rejects explicit transactions —
so the partial writes persist exactly as they would after a Ctrl-C or an OOM.

**Report output is deterministic.** Three consecutive runs of
`python -m blastradius` produce an identical MD5. Ids are assigned from sorted
coordinates and paths are sorted before rendering, so the report is reproducible
run to run.

## Known limitations

- **Foreign-node contamination.** `store.reset` is label-scoped, because
  HydraDB rejects a bare `MATCH (n)`. Nodes carrying none of
  `Vulnerability` / `Package` / `Project` survive a reset. The integrity check
  counts only labelled nodes, so unrelated nodes sharing the store are not
  detected.
- **`--reset` is unreliable.** `DETACH DELETE` over ~900 packages and ~1800
  edges takes 3–32s against HydraDB's non-configurable 30s query timeout.
  Measured over four runs: 5.5s, 32.5s, 30.6s (timed out), 3.1s. It is a
  convenience, not a recovery mechanism. To rebuild reliably, delete the store
  directory and restart the node.
- **Killing a live node wedges the store.** Stopping or restarting the container
  while it holds a writer lease leaves SlateDB needing a conditional put the
  local-filesystem backend does not implement. The node still reports `READY`
  and still answers reads, but every write fails with an opaque
  `internal query execution error`. `--reset` cannot fix this — reset is a
  write. Recovery is `docker rm -f hydradb && rm -rf /root/hydradb-data`, then
  restart; the data rebuilds from fixtures in about a second.
- **The WSL VM idles down ~60s after the last session exits**, which kills the
  container mid-write (exit 255, no log line) and is the usual way the store
  gets wedged. Keep a session open while testing.
- **No authentication, single-user assumption.** The API has no authn/authz, no
  rate limiting, and holds one process-wide analysis computed at startup. It
  binds `127.0.0.1` and is intended for local use only.
- **The analysis is fixed to one advisory and five roots.** Changing the fleet
  means editing `fleet.py` and re-running `fetch`.
- **No source-code or runtime reachability**, no temporal analysis, no AST
  analysis. HydraDB has no native temporal or versioned-graph capability — a
  temporal predicate cannot be pushed into a multi-hop traversal.
- **`ui/dist` is not committed.** The demo runs the Vite dev server; build it
  locally with `npm run build` if you want the static bundle.

## Quick start

Requirements:

| | |
|---|---|
| Python | 3.10+ (tested on 3.12.3) |
| Node | 18+ (tested on 22.21.0) |
| Docker | required — HydraDB runs in a container |
| OS | Linux, or **WSL2 on Windows**. HydraDB publishes only `linux/amd64` and `linux/arm64` images; there is no native Windows path. |

The full demo — HydraDB, API and UI:

```bash
python3 -m venv ~/hydra-venv
~/hydra-venv/bin/pip install -e ".[api]"
bash start_demo.sh
```

`start_demo.sh` starts HydraDB if it is not already up, probes that it can
actually serve writes, starts the API on `:8000`, starts the UI on `:5173`, and
prints the URL. Ctrl-C stops the API and UI; HydraDB is left running so a re-run
is fast.

The CLI alone, without the web interface:

```bash
python3 -m venv ~/hydra-venv
~/hydra-venv/bin/pip install -e .
bash start_hydradb.sh          # as root, in WSL/Linux
~/hydra-venv/bin/blastradius
```

That command ingests the cached data into HydraDB, verifies the graph landed
completely, asks HydraDB to enumerate the dependency paths, and prints the
report. It takes about a second and is safe to re-run against the same store.
`python -m blastradius` is equivalent, and both work from any working directory
once installed.

Everything after `fetch` is offline — the real deps.dev and OSV responses are
cached in the package. Set `HYDRA_URI` and `HYDRA_TOKEN` if your node is not on
`bolt://127.0.0.1:7687`.

### API

| Endpoint | Returns |
|---|---|
| `GET /api/health` | HydraDB reachability + graph integrity vs the source model |
| `GET /api/summary` | advisory, severity, exposed roots, path totals, exact/bounded counts |
| `GET /api/projects` | every analysed root with status, confidence, path label |
| `GET /api/projects/{root}/paths` | live traversal: paths, hops, and the render-ready DAG |
| `GET /api/versions` | resolved versions of the advisory's package, vulnerable vs fixed |

## Project structure

```
blastradius/           analysis core
  fleet.py             advisory, roots, bounds, connection settings
  fetch.py             live deps.dev + OSV calls
  model.py             fixtures -> graph model, validation, id assignment
  store.py             HydraDB connection and ingestion (writes only)
  traversal.py         the only module that traverses the graph
  analyze.py           counting, grouping, chokepoints, exactness
  report.py, cli.py    text rendering and command line
  fixtures/            cached real deps.dev and OSV responses
api/                   FastAPI adapter — no analysis
  main.py              routes and error translation
  service.py           core adapter and graph layout
ui/                    React + TypeScript + Vite — renders only
  src/components/      PathExplorer, PathGraph, Panels
tests/                 198 tests
validation/            ingest-interrupt harness
evaluation/            HydraDB capability probes that informed the design
start_hydradb.sh       brings up a single HydraDB node in Docker
start_demo.sh          one command: HydraDB -> API -> UI -> URL
MVP.md                 core architecture and evidence
REAL_DATA_VALIDATION.md  how the dataset was chosen and verified
```

## Testing

```bash
~/hydra-venv/bin/pip install -e ".[test,api]"
~/hydra-venv/bin/pytest -q          # 198 passed
```

The tests need a running HydraDB. If it is not up they skip rather than fail.

```bash
cd ui && npm install
npm run typecheck                   # tsc -b --noEmit
npm run build                       # vite build
```

The ingest-interrupt matrix, run as root in WSL from the repo root:

```bash
for B in 0 1 2 3 4; do
    docker rm -f hydradb >/dev/null 2>&1
    rm -rf /root/hydradb-data
    bash start_hydradb.sh >/dev/null 2>&1
    ~/hydra-venv/bin/python validation/interrupt_matrix.py $B
done
```

Every case must report `[ok]` on all four checks.

## Attribution

Dependency graph data from deps.dev (Google Open Source Insights). Vulnerability
data from OSV.dev; GitHub Advisory Database records are used under CC-BY-4.0.
This project is not affiliated with or endorsed by Google.

## License

MIT — see [LICENSE](LICENSE).
