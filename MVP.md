# Dependency Blast Radius Intelligence — core MVP

> Given a vulnerable package version, which real npm package/version roots are
> exposed, and through how many independent dependency paths?

The canonical command, from any working directory once installed:

```bash
~/hydra-venv/bin/blastradius        # or: python -m blastradius
```

It ingests the cached real data into HydraDB, verifies the graph landed
completely, asks HydraDB to enumerate the dependency paths, and prints the blast
radius. Roughly a second, and safe to re-run against the same store.

## Output (abridged, real)

```
========================================================================
CVE-2024-4067
========================================================================
Advisory:  GHSA-952p-6rrq-rcjv  (MODERATE)
Summary:   Regular Expression Denial of Service (ReDoS) in micromatch
Affected package: micromatch
Affected version: 3.1.10

Scanned: real npm package/version roots. Each is a published package version whose
resolved dependency graph came from deps.dev -- not a deployed application or repo.

------------------------------------------------------------------------
webpack@4.46.0
Status: EXPOSED
Exposure paths: 3  (exact)
Reaches: micromatch@3.1.10

Path 1:  [direct dependency]
  webpack@4.46.0 -> micromatch@3.1.10
Path 2:
  webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> chokidar@2.1.8 -> anymatch@2.0.0 -> micromatch@3.1.10
Path 3:
  webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> chokidar@2.1.8 -> readdirp@2.2.1 -> micromatch@3.1.10

Bumping the direct dependency closes 1 of 3 path(s); 2 transitive path(s) would remain open.
No single chokepoint: all 3 are independent and must each be closed.
```

All five roots, at the default bounds (`maxLen=8`, `pathCount=64`):

| npm package/version root | Status | Exposure paths |
|---|---|---|
| `webpack@4.46.0` | **EXPOSED** | **3 (exact)** — one direct, two 5-hop |
| `gulp@4.0.2` | **EXPOSED** | **6 (exact)** — no single chokepoint |
| `jest@26.6.3` | **EXPOSED** | **lower bound** — not an exact count at this depth |
| `express@4.18.2` | NOT EXPOSED | 0 (exact) |
| `eslint@7.32.0` | NOT EXPOSED | 0 (exact) |

## EXACT vs LOWER BOUND

`algo.SPpaths` is bounded by `pathCount` (how many paths return) and `maxLen`
(how deep the search goes). **Neither bound announces itself**, and the naive
check — "did a returned path use the full hop budget?" — is unsound: a graph
with paths of 2 and 10 hops searched at `maxLen=8` returns only the 2-hop path,
so nothing touches the budget even though a path was cut off.

So exactness is *established*, not assumed. When the shallow search looks
complete it is re-run at `maxLen=16`, HydraDB's maximum depth, and the answer
must not grow. `PathSet.exact` therefore means **"the complete set of paths of
at most 16 hops"** — the strongest claim the engine permits.

Everything else prints as `at least N (LOWER BOUND -- not an exact count)` with
the reason. **A lower bound is a floor, never a count, and must never be quoted
as one.** "at least 64 paths" does not mean 64 paths.

Verified against independent brute-force enumeration over the raw fixtures:

| root | maxLen 8 | maxLen 12 | maxLen 16 |
|---|---|---|---|
| `webpack@4.46.0` | 3 exact | 3 exact | 3 exact |
| `gulp@4.0.2` | 6 exact | 6 exact | 6 exact |
| `jest@26.6.3` | 105 — **lower bound** | 194 exact | 194 exact |
| `express@4.18.2` | 0 exact | 0 exact | 0 exact |
| `eslint@7.32.0` | 0 exact | 0 exact | 0 exact |

HydraDB matched brute force on every one of those 15 cells. Across a 50-row
sweep of both bounds, zero results claimed EXACT while paths were hidden.

`maxLen` above 16 is rejected by the engine
(`native_path_max_len rejected by admission control`), and the CLI refuses it
before issuing the query.

## Architecture

```
deps.dev + OSV.dev          fetch.py     real API responses -> fixtures/
        |
        v
  model.py                               fixtures -> nodes, edges, integer ids
        |
        v
  HydraDB                   store.py     batched UNWIND ingest
        |
        v
  graph traversal           traversal.py CALL algo.SPpaths   <-- the graph work
        |
        v
  blast-radius analysis     analyze.py   counting, grouping, chokepoints
        |
        v
  CLI                       report.py / cli.py
```

No services beyond the HydraDB node.

| Module | Role |
|---|---|
| `fleet.py` | the advisory, the five roots, traversal bounds, connection settings |
| `fetch.py` | live deps.dev + OSV calls; writes `fixtures/` |
| `model.py` | fixtures → `Package` / `DEPENDS_ON` / `AFFECTS`, integer id assignment |
| `store.py` | HydraDB connection and ingestion. Writes only |
| `traversal.py` | **the only module that traverses the graph** |
| `analyze.py` | blast radius over what HydraDB returned |
| `report.py` | text rendering |
| `cli.py` | `report` (default) / `fetch` / `ingest` |

## The data is real

Two independent public sources, cached as fixtures so the demo is offline and
deterministic. Nothing about the dependency relationships is asserted by us.

**deps.dev** — resolved dependency graphs, one GET per root. The fixture node
and edge counts below are what the API returned when they were fetched; the test
suite pins the fixtures to these numbers:

```
gulp@4.0.2      333 nodes  576 edges
jest@26.6.3     482 nodes  917 edges
webpack@4.46.0  379 nodes  667 edges
express@4.18.2   71 nodes  128 edges
eslint@7.32.0   119 nodes  144 edges
```

**OSV.dev** — which exact resolved versions are vulnerable. We never interpret
a version range. `querybatch` is asked about each exact resolved version of
`micromatch` present in the fleet and its verdict is recorded verbatim:

```
resolved versions of ['micromatch'] present in the fleet:
  ['micromatch@3.1.10', 'micromatch@4.0.8']
OSV querybatch 2 exact version(s)
  -> 1 affected by GHSA-952p-6rrq-rcjv: ['micromatch@3.1.10']
```

The fleet contains **both** `micromatch@3.1.10` and the fixed
`micromatch@4.0.8`, and OSV separates them. That is a real discriminator, not a
staged one — and it is why the schema keeps one node per `name@version`.

**Invalid dependency graphs are rejected before analysis.** Every deps.dev node
carries an `errors` field. A node with a non-empty `errors` failed to resolve,
so the dependencies beneath it are *missing rather than absent* — and a graph
with a hole in it produces a smaller blast radius that would still be labelled
exact. Such a response is refused at two independent points:

- **fetch time**, before `_write()`, so a defective response is never cached;
- **load time**, per fixture, because a cached fixture can be hand-edited,
  truncated, or predate the check.

The error names the fixture, the offending coordinate, and deps.dev's own error
text. The shipped fixtures carry 0 errors across 1384 nodes, so this is
defensive validation rather than a workaround for current data.

**Missing OSV verdicts are UNKNOWN, not "not affected".** Every version of an
advisory-named package present in the graph must have a verdict; a gap raises
`MissingVerdict`.

Refresh with `blastradius fetch`.

## Graph model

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

`DEPENDS_ON` points dependent → dependency, so a path reads left to right.
Node `id` is a non-negative integer because HydraDB requires it; ids are
assigned from sorted coordinates so runs are reproducible, and uniqueness is
asserted at load — a collision would silently merge two package versions.

The `:Project` label marks the five dependency-graph roots. It does **not** mean
a deployed application, service, or repository: each root is a published npm
package/version coordinate, and the report describes them that way.

Deduplicating on `name@version` across the five fixtures is what lets one
vulnerable version be reachable from several roots at once.

## HydraDB does the traversal

`traversal.py` is the only module in the package that enumerates paths, and it
does so through one procedure:

```cypher
CALL algo.SPpaths({sourceNode: $source, targetNode: $target,
                   relTypes: ['DEPENDS_ON'], relDirection: 'outgoing',
                   maxLen: $max_len, pathCount: $path_count})
  YIELD path RETURN path
```

The application supplies two integers and receives whole paths. It does not
decide which edges to follow, in what order, or when to stop. The returned
path objects carry node properties, so even the `name@version` on every hop
comes out of the database rather than an application-side id table.

There is no NetworkX, no recursive descent, no in-memory adjacency map, and no
recursive CTE. `tests/test_no_local_traversal.py` enforces that — see below.

### Bounds are established, never assumed

See "EXACT vs LOWER BOUND" above. The footer prints both bounds on every run and
names any root whose count is a lower bound. Nothing in the output presents a
bounded count as a path count.

## Tests

```bash
~/hydra-venv/bin/pip install -e ".[test]"
~/hydra-venv/bin/pytest -q          # 198 passed
```

They need a running HydraDB. The suite passes on a freshly wiped store and, just
as importantly, on a store that already holds the graph — repeated runs are the
scenario that used to break.

| Requirement | File |
|---|---|
| vulnerable versions represented correctly | `test_vulnerable_versions.py` |
| dependency relationships ingested correctly | `test_ingest.py` |
| HydraDB returns the expected paths | `test_traversal.py` |
| exactness vs lower bound, both bounds swept | `test_exactness.py` |
| webpack's validated exposure; real negatives stay negative | `test_blast_radius.py` |
| repeated ingestion on one store | `test_repeated_ingest.py` |
| partial ingestion refuses analysis | `test_ingest_integrity.py` |
| missing OSV verdict raises | `test_missing_verdict.py` |
| deps.dev node errors rejected | `test_depsdev_errors.py` |
| no traversal outside HydraDB | `test_no_local_traversal.py` |
| operator errors arrive as guidance, not tracebacks | `test_cli_failure_states.py` |
| the API survives a dead Bolt connection | `test_api_connection_recovery.py` |
| API contracts and failure codes | `test_api.py` |
| the browser renders results and never derives them | `test_ui_is_render_only.py` |

**On "no traversal outside HydraDB":** an adversarial pass built a working
cheating traversal — one that reads the edge set out of HydraDB with a
single-hop query and enumerates paths in Python. It reproduced webpack's 3 paths
exactly while passing three of the six checks then in place: a grep for
`depends_on`, an AST scan for self-recursion, and a check that `analyze.py`
never constructs a `Path`. Those three were deleted for being decorative.

What remains are the two that actually caught it:

- **silencing** — a session wrapper answers the path procedure with nothing
  while letting every other query through. The analysis must then find zero
  paths and report every root NOT EXPOSED;
- **traversal counting** — the number of `CALL algo.` invocations must match one
  per root/version pair plus one confirmation per exact result.

The cheat itself is kept as a permanent negative control: if the requirement
tests ever stop failing against a known-bad implementation, they have rotted.

## Environment

The node runs in WSL2 (no native Windows image). Two traps, both now handled in
`start_hydradb.sh`:

1. **The image runs as uid 10001, not root.** Without `chown -R 10001:10001` on
   the bind mount, every write fails — and it fails *quietly*: the node reports
   `READY`, Bolt returns only `internal query execution error`, and the real
   cause (`Permission denied`) appears solely in the container log.
2. **The WSL VM idles down ~60s after the last session exits**, killing the
   container (exit 255) mid-write and leaving the store wedged. Keep a session
   open; if the store is wedged, `rm -rf /root/hydradb-data` and restart.

## HydraDB Cypher constraints hit while building this

Established by probing the running node, not assumed. These shaped `store.py`:

| Wanted | Reality |
|---|---|
| `MERGE (n {id}) SET ...` on a new node | rejected — "MERGE with following clauses is not executable". Use the UNWIND upsert form |
| batch node upsert | `UNWIND $rows AS r MERGE (n {id: r.id}) SET n:Label, ...` — **exactly one** SET label per statement |
| batch edge create | `UNWIND $rows AS r MATCH (a:L {id: r.s}), (b:L {id: r.d}) CREATE (a)-[:T]->(b)` — idempotent; relationship properties rejected in this form |
| explicit transactions | rejected — "use auto-commit RUN queries" |
| `RETURN` after a write | rejected — "mutation queries cannot continue with MATCH, RETURN, or WITH after writes" |
| second label on a node | `MATCH (n {id: $id}) SET n:Project` — works |
| reverse variable-length `MATCH` | rejected — "variable-length MATCH requires a fixed source id". This is why traversal uses a path procedure |
| bare `MATCH (n) DETACH DELETE n` | rejected — "node-only MATCH requires an id, label, or property predicate". Reset is label-scoped |
| `RETURN count(e)` on a binding | only `<binding>.<property>` or `count(*)` |
| `maxLen` above 16 | rejected — "native_path_max_len rejected by admission control: actual 17 exceeds limit 16" |

**Ingestion does not reset by default.** Every write above is idempotent, so
re-ingesting the same model converges without deleting anything first. That
matters: `DETACH DELETE` over this graph takes 3–32s against HydraDB's
non-configurable 30s query timeout, so making a reset automatic meant the second
run of the day was a coin flip. `--reset` still exists for recovery, and is
documented as unreliable for that reason; the dependable rebuild is deleting the
store directory and restarting the node.

## Deliberately not built yet

No AST analysis, no temporal analysis, no LLM, no authentication. Those are
layers on top of a stable core.

The web UI *has* since been built, on top of this core without changing it:
`api/` is a routing-and-reshaping adapter and `ui/` renders what it is given.
Neither performs analysis — see the render-only contract in
`tests/test_ui_is_render_only.py`.

## Attribution

Dependency graph data from deps.dev (Google Open Source Insights).
Vulnerability data from OSV.dev; GitHub Advisory Database records are used
under CC-BY-4.0. This project is not affiliated with or endorsed by Google.
