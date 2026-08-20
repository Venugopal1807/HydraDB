# HydraDB capability evaluation

These scripts are **not product code**. They are the probes that established
what HydraDB can and cannot do, run against the live node before the analysis
in `blastradius/` was written. The constraints they found are the reason
`store.py` and `traversal.py` are shaped the way they are.

They use a small synthetic fixture (`repository-A`, `library-A`,
`xz-utils@5.6.0`) rather than the real npm data. That fixture was deliberately
abandoned for the product: CVE-2024-3094's OSV record carries no package
coordinate in any ecosystem, so it cannot be joined to a dependency graph at
all. See `../REAL_DATA_VALIDATION.md` for that finding and the pivot to
CVE-2024-4067 / micromatch.

All four need a running node: `bash ../start_hydradb.sh`.

| Script | Question it answered |
|---|---|
| `poc.py` | Does the Neo4j driver over Bolt 5.x work against HydraDB at all, and what write forms are accepted? |
| `probe_paths.py` | Does `algo.SPpaths` enumerate *multiple distinct* paths between two nodes, or only a shortest one? |
| `blast_radius.py` | Can a CVE-to-dependent blast radius be expressed end to end in HydraDB? |
| `versioning_test.sh` | Does HydraDB offer versioned or time-travel reads? |

`TRACK2A.md` is the written result of `blast_radius.py`, including the graph
schema, the example queries, and the temporal findings.

## What these established

Findings that shaped the product code:

- **A reverse variable-length `MATCH` is rejected** — "variable-length MATCH
  requires a fixed source id". Reachability therefore goes through the path
  procedure rather than a pattern (`traversal.py`).
- **Path objects carry node properties**, so the coordinate on every hop comes
  out of the database rather than an application-side id-to-name table.
- **Explicit transactions are rejected** — "use auto-commit RUN queries". Every
  statement in `store.py` is auto-commit, which is why ingestion is not atomic
  and why `verify_complete` exists.
- **A bare `MATCH (n)` is rejected** — "node-only MATCH requires an id, label,
  or property predicate". `store.reset` is label-scoped as a result.
- **Node identity is a non-negative integer**, so the application owns the
  coordinate-to-id mapping and must assert uniqueness (`model.assign_ids`).
- **No native temporal or versioned-graph capability.** `SET` overwrites in
  place and `read_epoch` is not a storage snapshot selector. A temporal
  predicate cannot be pushed into a multi-hop traversal.
