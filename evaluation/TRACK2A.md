# Track 2A validation — CVE blast radius on HydraDB

Run: `~/hydra-venv/bin/python blast_radius.py` (needs the node from `start_hydradb.sh`)

Result: **12/12 checks pass.**

## Graph schema

Three labels, two edge types. Node `id` is a non-negative integer — HydraDB
requires this, so the application owns the name → id mapping.

```
(:Vulnerability {id, name, published_on})
      |
      | AFFECTS {source, published_on}
      v
(:Package {id, name, version, ecosystem})
      ^
      | DEPENDS_ON {observed_from, observed_to}
      |
(:Package) or (:Repository {id, name})
```

`DEPENDS_ON` points **dependent → dependency**, so paths read
`repository-A -> library-A -> xz-utils@5.6.0`.

**One package version = one node.** `xz-utils@5.4.0`, `@5.6.0` and `@5.6.1` are
three separate nodes. This is what makes version differentiation work at all,
and it is the single most important schema decision here.

Dates are integers (`YYYYMMDD`). HydraDB has no date type, and its `WHERE` has
no `IS NULL`, so an open-ended interval uses the sentinel `observed_to =
99991231` rather than a missing property.

## Dataset

| Repository | depends on | affected by CVE-2024-3094 |
|---|---|---|
| repository-A | library-A → xz-utils@5.6.0 | yes (transitive, 2 hops) |
| repository-B | xz-utils@5.6.0 | yes, until 2024-04-02 |
| repository-C | xz-utils@5.4.0 | **no** |
| repository-D | xz-utils@5.6.1 | yes |

CVE-2024-3094 names xz-utils **5.6.0 and 5.6.1**, published 2024-03-29. 5.4.0 is
not in scope. repository-C's exclusion is therefore a real advisory result, not
a staged one.

## Example queries

**1. Direct dependents** — plain Cypher:

```cypher
MATCH (d)-[:DEPENDS_ON]->(x {id: 11}) RETURN d.id AS id, d.name AS name
-- library-A, repository-B
```

**2. Transitive dependents** — must use the path procedure. A reverse
variable-length `MATCH` is rejected (`variable-length MATCH requires a fixed
source id`), so reverse reachability walks incoming edges:

```cypher
CALL algo.SSpaths({sourceNode: 11, relTypes: ['DEPENDS_ON'],
                   relDirection: 'incoming', maxLen: 5, pathCount: 50})
  YIELD path RETURN path
-- repository-A (via library-A), repository-B
```

**3. Version differentiation:**

```cypher
MATCH (r:Repository)-[:DEPENDS_ON]->(p:Package)
WHERE p.name STARTS WITH 'xz-utils'
RETURN r.name AS repo, p.version AS version
-- repository-B 5.6.0 | repository-C 5.4.0 | repository-D 5.6.1
```

**4. Single-hop time filter** — `WHERE` on edge properties works:

```cypher
MATCH (d)-[e:DEPENDS_ON]->(x {id: 11})
WHERE e.observed_from <= 20240331 AND e.observed_to >= 20240301
RETURN d.name
-- March 2024: library-A, repository-B
-- May 2024:   library-A          (repository-B dropped 5.6.0 on 2024-04-02)
```

**5. Graph reset** — bare `MATCH (n)` is rejected (`node-only MATCH requires an
id, label, or property predicate`); label-scoped works:

```cypher
MATCH (n:Package) DETACH DELETE n
```

## Temporal status

HydraDB has **no native temporal or versioned-graph capability** (established in
the smoke test: `SET` overwrites in place, `read_epoch` is explicitly "not a
storage snapshot selector", zero temporal syntax in `src/`).

**What is missing, precisely:** a temporal predicate cannot be pushed into a
multi-hop traversal. This is rejected —

```cypher
MATCH (r:Repository)-[e:DEPENDS_ON*1..3]->(x {id: 11}) WHERE e.observed_from <= 20240331 ...
-- variable-length relationship bindings are not executable in Query engine
```

**The application-level model that works** (validated, `4d`): put
`observed_from` / `observed_to` on every `DEPENDS_ON` edge, then

1. HydraDB resolves the CVE to affected package-version nodes;
2. HydraDB walks reverse reachability with `algo.SSpaths` and returns whole
   paths — **relationship properties come back on the path objects**, which is
   what makes this viable;
3. the application applies the interval test across the edges of each path.

Only step 3 leaves the database, and it is a few lines. HydraDB remains the
core graph store. Measured output:

```
exposed during March 2024:
  repository-A -> library-A@1.0.0 -> xz-utils@5.6.0
  repository-B -> xz-utils@5.6.0
  repository-D -> xz-utils@5.6.1

exposed during May 2024:
  repository-A -> library-A@1.0.0 -> xz-utils@5.6.0
  repository-D -> xz-utils@5.6.1
```

repository-B correctly drops out of the May window. repository-C never appears.

**Open modeling decision:** "exposed during March 2024" currently means "depended
on an affected version during that window". It does not yet incorporate the
disclosure date (`published_on = 20240329`) or when the backdoor actually
shipped. Those are different questions and you should pick one deliberately
before the demo — the `published_on` property is already on the `AFFECTS` edge.
