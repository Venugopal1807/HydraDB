# Real Data Validation

Everything below was verified against live API responses on 2026-08-16. No
fabricated nodes, edges, versions, or advisories.

## Data source

Two independent public APIs, each doing one job:

| Source | Role | Verified |
|---|---|---|
| **deps.dev** (Google Open Source Insights) v3 | resolved dependency graphs | HTTP 200, real payloads |
| **OSV.dev** v1 | which exact versions are vulnerable | HTTP 200, real advisories |

Splitting them matters: the graph comes from one authority and the vulnerability
claim from another, so neither is asserted by us.

## API verification

**deps.dev — dependency graph**

```
GET https://api.deps.dev/v3/systems/{system}/packages/{name}/versions/{version}:dependencies
```

Verified with `npm/express/4.18.2` → HTTP 200, 14,951 bytes. Response shape:

```json
{"nodes": [{"versionKey": {"system":"NPM","name":"express","version":"4.18.2"},
            "bundled": false, "relation": "SELF", "errors": []}, ...],
 "edges": [{"fromNode": 0, "toNode": 1, "requirement": "~1.3.8"}, ...],
 "error": ""}
```

This answers the four questions directly:

1. **Retrieval** — one GET per root package version.
2. **Resolved versions — yes.** Every node carries a concrete resolved
   `version` (`accepts@1.3.8`), not a range. The range is on the *edge* as
   `requirement`. This is exactly the Repository → PackageVersion →
   PackageVersion shape we need.
3. **Ecosystems** — probed by live request: `npm` ✅, `pypi` ✅, `cargo` ✅,
   `go` / `maven` / `nuget` returned 404 *for the specific name probed*, which
   proves the name is absent, not the ecosystem. `system` values are uppercase
   in responses (`NPM`), lowercase in request paths.
4. **Sufficient to build our schema — yes.** `nodes` + `edges` is already a DAG
   with resolved versions. `edges` gives in-degree directly, so diamonds are
   detectable without any inference on our part.

**OSV.dev — vulnerability data**

```
GET  https://api.osv.dev/v1/vulns/{id}
POST https://api.osv.dev/v1/querybatch     {"queries":[{"package":{"ecosystem":"npm","name":...},"version":...}]}
```

`querybatch` is the important one: it answers "is this *exact resolved version*
vulnerable" for up to 100 packages per call. We never interpret version ranges
ourselves — OSV does the matching.

Rate limits: the OSV FAQ states plainly *"No. Currently there is not a limit on
the API."*

## Ecosystem selected

**npm.** No pivot needed — it was the first choice and it worked. Dependency
graphs are deep, resolution is deterministic, and OSV coverage is excellent.
PyPI was not needed as a fallback.

## Package/CVE selected

**PIVOT AWAY FROM xz-utils — and the data says why unambiguously.**

CVE-2024-3094's OSV record has **no `package` field at all.** Its only
`affected` entry is a GIT range:

```json
{"ranges": [{"type": "GIT", "repo": "https://github.com/tukaani-project/xz",
             "events": [{"introduced": "2d7d862e3ffa..."},
                        {"last_affected": "fd1b975b7851..."}]}],
 "versions": ["5.6.0", "5.6.1", "v5.6.1", "v5.6.0"]}
```

It is **ecosystem-less** — a source-tree vulnerability with no package
coordinate in npm, PyPI, Cargo, Go, Maven or NuGet. There is nothing to join a
dependency graph to.

There *is* an npm package literally named `xz-utils`, and it is a trap: three
versions, and deps.dev reports `{"dependentCount": 0, "directDependentCount": 0,
"indirectDependentCount": 0}`. **Zero dependents.** Building a demo on it would
be fabrication.

**Selected instead: CVE-2024-4067 — ReDoS in `micromatch`.**

## Real dependency graph

Five real npm roots, fetched live, forming the fleet:

| Root (fleet member) | Nodes | Edges | Reaches micromatch@3.1.10 |
|---|---|---|---|
| `gulp@4.0.2` | 333 | 576 | **yes — 6 distinct paths** |
| `jest@26.6.3` | 482 | 917 | **yes — 40+ paths (bound hit)** |
| `webpack@4.46.0` | 379 | 667 | **yes — 3 paths** |
| `express@4.18.2` | 71 | 128 | **no** |
| `eslint@7.32.0` | 119 | 144 | **no** |

The two negatives are as valuable as the positives — they are real, they are
not staged, and they prove the query discriminates.

## Genuine diamond found

**Yes.** Diamonds are not rare in real npm data: in `express@4.18.2` alone,
**31 of 71 nodes have 2 or more distinct parents.**

The headline diamond — `gulp@4.0.2` reaching the vulnerable `micromatch@3.1.10`
**six independent ways**, actual output:

```
gulp@4.0.2 -> glob-watcher@5.0.5 -> anymatch@2.0.0 -> micromatch@3.1.10
gulp@4.0.2 -> gulp-cli@2.3.0 -> matchdep@2.0.0 -> micromatch@3.1.10
gulp@4.0.2 -> glob-watcher@5.0.5 -> chokidar@2.1.8 -> anymatch@2.0.0 -> micromatch@3.1.10
gulp@4.0.2 -> glob-watcher@5.0.5 -> chokidar@2.1.8 -> readdirp@2.2.1 -> micromatch@3.1.10
gulp@4.0.2 -> gulp-cli@2.3.0 -> liftoff@3.1.0 -> findup-sync@3.0.0 -> micromatch@3.1.10
gulp@4.0.2 -> gulp-cli@2.3.0 -> matchdep@2.0.0 -> findup-sync@2.0.0 -> micromatch@3.1.10
```

Six paths, three different lengths, through **two different major versions of
`findup-sync` (2.0.0 and 3.0.0)**. No one would invent that detail.

`webpack@4.46.0` is the sharpest narrative:

```
webpack@4.46.0 -> micromatch@3.1.10                                    <-- DIRECT
webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> chokidar@2.1.8 -> anymatch@2.0.0 -> micromatch@3.1.10
webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> chokidar@2.1.8 -> readdirp@2.2.1 -> micromatch@3.1.10
```

Bump the direct dependency — the obvious fix, the one a tree view shows you —
and **two 5-hop paths remain open.** That is the entire product thesis, in real
data, unprompted.

Backup diamond (verified, held in reserve): `react-scripts@4.0.3` → `semver@7.3.2`,
**13 distinct paths** across 1,946 nodes / 3,907 edges, CVE-2022-25883.

## Vulnerability data

**CVE-2024-4067** — ReDoS in `micromatch`. Retrieved from OSV as
`GHSA-952p-6rrq-rcjv`:

```
summary:   Regular Expression Denial of Service (ReDoS) in micromatch
aliases:   CVE-2024-4067
ecosystem: npm    package: micromatch
range:     SEMVER  events: [{"introduced": "0"}, {"fixed": "4.0.8"}]
severity:  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L  (MODERATE)
cwe:       CWE-1333
github_reviewed: true      nvd_published_at: 2024-05-14
```

**Affected: all versions `< 4.0.8`. Fixed in 4.0.8.** The resolved version in
all three exposed roots is **`3.1.10`**, which is inside the affected range.

Sources: <https://nvd.nist.gov/vuln/detail/CVE-2024-4067> ·
<https://github.com/micromatch/micromatch/issues/243> · OSV record
`GHSA-952p-6rrq-rcjv`.

Backup: **CVE-2022-25883** (`GHSA-c2qf-rxjj-qqgw`), semver — three ranges,
`>=7.0.0 <7.5.2`, `>=6.0.0 <6.3.1`, `>=2.0.0-alpha <5.7.2`; resolved `7.3.2` is
affected. CVSS `A:H`, higher severity than micromatch.

## Why this dataset is suitable for the demo

1. **Every element is real and independently checkable.** A judge can curl the
   same two endpoints and reproduce the graph and the advisory.
2. **The multi-path insight appears without coaxing.** We did not select data to
   manufacture a diamond; we sampled ordinary popular packages and diamonds were
   everywhere.
3. **The webpack case is self-explaining** — a direct dependency *and* two deep
   transitive paths to the same vulnerable version. No narration required.
4. **It contains real negatives.** `express` and `eslint` are genuinely not
   exposed to this CVE. Nothing is staged.
5. **It is the right size.** ~1,400 node-versions and ~2,400 edges before
   dedup — enough to look real, small enough to seed in seconds.
6. **It exercises exactly the HydraDB primitive we verified**: bounded path
   enumeration with `pathCount`, many-source/many-target via `algo.MSpaths`.

## Data licensing / attribution requirements

| Item | Status |
|---|---|
| OSV.dev **code** | Apache 2.0 (verified: repo `LICENSE`) |
| GitHub Advisory Database (source of the GHSA records) | **CC-BY-4.0** (verified: `github/advisory-database` `LICENSE.md`) |
| OSV API rate limit | none currently (OSV FAQ, verbatim) |
| deps.dev data license | **NOT clearly stated** — see below |

**Honest gap:** the deps.dev docs and FAQ do not publish an explicit data
licence. They say only that license information shown "is not intended to be
legal advice," and link to Google's general Terms. There is a public BigQuery
dataset, which implies reuse is intended, but that is inference, not a licence
grant.

Recommended handling, in the repo README and on a demo slide:

> Dependency graph data from deps.dev (Google Open Source Insights).
> Vulnerability data from OSV.dev; GitHub Advisory Database records are used
> under CC-BY-4.0. This project is not affiliated with or endorsed by Google.

Concrete steps: (a) attribute both sources as above; (b) **do not redistribute a
bulk copy of deps.dev data** in the repo — commit a small cached fixture of only
the five roots, or fetch at demo time; (c) if you want certainty before
publishing, email `depsdev@google.com` — the FAQ lists it. For a hackathon demo
with attribution and no bulk redistribution, the risk is low.

Note also that the advisory text is CC-BY-4.0, so quoting the summary line on a
slide requires the attribution above — which you are giving anyway.

## Recommended dataset size

**Five roots, ~1,400 node-versions, ~2,400 edges** (before dedup; dedup will cut
this meaningfully since these trees share a lot).

Cache the five `:dependencies` responses to disk as JSON fixtures and seed
HydraDB from those. This makes the demo **offline-capable and deterministic** —
no live API call can fail on stage — while remaining genuinely real data. Do not
scale up for the demo; more roots add load time, not persuasion.

## Risks

1. **Path counts explode.** `jest@26.6.3` hit our 40-path cap at `maxLen=8`, and
   most of those paths are the same tail with different `@jest/core` prefixes —
   visually repetitive. *Mitigate: demo on `gulp` (6 clean, distinct paths) and
   `webpack` (3). Keep `jest` as the "and it scales" aside.*
2. **Bounded enumeration can look like completeness.** HydraDB's `maxLen` /
   `pathCount` truncate, and a truncated result is indistinguishable from "no
   more paths." *Mitigate: display the bound on screen; never claim exhaustive.*
3. **`micromatch` is MODERATE severity (ReDoS, availability-only).** A judge may
   find it less alarming than a backdoor. *Mitigate: the story is the graph
   structure, not the CVE's scariness. `semver` (CVSS `A:H`) is the backup if
   severity is challenged.*
4. **"Repository" is a stretch.** These roots are published npm packages, not
   repositories. *Mitigate: label the node type honestly — `:Project` or
   `:Application` — and say "each root is a real published package version
   standing in for a service." Do not claim they are private repos.*
5. **deps.dev licence ambiguity** (above). Low risk with attribution and no bulk
   redistribution.
6. **Resolved graphs can drift.** deps.dev may re-resolve as new versions
   publish. *Mitigate: the cached fixtures pin the demo.*
7. **Integer-id mapping.** HydraDB needs non-negative integer ids; a collision
   silently merges two package versions. *Mitigate: key on the full
   `name@version` coordinate, assert uniqueness at load.*

## Recommendation

**PIVOT CVE**

Keep npm. Keep the product thesis, which the real data supports better than the
synthetic fixture did. Drop xz-utils / CVE-2024-3094 — its OSV record carries no
package coordinate in any ecosystem, so it cannot be joined to a dependency
graph, and the same-named npm package has zero dependents.

Adopt **CVE-2024-4067 / `micromatch < 4.0.8`**, with `gulp@4.0.2` (6 paths) as
the hero case and `webpack@4.46.0` (direct + 2 transitive) as the closing
argument. Hold `CVE-2022-25883 / semver` in reserve.

Success criterion — *"can we obtain real, defensible dependency data containing a
genuine multiple-path exposure that HydraDB can enumerate?"* — **met.** The data
is real, reproducible from two public APIs, contains verified multi-path
exposure, and includes genuine negatives.
