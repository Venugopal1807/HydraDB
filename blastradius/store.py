"""HydraDB connection and ingestion.

Writes only. Nothing here walks the graph -- see `traversal.py`.

HydraDB's Cypher is a deliberate subset, and the accepted write forms are
narrow. The three that work, established by probing the running node:

  * batched node upsert   UNWIND $rows AS r MERGE (n {id: r.id}) SET n:Label, ...
                          (exactly one SET label per statement)
  * batched edge create   UNWIND $rows AS r MATCH (a:L {id: r.s}), (b:L {id: r.d})
                          CREATE (a)-[:TYPE]->(b)
                          (idempotent: re-running does not duplicate the edge;
                           relationship properties are not accepted in this form)
  * single-statement SET  MATCH (n {id: $id}) SET n:Label, n.k = $v
                          (no RETURN may follow a write)

Explicit transactions are rejected -- "use auto-commit RUN queries" -- so every
statement here is auto-commit.
"""

from neo4j import GraphDatabase

from . import fleet

LABELS = ("Vulnerability", "Package", "Project")
BATCH = 400

UPSERT_PACKAGES = (
    "UNWIND $rows AS r MERGE (n {id: r.id}) "
    "SET n:Package, n.coord = r.coord, n.name = r.name, "
    "n.version = r.version, n.ecosystem = r.ecosystem")

CREATE_DEPENDS_ON = (
    "UNWIND $rows AS r MATCH (a:Package {id: r.s}), (b:Package {id: r.d}) "
    "CREATE (a)-[:DEPENDS_ON]->(b)")

UPSERT_VULNERABILITY = (
    "UNWIND $rows AS r MERGE (n {id: r.id}) "
    "SET n:Vulnerability, n.cve = r.cve, n.advisory_id = r.advisory_id, "
    "n.summary = r.summary, n.severity = r.severity")

CREATE_AFFECTS = (
    "UNWIND $rows AS r MATCH (v:Vulnerability {id: r.v}), (p:Package {id: r.p}) "
    "CREATE (v)-[:AFFECTS]->(p)")


def connect():
    """Open a driver against the HydraDB node. Caller closes it."""
    driver = GraphDatabase.driver(fleet.HYDRA_URI,
                                  auth=("neo4j", fleet.HYDRA_TOKEN))
    driver.verify_connectivity()
    return driver


def session(driver):
    return driver.session(database=fleet.HYDRA_DATABASE)


class IngestIncomplete(RuntimeError):
    """HydraDB does not hold the graph the source model describes.

    Raised when ingestion was interrupted, when a concurrent writer changed the
    graph, or when the store holds data from a different dataset. Analysis must
    never run against such a graph: it would report a smaller blast radius with
    no indication anything was wrong.
    """


def reset(sess) -> None:
    """Drop everything this project owns. Opt-in only -- see `ingest`.

    A bare `MATCH (n)` is rejected ("node-only MATCH requires an id, label, or
    property predicate"), so the delete is label-scoped. Note this leaves any
    node that does not carry one of `LABELS`.

    This is expensive and *unreliable*: `DETACH DELETE` over ~900 packages and
    ~1800 edges takes 3-32s depending on the store's compaction state, against
    HydraDB's non-configurable 30s query timeout. Measured over four runs on a
    populated store: 5.5s, 32.5s, 30.6s (timed out), 3.1s.

    So this is a convenience, not a recovery mechanism. To reliably rebuild,
    delete the store directory and restart the node -- see start_hydradb.sh.
    """
    for label in LABELS:
        sess.run(f"MATCH (n:{label}) DETACH DELETE n").consume()


def expected_counts(graph) -> dict:
    """What HydraDB must hold, derived from the source model alone.

    Deliberately computed from the fixtures-backed `model.Graph` and never from
    the database, so the integrity check has an independent expectation to
    compare against.
    """
    return {"packages": len(graph.packages),
            "projects": len(graph.roots),
            "depends_on": len(graph.depends_on),
            "affects": len(graph.affects)}


def verify_complete(sess, graph) -> dict:
    """Assert HydraDB holds exactly the source model. Raises `IngestIncomplete`.

    Every write here is idempotent, so a *complete* ingest is detectable by
    counting: a partial one is short, and a foreign or stale one is long.
    """
    expected = expected_counts(graph)
    held = counts(sess)
    if held != expected:
        diff = ", ".join(
            f"{k}: expected {expected[k]}, found {held[k]}"
            for k in sorted(expected) if held[k] != expected[k])
        raise IngestIncomplete(
            f"HydraDB does not match the source model ({diff}). "
            "Analysis refused -- it would under-report exposure. "
            "Re-run ingestion, or `python -m blastradius report --reset` to "
            "rebuild the graph from scratch.")
    return held


def ingest(sess, graph, log=None, reset_first: bool = False) -> dict:
    """Load a `model.Graph` into HydraDB, then verify it landed completely.

    `reset_first` is off by default. Every statement below is idempotent -- the
    node upsert MERGEs by id, and HydraDB's `UNWIND ... CREATE` for
    relationships does not duplicate an edge that already exists -- so
    re-ingesting the same model converges on the same graph without deleting
    anything first. That matters: `reset()` costs ~24s against HydraDB's 30s
    query timeout, so making it automatic meant the second run of the day was a
    coin flip.

    Pass `reset_first=True` to rebuild from scratch, e.g. after changing the
    fleet.
    """
    def say(msg):
        if log:
            log(msg)

    if reset_first:
        say("  resetting existing graph (slow: DETACH DELETE)")
        reset(sess)

    rows = graph.node_rows
    for i in range(0, len(rows), BATCH):
        sess.run(UPSERT_PACKAGES, rows=rows[i:i + BATCH]).consume()
    say(f"  {len(rows)} package versions")

    # Fleet roots carry a second label so the analysis can ask HydraDB which
    # roots to scan rather than being told by the application. `:Project` is the
    # label name for the npm package/version roots -- it does not imply a
    # deployed application or repository.
    for pkg in graph.roots.values():
        sess.run("MATCH (n {id: $id}) SET n:Project", id=pkg.id).consume()
    say(f"  {len(graph.roots)} of them also labelled :Project")

    edges = graph.edge_rows
    for i in range(0, len(edges), BATCH):
        sess.run(CREATE_DEPENDS_ON, rows=edges[i:i + BATCH]).consume()
    say(f"  {len(edges)} DEPENDS_ON edges")

    vuln = graph.vulnerability
    sess.run(UPSERT_VULNERABILITY, rows=[{
        "id": vuln.id, "cve": vuln.cve, "advisory_id": vuln.advisory_id,
        "summary": vuln.summary, "severity": vuln.severity}]).consume()

    sess.run(CREATE_AFFECTS, rows=[{"v": vuln.id, "p": graph.packages[c].id}
                                   for c in sorted(graph.affects)]).consume()
    say(f"  {vuln.cve} AFFECTS {len(graph.affects)} version(s)")

    # Counted out of HydraDB and compared against the model. An interrupted
    # ingest fails here rather than silently producing a smaller blast radius.
    held = verify_complete(sess, graph)
    say(f"  verified: {held}")
    return held


# --- read-back helpers -------------------------------------------------------
# Single-hop lookups only. These resolve *which* nodes to traverse between; the
# traversal itself is `traversal.py`.

def affected_versions(sess, cve: str):
    """The exact package versions the advisory affects, straight from the graph."""
    return [{"id": r["id"], "coord": r["coord"], "name": r["name"],
             "version": r["version"]}
            for r in sess.run(
                "MATCH (v:Vulnerability {cve: $cve})-[:AFFECTS]->(p:Package) "
                "RETURN p.id AS id, p.coord AS coord, p.name AS name, "
                "p.version AS version ORDER BY p.coord", cve=cve)]


def projects(sess):
    """The fleet, as HydraDB holds it."""
    return [{"id": r["id"], "coord": r["coord"], "name": r["name"],
             "version": r["version"]}
            for r in sess.run(
                "MATCH (p:Project) RETURN p.id AS id, p.coord AS coord, "
                "p.name AS name, p.version AS version ORDER BY p.coord")]


def counts(sess) -> dict:
    def one(query):
        return sess.run(query).single()["c"]

    return {
        "packages": one("MATCH (p:Package) RETURN count(*) AS c"),
        "projects": one("MATCH (p:Project) RETURN count(*) AS c"),
        "depends_on": one(
            "MATCH (a:Package)-[:DEPENDS_ON]->(b:Package) RETURN count(*) AS c"),
        "affects": one(
            "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Package) RETURN count(*) AS c"),
    }
