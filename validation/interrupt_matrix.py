"""Interrupt ingestion at a chosen edge batch, from a genuinely EMPTY store.

The in-suite version of this check (tests/test_ingest_integrity.py) runs against
a pre-damaged store so it stays fast. This harness is the stricter form: the
caller wipes the HydraDB store before each invocation, so what happens here is a
true interruption of a real ingest into an empty database. Ingest is not
transactional -- HydraDB rejects explicit transactions -- so the partial writes
persist exactly as they would after a Ctrl-C, an OOM, or a server-side timeout.

Run the whole matrix (as root, in WSL, from the repo root):

    for B in 0 1 2 3 4; do
        docker rm -f hydradb >/dev/null 2>&1
        rm -rf /root/hydradb-data
        bash start_hydradb.sh >/dev/null 2>&1
        ~/hydra-venv/bin/python validation/interrupt_matrix.py $B
    done

Every case must report [ok] on all four checks.
"""
import pathlib
import subprocess
import sys

REPO = str(pathlib.Path(__file__).resolve().parent.parent)
sys.path.insert(0, REPO)
from blastradius import analyze, model, store  # noqa

FAIL_AT = int(sys.argv[1])


class Boom(RuntimeError):
    pass


class InterruptingSession:
    """Passes everything through until the Nth DEPENDS_ON batch, then dies."""

    def __init__(self, sess, fail_at):
        self._sess = sess
        self._fail_at = fail_at
        self.edge_batches = 0

    def run(self, query, **kw):
        if query is store.CREATE_DEPENDS_ON or "CREATE (a)-[:DEPENDS_ON]->(b)" in query:
            if self.edge_batches == self._fail_at:
                raise Boom(f"simulated crash on edge batch {self._fail_at}")
            self.edge_batches += 1
        return self._sess.run(query, **kw)


graph = model.load_graph()
total_edges = len(graph.edge_rows)
written = min(FAIL_AT * store.BATCH, total_edges)
pct = 100.0 * written / total_edges

print(f"--- interrupt on edge batch {FAIL_AT}: "
      f"~{written}/{total_edges} edges written ({pct:.0f}%) ---")

with store.connect() as drv, store.session(drv) as sess:
    before = store.counts(sess)
    assert before["packages"] == 0, f"store was not empty: {before}"

    try:
        store.ingest(InterruptingSession(sess, FAIL_AT), graph)
        print("  RESULT: ingest did NOT raise  <-- unexpected")
    except Boom as exc:
        print(f"  ingest interrupted: {exc}")

    held = store.counts(sess)
    print(f"  store now: {held}")

    # 1. verify_complete must fail
    try:
        store.verify_complete(sess, graph)
        print("  [FAIL] verify_complete() PASSED on a partial graph")
        sys.exit(1)
    except store.IngestIncomplete as exc:
        msg = str(exc)
        clear = ("does not match the source model" in msg
                 and "under-report" in msg and "depends_on" in msg)
        print(f"  [ok] verify_complete raised; message identifies incompleteness: "
              f"{clear}")
        print(f"       {msg[:150]}")

    # 2. what the analysis WOULD have said, if it had been allowed to run.
    #    A second guard may fire first: ingest() writes AFFECTS last, so an
    #    interruption during the edge phase also leaves the CVE unlinked and
    #    analyse() refuses on its own.
    try:
        would_be = analyze.analyse(sess)
        wp = would_be.for_project("webpack@4.46.0")
        print(f"  [info] suppressed wrong answer: webpack={wp.path_count} paths "
              f"({wp.status}, exact={wp.exact}), fleet "
              f"{len(would_be.exposed)} EXPOSED / {len(would_be.not_exposed)} NOT")
    except ValueError as exc:
        print(f"  [ok] second guard also fired: analyse() refused -- {exc}")

# 3. the CLI itself must refuse, on both paths
for argv in (["--no-ingest"], []):
    proc = subprocess.run(
        [sys.executable, "-m", "blastradius"] + argv,
        cwd=REPO, capture_output=True, text=True)
    leaked = "Exposure paths" in proc.stdout
    label = f"CLI {' '.join(argv) or '(default, re-ingests)'}"
    if argv == ["--no-ingest"]:
        ok = proc.returncode != 0 and not leaked
        print(f"  [{'ok' if ok else 'FAIL'}] {label}: exit={proc.returncode}, "
              f"exposure report emitted={leaked}")
        if not ok:
            sys.exit(1)
    else:
        # the default path repairs the graph additively and should then work
        print(f"  [info] {label}: exit={proc.returncode}, "
              f"exposure report emitted={leaked}")

# 4. after repair, normal analysis works again
with store.connect() as drv, store.session(drv) as sess:
    store.ingest(sess, graph)
    store.verify_complete(sess, graph)
    r = analyze.analyse(sess)
    wp = r.for_project("webpack@4.46.0")
    print(f"  [ok] restored: counts={store.counts(sess)} webpack={wp.path_count} "
          f"exact={wp.exact}")
