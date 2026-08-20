"""One command:

    blastradius            (or: python -m blastradius)

Ingests the cached real fixtures into HydraDB and prints the blast radius.
`fetch` refreshes the fixtures from the live APIs; everything else is offline.
"""

import argparse
import sys

from neo4j.exceptions import (AuthError, DatabaseError, ServiceUnavailable,
                              SessionExpired)

from . import analyze, fleet, model, report, store, traversal


class HydraUnavailable(SystemExit):
    """HydraDB is not reachable. Reported as guidance, not as a traceback."""

    def __init__(self, exc):
        super().__init__(
            f"HydraDB is not reachable at {fleet.HYDRA_URI}.\n"
            f"\n"
            f"Start it with:\n"
            f"    {fleet.start_script_hint()}\n"
            f"\n"
            f"Then run:\n"
            f"    blastradius\n"
            f"\n"
            f"If it is running on another host or port, set HYDRA_URI\n"
            f"(and HYDRA_TOKEN if the auth token differs).\n"
            f"\n"
            f"Underlying error: {type(exc).__name__}: "
            f"{str(exc).splitlines()[0] if str(exc) else exc}")


class HydraCannotWrite(SystemExit):
    """Reachable, answering reads, but every write fails.

    The store is wedged: killing or restarting a live node leaves SlateDB
    needing a conditional put the local-filesystem backend does not implement.
    `/readyz` still passes and reads still work, so the first sign is an
    opaque driver error part-way through ingestion. `start_demo.sh` probes for
    this before starting anything; the CLI has to recognise it after the fact,
    because it only surfaces once a write is attempted.

    Deliberately *not* suggesting `--reset`: reset is itself a write.
    """

    def __init__(self, exc):
        super().__init__(
            f"HydraDB is running at {fleet.HYDRA_URI} but cannot serve writes.\n"
            f"\n"
            f"  {type(exc).__name__}: "
            f"{str(exc).splitlines()[0] if str(exc) else exc}\n"
            f"\n"
            f"The store is wedged. This happens when the node is stopped,\n"
            f"killed or restarted while it holds a writer lease -- it still\n"
            f"reports READY and still answers reads, but no write can land.\n"
            f"\n"
            f"Recover by discarding the store. Everything rebuilds from the\n"
            f"cached fixtures in about a second, so no data is lost:\n"
            f"\n"
            f"    docker rm -f hydradb && rm -rf /root/hydradb-data\n"
            f"    {fleet.start_script_hint()}\n"
            f"\n"
            f"'--reset' cannot fix this -- it needs writes too.")


def connect_or_explain():
    """`store.connect()`, but a down database is guidance rather than a stack trace."""
    try:
        return store.connect()
    except (ServiceUnavailable, AuthError, OSError) as exc:
        raise HydraUnavailable(exc) from None


def run_or_explain(work):
    """Run `work()`, turning driver-level failures into guidance.

    A node that dies mid-run and a node that cannot write are different
    problems with different fixes, so they get different messages. Anything
    else -- `IngestIncomplete`, a bad `--cve` -- already carries its own
    explanation and is left alone.
    """
    try:
        return work()
    except (ServiceUnavailable, SessionExpired) as exc:
        # WriteServiceUnavailable subclasses ServiceUnavailable: the pool has
        # no writer, which is the wedged store rather than an absent node.
        if "write" in type(exc).__name__.lower():
            raise HydraCannotWrite(exc) from None
        raise HydraUnavailable(exc) from None
    except DatabaseError as exc:
        # HydraDB reports a wedged store as a bare "internal query execution
        # error"; the real cause is only in `docker logs`.
        raise HydraCannotWrite(exc) from None


def cmd_fetch(args) -> int:
    from . import fetch
    fetch.fetch_all()
    return 0


def cmd_ingest(args) -> int:
    graph = model.load_graph()
    with connect_or_explain() as driver, store.session(driver) as sess:
        print(f"ingesting into HydraDB at {fleet.HYDRA_URI}")
        written = run_or_explain(
            lambda: store.ingest(sess, graph, log=print,
                                 reset_first=args.reset))
        print(f"done: {written}")
    return 0


def cmd_report(args) -> int:
    if args.max_len > traversal.ENGINE_MAX_LEN:
        raise SystemExit(
            f"--max-len {args.max_len} exceeds HydraDB's admission limit of "
            f"{traversal.ENGINE_MAX_LEN}; the engine rejects deeper traversals.")

    graph = model.load_graph()
    with connect_or_explain() as driver, store.session(driver) as sess:
        def load_and_analyse():
            if args.no_ingest:
                # Still verify. A store left partial by an interrupted run
                # would otherwise be analysed as if it were the whole graph.
                store.verify_complete(sess, graph)
            else:
                store.ingest(sess, graph, reset_first=args.reset)
            return analyze.analyse(sess, cve=args.cve, max_len=args.max_len,
                                   path_count=args.path_count)

        radius = run_or_explain(load_and_analyse)
        print(report.render(radius, show_all=not args.hero_only,
                            max_paths_shown=args.max_shown))
    return 0 if radius.exposed else 1


def build_parser():
    p = argparse.ArgumentParser(
        prog="blastradius",
        description="Given a vulnerable package version, which real npm "
                    "package/version roots are exposed, and through how many "
                    "independent dependency paths? The graph traversal is "
                    "performed by HydraDB.")
    sub = p.add_subparsers(dest="command")

    r = sub.add_parser("report", help="ingest and print the blast radius "
                                      "(default)")
    r.add_argument("--cve", default=fleet.CVE_ID)
    r.add_argument("--max-len", type=int, default=fleet.MAX_PATH_LEN,
                   help=f"HydraDB traversal hop bound. Maximum "
                        f"{traversal.ENGINE_MAX_LEN} -- HydraDB's path "
                        f"procedure rejects anything deeper, and a count is "
                        f"only called exact once confirmed complete to that "
                        f"depth")
    r.add_argument("--path-count", type=int, default=fleet.MAX_PATH_COUNT,
                   help="HydraDB path-enumeration bound; reaching it makes the "
                        "result a lower bound rather than an exact count")
    r.add_argument("--hero-only", action="store_true",
                   help=f"only {fleet.coord(*fleet.HERO_PROJECT)}")
    r.add_argument("--max-shown", type=int, default=report.MAX_PATHS_SHOWN,
                   help="display cap on printed paths per project; does not "
                        "change the reported count")
    r.add_argument("--no-ingest", action="store_true",
                   help="analyse what is already in HydraDB (still verified)")
    r.add_argument("--reset", action="store_true",
                   help="wipe the graph before ingesting. Slow and unreliable: "
                        "DETACH DELETE takes 3-32s against HydraDB's 30s query "
                        "timeout and sometimes exceeds it. To rebuild reliably, "
                        "delete the store directory and restart the node")
    r.set_defaults(func=cmd_report)

    sub.add_parser("fetch", help="refresh fixtures from deps.dev and OSV.dev "
                                 "(needs network)").set_defaults(func=cmd_fetch)
    i = sub.add_parser("ingest", help="load fixtures into HydraDB and stop")
    i.add_argument("--reset", action="store_true",
                   help="wipe the graph first (slow; may exceed HydraDB's 30s "
                        "query timeout)")
    i.set_defaults(func=cmd_ingest)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-"):
        argv.insert(0, "report")  # bare `python -m blastradius` reports
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
