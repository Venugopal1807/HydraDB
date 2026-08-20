"""
HydraDB smoke test - minimal package dependency graph PoC.

Models:
    Package A --depends_on--> Package B --depends_on--> Package C

Uses the Neo4j Python driver over Bolt, which is HydraDB's documented client
path (README "Querying": Neo4j drivers over Bolt 5.x).

Run:  python poc.py
"""

import os
import sys

from neo4j import GraphDatabase

URI = os.environ.get("HYDRA_URI", "bolt://127.0.0.1:7687")
TOKEN = os.environ.get("HYDRA_TOKEN", "local-development-token-32-bytes")
DATABASE = os.environ.get("HYDRA_DB", "default")

# HydraDB node ids are non-negative integers (cypher-compat.md, "Values and
# parameters"). The human-readable name is a normal property.
A, B, C = 101, 102, 103

results = []


def step(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))


def main():
    with GraphDatabase.driver(URI, auth=("neo4j", TOKEN)) as driver:
        driver.verify_connectivity()
        print(f"connected to {URI}\n")

        with driver.session(database=DATABASE) as s:
            # ---------------------------------------------------------------
            # 0. clean slate for these three ids
            # ---------------------------------------------------------------
            for pid in (A, B, C):
                s.run("MATCH (n {id: $id}) DETACH DELETE n", id=pid).consume()

            # ---------------------------------------------------------------
            # 1 + 2. Insert the three nodes and the two dependency edges.
            #
            # HydraDB's CREATE takes relationship paths and sets properties on
            # the endpoints, so each statement writes two nodes and one edge.
            # The second statement MERGEs so that Package B, already created by
            # the first, is matched on its id rather than duplicated.
            # ---------------------------------------------------------------
            s.run(
                "CREATE (a:Package {id: $a, name: 'package-a', version: '1.0.0'})"
                "-[:DEPENDS_ON {constraint: '^2.0.0'}]->"
                "(b:Package {id: $b, name: 'package-b', version: '2.0.0'})",
                a=A, b=B,
            ).consume()

            s.run(
                "MERGE (b:Package {id: $b})"
                "-[:DEPENDS_ON {constraint: '^3.0.0'}]->"
                "(c:Package {id: $c})",
                b=B, c=C,
            ).consume()

            # MERGE matches on id only, so C's descriptive properties are set
            # by a following MATCH ... SET.
            s.run(
                "MATCH (c {id: $c}) SET c:Package, c.name = 'package-c', c.version = '3.0.0'",
                c=C,
            ).consume()

            rows = list(s.run(
                "MATCH (p:Package) WHERE p.id >= $lo AND p.id <= $hi "
                "RETURN p.id AS id, p.name AS name, p.version AS version ORDER BY id",
                lo=A, hi=C,
            ))
            step("1. insert three package nodes",
                 len(rows) == 3,
                 f"{[(r['id'], r['name'], r['version']) for r in rows]}")

            edges = list(s.run(
                "MATCH (p:Package)-[r:DEPENDS_ON]->(q:Package) "
                "RETURN p.name AS src, q.name AS dst, r.constraint AS constraint "
                "ORDER BY src",
            ))
            step("2. insert two dependency edges",
                 len(edges) == 2,
                 f"{[(e['src'], '->', e['dst'], e['constraint']) for e in edges]}")

            # ---------------------------------------------------------------
            # 3. Retrieve Package C
            # ---------------------------------------------------------------
            c_row = s.run(
                "MATCH (c:Package {id: $c}) RETURN c.id AS id, c.name AS name, "
                "c.version AS version",
                c=C,
            ).single()
            step("3. retrieve Package C",
                 c_row is not None and c_row["name"] == "package-c",
                 f"{dict(c_row) if c_row else None}")

            # ---------------------------------------------------------------
            # 4. Which packages depend on C? (reverse edge traversal, 1 hop)
            # ---------------------------------------------------------------
            direct = list(s.run(
                "MATCH (p:Package)-[:DEPENDS_ON]->(c {id: $c}) "
                "RETURN p.name AS name ORDER BY name",
                c=C,
            ))
            step("4a. direct dependents of C",
                 [r["name"] for r in direct] == ["package-b"],
                 f"{[r['name'] for r in direct]}")

            # Transitive dependents: everything that reaches C.
            #
            # NOTE: the obvious query
            #     MATCH (p:Package)-[:DEPENDS_ON*1..3]->(c {id: $c}) RETURN p.name
            # is REJECTED by HydraDB:
            #     "variable-length MATCH requires a fixed source id"
            # Variable-length MATCH must be anchored on a fixed *source* id, so
            # reverse transitive closure is not expressible with MATCH at all.
            # The supported way is a path procedure walking incoming edges.
            transitive = list(s.run(
                "CALL algo.SSpaths({sourceNode: $c, relTypes: ['DEPENDS_ON'], "
                "relDirection: 'incoming', maxLen: 3, pathCount: 10}) "
                "YIELD path RETURN path",
                c=C,
            ))
            step("4b. transitive dependents of C (algo.SSpaths, incoming)",
                 len(transitive) >= 2,
                 f"{len(transitive)} inbound path(s) reaching package-c")

            # ---------------------------------------------------------------
            # 5. Traverse A -> B -> C
            # ---------------------------------------------------------------
            reach = list(s.run(
                "MATCH (a {id: $a})-[:DEPENDS_ON*1..2]->(v) "
                "RETURN v.name AS name, v.id AS id ORDER BY id",
                a=A,
            ))
            step("5a. variable-length traversal from A",
                 [r["name"] for r in reach] == ["package-b", "package-c"],
                 f"package-a -> {[r['name'] for r in reach]}")

            # Whole-path form via HydraDB's native path procedure.
            paths = list(s.run(
                "CALL algo.SPpaths({sourceNode: $a, targetNode: $c, "
                "relTypes: ['DEPENDS_ON'], relDirection: 'outgoing', "
                "maxLen: 3, pathCount: 5}) YIELD path RETURN path",
                a=A, c=C,
            ))
            step("5b. algo.SPpaths A -> C",
                 len(paths) >= 1,
                 f"{len(paths)} path(s) returned")

            # ---------------------------------------------------------------
            # 6. Print the dependency chain clearly
            # ---------------------------------------------------------------
            print("\n--- dependency chain ---")
            chain = list(s.run(
                "MATCH (p:Package)-[r:DEPENDS_ON]->(q:Package) "
                "RETURN p.name AS src, p.version AS sv, q.name AS dst, "
                "q.version AS dv, r.constraint AS constraint ORDER BY src",
            ))
            for e in chain:
                print(f"  {e['src']}@{e['sv']}  --depends_on[{e['constraint']}]-->  "
                      f"{e['dst']}@{e['dv']}")

            if paths:
                print("\n--- algo.SPpaths raw path object (A -> C) ---")
                print(f"  {paths[0]['path']}")

    print("\n" + "=" * 62)
    passed = sum(1 for _, ok, _ in results if ok)
    print(f"RESULT: {passed}/{len(results)} steps passed")
    print("=" * 62)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
