"""
Design probe (not product code).

Two questions decide which Track 2A capability is defensible:

  Q1. Does algo.SPpaths/SSpaths actually enumerate MULTIPLE DISTINCT paths
      between a repository and a vulnerable package, or only a shortest one?
  Q2. Does algo.MSpaths really resolve many sources x many targets in ONE
      call, as the README claims?

Diamond fixture -- repository-A reaches xz-utils@5.6.0 two different ways:

    repository-A --> library-A --------------> xz-utils@5.6.0
    repository-A --> library-B --> library-C -> xz-utils@5.6.0
    repository-B ---------------------------> xz-utils@5.6.0
    repository-C ---------------------------> xz-utils@5.4.0   (unaffected)
"""

import os
from collections import Counter

from neo4j import GraphDatabase

URI = os.environ.get("HYDRA_URI", "bolt://127.0.0.1:7687")
TOKEN = os.environ.get("HYDRA_TOKEN", "local-development-token-32-bytes")

CVE = 1
XZ_540, XZ_560, XZ_561 = 10, 11, 12
LIB_A, LIB_B, LIB_C = 20, 21, 22
REPO_A, REPO_B, REPO_C = 30, 31, 32

NODES = [
    (CVE,    "Vulnerability", {"name": "CVE-2024-3094"}),
    (XZ_540, "Package", {"name": "xz-utils", "version": "5.4.0", "coord": "xz-utils@5.4.0"}),
    (XZ_560, "Package", {"name": "xz-utils", "version": "5.6.0", "coord": "xz-utils@5.6.0"}),
    (XZ_561, "Package", {"name": "xz-utils", "version": "5.6.1", "coord": "xz-utils@5.6.1"}),
    (LIB_A,  "Package", {"name": "library-A", "version": "1.0.0", "coord": "library-A@1.0.0"}),
    (LIB_B,  "Package", {"name": "library-B", "version": "2.0.0", "coord": "library-B@2.0.0"}),
    (LIB_C,  "Package", {"name": "library-C", "version": "3.0.0", "coord": "library-C@3.0.0"}),
    (REPO_A, "Repository", {"name": "repository-A"}),
    (REPO_B, "Repository", {"name": "repository-B"}),
    (REPO_C, "Repository", {"name": "repository-C"}),
]

EDGES = [
    (CVE, "AFFECTS", XZ_560), (CVE, "AFFECTS", XZ_561),
    (REPO_A, "DEPENDS_ON", LIB_A),   # path 1 leg 1
    (LIB_A,  "DEPENDS_ON", XZ_560),  # path 1 leg 2
    (REPO_A, "DEPENDS_ON", LIB_B),   # path 2 leg 1
    (LIB_B,  "DEPENDS_ON", LIB_C),   # path 2 leg 2
    (LIB_C,  "DEPENDS_ON", XZ_560),  # path 2 leg 3
    (REPO_B, "DEPENDS_ON", XZ_560),
    (REPO_C, "DEPENDS_ON", XZ_540),
]

NAME = {n[0]: n[2].get("coord", n[2]["name"]) for n in NODES}


def show(p):
    return " -> ".join(NAME[int(n.element_id)] for n in p.nodes)


with GraphDatabase.driver(URI, auth=("neo4j", TOKEN)) as driver:
    with driver.session(database="default") as s:
        for label in ("Vulnerability", "Package", "Repository"):
            s.run(f"MATCH (n:{label}) DETACH DELETE n").consume()
        for src, rtype, dst in EDGES:
            s.run(f"MERGE (a {{id: $s}})-[:{rtype}]->(b {{id: $d}})", s=src, d=dst).consume()
        for nid, label, props in NODES:
            assigns = ", ".join(f"n.{k} = ${k}" for k in props)
            s.run(f"MATCH (n {{id: $id}}) SET n:{label}, {assigns}", id=nid, **props).consume()
        print("fixture built\n")

        # ------------------------------------------------------------------
        print("Q1. algo.SPpaths repository-A -> xz-utils@5.6.0, pathCount=10")
        print("=" * 68)
        rows = list(s.run(
            "CALL algo.SPpaths({sourceNode: $s, targetNode: $t, "
            "relTypes: ['DEPENDS_ON'], relDirection: 'outgoing', "
            "maxLen: 6, pathCount: 10}) YIELD path RETURN path",
            s=REPO_A, t=XZ_560))
        for r in rows:
            print(f"   {show(r['path'])}")
        print(f"   => {len(rows)} distinct path(s)\n")

        # ------------------------------------------------------------------
        print("Q2. algo.MSpaths, many repositories x vulnerable versions, ONE call")
        print("=" * 68)
        try:
            ms = list(s.run(
                "CALL algo.MSpaths({sourceLabel: 'Repository', sourceProperty: 'name', "
                "sourceValues: $repos, targetLabel: 'Package', targetProperty: 'coord', "
                "targetValues: $pkgs, relTypes: ['DEPENDS_ON'], relDirection: 'outgoing', "
                "maxLen: 6, pathCount: 10, resultLimit: 100}) YIELD path RETURN path",
                repos=["repository-A", "repository-B", "repository-C"],
                pkgs=["xz-utils@5.6.0", "xz-utils@5.6.1"]))
            for r in ms:
                print(f"   {show(r['path'])}")
            print(f"   => {len(ms)} path(s) from a single MSpaths call\n")
        except Exception as exc:
            msg = str(exc)
            detail = msg.split("{message:")[-1].split("} {")[0].strip()
            ms = []
            print(f"   REJECTED: {detail}\n")

        # ------------------------------------------------------------------
        print("Q3. chokepoint analysis over the returned paths")
        print("=" * 68)
        source = ms if ms else rows
        per_repo = {}
        for r in source:
            ids = [int(n.element_id) for n in r["path"].nodes]
            per_repo.setdefault(ids[0], []).append(ids)
        for repo, paths in sorted(per_repo.items()):
            print(f"   {NAME[repo]}: {len(paths)} exposure path(s)")
            # a chokepoint is an intermediate node present on EVERY path
            inter = [set(p[1:-1]) for p in paths]
            choke = set.intersection(*inter) if inter and all(inter) else set()
            if len(paths) > 1:
                if choke:
                    print(f"      chokepoint -> fixing {[NAME[c] for c in choke]} "
                          f"closes all {len(paths)} paths")
                else:
                    print(f"      NO single chokepoint -- {len(paths)} independent "
                          f"paths must each be fixed")
