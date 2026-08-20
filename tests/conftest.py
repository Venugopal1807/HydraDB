"""Shared fixtures.

The graph is ingested into HydraDB once per session and every test reads that
one graph, so the tests exercise the same path the CLI does.
"""

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from blastradius import analyze, fleet, model, store  # noqa: E402


@pytest.fixture(scope="session")
def graph():
    """The model built from cached real fixtures, before it reaches HydraDB."""
    return model.load_graph()


@pytest.fixture(scope="session")
def driver():
    try:
        d = store.connect()
    except Exception as exc:
        pytest.skip(f"no HydraDB node at {fleet.HYDRA_URI}: {exc}")
    yield d
    d.close()


@pytest.fixture(scope="session")
def sess(driver, graph):
    """A session against a freshly ingested graph."""
    with store.session(driver) as s:
        store.ingest(s, graph)
        yield s


@pytest.fixture(scope="session")
def radius(sess):
    return analyze.analyse(sess)
