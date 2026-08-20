"""The subject of the analysis: one advisory, one fleet of real npm projects.

Every coordinate here is a real, published npm package version and a real
advisory id. Nothing in this module asserts a *relationship* -- the dependency
graph comes from deps.dev and the vulnerability claim comes from OSV.dev. See
`fetch.py`.
"""

import os
import pathlib

# --- what we are looking for -------------------------------------------------

CVE_ID = "CVE-2024-4067"
# OSV's canonical record for that CVE. CVE ids are aliases in OSV; the GHSA id
# is the primary key, and `fetch.py` asserts the alias link rather than
# assuming it.
ADVISORY_ID = "GHSA-952p-6rrq-rcjv"

ECOSYSTEM = "npm"

# --- where we are looking ----------------------------------------------------

# Five real npm package/version roots. Each is a published package version whose
# resolved dependency graph deps.dev returned -- the same shape a lockfile
# produces. They are NOT deployed applications or repositories, and nothing here
# should describe them as such. Three are exposed to CVE-2024-4067 and two are
# not; the negatives are part of the fixture on purpose.
FLEET = (
    ("gulp", "4.0.2"),
    ("jest", "26.6.3"),
    ("webpack", "4.46.0"),
    ("express", "4.18.2"),
    ("eslint", "7.32.0"),
)

# The case the product exists to make: a direct dependency on the vulnerable
# version *and* two deeper transitive paths to the same version. Bumping the
# direct dependency -- the fix a tree view suggests -- leaves two paths open.
HERO_PROJECT = ("webpack", "4.46.0")

# --- traversal bounds --------------------------------------------------------

# HydraDB's path procedures are bounded twice over, by hop count and by number
# of paths returned, and *neither* bound announces itself. `traversal.PathSet`
# establishes exactness rather than assuming it; see the note there. These are
# only defaults -- they do not license any claim on their own.
MAX_PATH_LEN = 8
MAX_PATH_COUNT = 64

# --- connection --------------------------------------------------------------

HYDRA_URI = os.environ.get("HYDRA_URI", "bolt://127.0.0.1:7687")
HYDRA_TOKEN = os.environ.get("HYDRA_TOKEN", "local-development-token-32-bytes")
HYDRA_DATABASE = os.environ.get("HYDRA_DB", "default")

# --- fixtures ----------------------------------------------------------------

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
DEPSDEV_DIR = FIXTURES / "depsdev"
OSV_DIR = FIXTURES / "osv"


def start_script_hint(script=None) -> str:
    """The command that starts HydraDB, phrased so it is always runnable.

    In a source checkout or editable install the script sits next to the
    package and can be named by absolute path. Installed from a wheel it is not
    shipped at all, so naming the path would send the reader to a file that
    does not exist -- point them at the checkout instead.
    """
    if script is None:
        script = pathlib.Path(__file__).resolve().parent.parent / "start_hydradb.sh"
    if pathlib.Path(script).exists():
        return f"bash {script}"
    return "bash start_hydradb.sh   (from the project checkout)"


def coord(name: str, version: str) -> str:
    """The one true key for a package version: `name@version`."""
    return f"{name}@{version}"


def fixture_name(name: str, version: str) -> str:
    """Filesystem-safe fixture filename for an npm coordinate.

    Scoped packages (`@babel/core`) contain a slash, so it is escaped rather
    than allowed to create a directory.
    """
    return f"{ECOSYSTEM}__{name.replace('/', '%2F')}__{version}.json"
