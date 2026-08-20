"""Minimal FastAPI surface over `BlastRadiusService`.

Routing and error translation only. No analysis, no caching beyond what the
service already holds.

    uvicorn api.main:app --port 8000
"""

import urllib.parse
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from neo4j.exceptions import ServiceUnavailable, SessionExpired

from blastradius import fleet

from .service import BlastRadiusService

service = BlastRadiusService()

START = fleet.start_script_hint()

# What a judge should see if HydraDB dies mid-demo. Every endpoint depends on
# it, so this is handled once, centrally, rather than per route.
UNAVAILABLE = {
    "error": "hydradb_unavailable",
    "message": f"HydraDB is not reachable at {fleet.HYDRA_URI}.",
    "recover": [
        START,
        "If it is already running but every query fails, the store may be "
        "wedged: docker rm -f hydradb && rm -rf /root/hydradb-data, then "
        f"{START}",
    ],
    "note": "No analysis is served from cache while HydraDB is down; the "
            "traversal is HydraDB's, so there is nothing to fall back on.",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        service.startup()
    except Exception as exc:                      # surfaced, never swallowed
        raise RuntimeError(
            f"blast-radius API cannot start.\n"
            f"  cause : {type(exc).__name__}: {exc}\n"
            f"  needs : HydraDB running at {fleet.HYDRA_URI}\n"
            f"  start : {START}\n"
            f"  or run: bash start_demo.sh   (starts HydraDB, API and UI)"
        ) from exc
    yield
    service.shutdown()


app = FastAPI(title="Supply Chain Blast Radius",
              description="HTTP adapter over the blastradius core. Dependency "
                          "path traversal is performed by HydraDB.",
              version="0.1.0", lifespan=lifespan)

# The Vite dev server runs on another port during development.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1):\d+",
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.exception_handler(ServiceUnavailable)
@app.exception_handler(SessionExpired)
async def hydradb_unavailable(request: Request, exc: Exception):
    """503 with actionable recovery text instead of a bare 500."""
    return JSONResponse(status_code=503,
                        content={**UNAVAILABLE, "detail": str(exc)})


@app.get("/api/health")
def health():
    try:
        return service.health()
    except (ServiceUnavailable, SessionExpired) as exc:
        return JSONResponse(status_code=503,
                            content={**UNAVAILABLE, "status": "unavailable",
                                     "detail": str(exc)})


@app.get("/api/summary")
def summary():
    return service.summary()


@app.get("/api/projects")
def projects():
    return service.projects()


@app.get("/api/projects/{coord:path}/paths")
def project_paths(coord: str):
    try:
        return service.paths(urllib.parse.unquote(coord))
    except KeyError:
        raise HTTPException(
            404, f"{coord!r} is not one of the analysed roots") from None


@app.get("/api/versions")
def versions():
    return service.versions()
