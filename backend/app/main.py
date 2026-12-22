"""BugBounty AI — FastAPI backend.

Run (from backend/):  uvicorn app.main:app --host 127.0.0.1 --port 8000
"""
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import agent, browser, db, runner
from .routers import browser as browser_api
from .routers import code, findings, insights, integrations, methodology, projects, reports, resources, scans, settings_api


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    agent.mark_interrupted()
    browser.mark_interrupted()
    try:
        db.seal_existing()  # secrets saved before the key was configured, also in backups
    except db.SettingsLocked:
        pass  # wrong or missing key: leave everything as it is; the app reports it when used
    # Backfill tidy per-project workspaces for projects created before this feature.
    try:
        for row in db.query("SELECT name FROM projects"):
            db.ensure_project_dirs(row["name"])
    except Exception:  # noqa: BLE001
        pass
    # Backfill old findings: pasos con expected/proxy/screenshot y consejo de envío si faltaba.
    try:
        agent.backfill_findings()
    except Exception:  # noqa: BLE001
        pass
    yield
    await runner.stop_all()
    await browser.close_all()


app = FastAPI(title="BugBounty AI", version="1.3.0", lifespan=lifespan)


@app.exception_handler(db.SettingsLocked)
async def settings_locked(request, exc):
    return JSONResponse(status_code=503, content={
        "detail": db.SettingsLocked.MESSAGE
    })

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _is_local_request(headers) -> bool:
    """True only for requests made by the app itself (or a local non-browser client).

    The API has no login and can run programs, so other websites must not reach it:
    - Host must be loopback (stops DNS rebinding and access through the LAN address).
    - Origin, when sent, must match Host (stops cross-origin requests and CSRF).
    - Browsers flag cross-site requests that carry no Origin in Sec-Fetch-Site.
    The Vite dev proxy forwards the original Host, so port 5173 passes too.
    """
    host = headers.get("host", "").lower()
    try:
        if urlsplit(f"//{host}").hostname not in LOCAL_HOSTS:
            return False
    except ValueError:
        return False
    origin = headers.get("origin")
    if origin is not None and origin.lower() != f"http://{host}":
        return False
    return headers.get("sec-fetch-site") != "cross-site"


@app.middleware("http")
async def local_only(request, call_next):
    path = request.url.path
    # A link from another site may open the SPA itself, but never the API.
    headers = dict(request.headers)
    if not path.startswith("/api"):
        headers.pop("sec-fetch-site", None)
        headers.pop("origin", None)
    if not _is_local_request(headers):
        return JSONResponse({"detail": "Petición rechazada: la app solo admite acceso local."}, 403)
    return await call_next(request)


app.include_router(projects.router)
app.include_router(scans.router)
app.include_router(browser_api.router)
app.include_router(findings.router)
app.include_router(methodology.router)
app.include_router(settings_api.router)
app.include_router(reports.router)
app.include_router(resources.router)
app.include_router(code.router)
app.include_router(insights.router)
app.include_router(integrations.router)

# In production (built frontend), serve the SPA from the same process.
DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if DIST.exists():
    assets = DIST / "assets"
    if assets.exists():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa_fallback(full_path: str):
        """Serve static files from dist and fall back to index.html for client-side routes."""
        if full_path.startswith("api/") or full_path == "api":
            raise HTTPException(404, "Not found")
        if full_path:
            candidate = (DIST / full_path).resolve()
            try:
                candidate.relative_to(DIST.resolve())
            except ValueError:
                raise HTTPException(404, "Not found")
            if candidate.is_file():
                return FileResponse(str(candidate))
        return FileResponse(str(DIST / "index.html"))
