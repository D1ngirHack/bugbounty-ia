"""BugBounty AI — FastAPI backend.

Run (from backend/):  uvicorn app.main:app --host 0.0.0.0 --port 8000
"""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db
from .routers import findings, methodology, projects, reports, resources, scans, settings_api


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    # Backfill tidy per-project workspaces for projects created before this feature.
    try:
        for row in db.query("SELECT name FROM projects"):
            db.ensure_project_dirs(row["name"])
    except Exception:  # noqa: BLE001
        pass
    yield


app = FastAPI(title="BugBounty AI", version="1.2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # local tool; frontend dev server runs on another port
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(projects.router)
app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(methodology.router)
app.include_router(settings_api.router)
app.include_router(reports.router)
app.include_router(resources.router)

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
