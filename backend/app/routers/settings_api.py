import asyncio

from fastapi import APIRouter, HTTPException

from .. import llm, runner, tools

router = APIRouter(prefix="/api", tags=["settings"])


@router.get("/settings")
def get_settings():
    return llm.public_settings()


@router.put("/settings")
def put_settings(body: dict):
    llm.save_settings(body)
    return llm.public_settings()


@router.post("/settings/test")
async def test_llm():
    if not llm.is_configured():
        return {"ok": False, "error": "No hay proveedor configurado (falta API key o URL de Ollama)."}
    return await llm.test_connection()


@router.get("/settings/ollama/models")
async def ollama_models(base_url: str = ""):
    """Lista los modelos descargados en Ollama (para el selector de Ajustes)."""
    return await llm.list_ollama_models(base_url.strip() or None)


@router.get("/tools")
def list_tools():
    return tools.availability()


@router.get("/sandbox/status")
def sandbox_status(force: bool = True):
    """Estado de las sandboxes disponibles (Docker + imagen de herramientas, bubblewrap)."""
    return runner.sandbox_status(force=force)


@router.post("/sandbox/build")
async def build_sandbox_image():
    """Construye la imagen Docker de herramientas (backend/sandbox/Dockerfile)."""
    try:
        return await asyncio.to_thread(runner.build_docker_image)
    except runner.SandboxUnavailable as e:
        raise HTTPException(400, str(e))


@router.get("/health")
def health():
    return {"ok": True, "llm_configured": llm.is_configured(),
            "seclists": tools.seclists_installed()}
