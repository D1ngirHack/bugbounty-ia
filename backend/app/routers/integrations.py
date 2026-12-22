"""Integraciones: servidores MCP genéricos (HTTP/SSE) y notificaciones por webhook."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import db, mcp_client, notify

router = APIRouter(prefix="/api", tags=["integrations"])


class MCPServerIn(BaseModel):
    name: str
    url: str
    token: str = ""
    headers: dict | str = {}


class MCPCallIn(BaseModel):
    tool: str
    arguments: dict = {}


class NotifyIn(BaseModel):
    webhook_url: str = ""


def _servers_raw() -> list:
    data = db.get_setting("mcp_servers", [])
    return data if isinstance(data, list) else []


def _public(server: dict) -> dict:
    return {
        "name": server.get("name", ""),
        "url": server.get("url", ""),
        "has_token": bool(server.get("token")),
        "headers": server.get("headers") or {},
    }


def _find(name: str) -> dict:
    for s in _servers_raw():
        if s.get("name") == name:
            return s
    raise HTTPException(404, f"Servidor MCP no encontrado: {name}")


@router.get("/mcp/servers")
def list_mcp_servers():
    return [_public(s) for s in _servers_raw()]


@router.post("/mcp/servers")
def upsert_mcp_server(body: MCPServerIn):
    name = (body.name or "").strip()
    url = (body.url or "").strip()
    if not name or len(name) > 80:
        raise HTTPException(400, "Nombre de servidor MCP inválido.")
    if not url.lower().startswith(("http://", "https://")):
        raise HTTPException(400, "La URL del servidor MCP debe ser http:// o https://.")
    servers = _servers_raw()
    existing = next((s for s in servers if s.get("name") == name), None)
    token = body.token
    if existing and not token:
        token = existing.get("token", "")
    entry = {"name": name, "url": url, "token": token,
             "headers": body.headers if isinstance(body.headers, (dict, str)) else {}}
    if existing:
        existing.update(entry)
    else:
        servers.append(entry)
    db.set_setting("mcp_servers", servers)
    return _public(entry)


@router.delete("/mcp/servers/{name}")
def delete_mcp_server(name: str):
    servers = _servers_raw()
    new = [s for s in servers if s.get("name") != name]
    if len(new) == len(servers):
        raise HTTPException(404, "Servidor MCP no encontrado.")
    db.set_setting("mcp_servers", new)
    return {"ok": True}


@router.get("/mcp/{name}/tools")
def mcp_tools(name: str):
    server = _find(name)
    try:
        return {"server": name, "tools": mcp_client.list_tools(server)}
    except mcp_client.MCPError as e:
        raise HTTPException(502, str(e))


@router.post("/mcp/{name}/call")
def mcp_call(name: str, body: MCPCallIn):
    server = _find(name)
    try:
        result = mcp_client.call_tool(server, body.tool, body.arguments)
    except mcp_client.MCPError as e:
        raise HTTPException(502, str(e))
    return {"server": name, "tool": body.tool, "result": result}


# ---------------- Notificaciones (webhook) ----------------

@router.get("/settings/notifications")
def get_notification_settings():
    url = notify.webhook_url()
    return {"webhook_url": url, "configured": bool(url)}


@router.post("/settings/notifications")
def set_notification_settings(body: NotifyIn):
    url = (body.webhook_url or "").strip()
    if url and not notify.is_valid_url(url):
        raise HTTPException(400, "La URL del webhook debe ser http:// o https://.")
    db.set_setting("notify_webhook", url)
    return {"ok": True, "webhook_url": url, "configured": bool(url)}


@router.post("/notifications/test")
def test_notification():
    res = notify.send_event("test", "BugBounty AI — prueba de notificación",
                            "Si ves esto, el webhook funciona.", "")
    if not res.get("ok"):
        raise HTTPException(400, res.get("reason", "No se pudo enviar"))
    return res
