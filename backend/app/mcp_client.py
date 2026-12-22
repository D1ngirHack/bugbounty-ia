"""Cliente MCP genérico (JSON-RPC 2.0 por HTTP/SSE) para servidores MCP configurados.

Permite listar herramientas (`tools/list`) y llamarlas (`tools/call`) de cualquier
servidor MCP accesible por HTTP, además del cliente específico de Burp Suite.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request


class MCPError(Exception):
    pass


def _header_dict(headers) -> dict:
    if isinstance(headers, dict):
        return {str(k): str(v) for k, v in headers.items()}
    if isinstance(headers, str):
        out = {}
        for line in headers.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip()
        return out
    return {}


def _parse_body(body: str):
    text = (body or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except ValueError:
        pass
    # Respuesta SSE: líneas "data: {...}"
    last = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            data = line[5:].strip()
            if not data or data == "[DONE]":
                continue
            try:
                last = json.loads(data)
            except ValueError:
                continue
    if last is not None:
        return last
    raise MCPError(f"Respuesta MCP no JSON/SSE: {text[:200]}")


def rpc(url: str, method: str, params=None, token: str = "", headers=None, timeout: int = 20, req_id: int = 1):
    """Llama a un método JSON-RPC 2.0 del servidor MCP."""
    url = (url or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        raise MCPError("URL MCP inválida (debe empezar por http:// o https://).")
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
         "User-Agent": "BugBounty-AI-MCPClient/1.0"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    h.update(_header_dict(headers))
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST", headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        raise MCPError(f"HTTP {e.code} en {method}: {e.read().decode(errors='replace')[:200]}")
    except Exception as e:  # noqa: BLE001
        raise MCPError(f"No se pudo conectar al servidor MCP: {e}")
    data = _parse_body(raw)
    if isinstance(data, dict) and data.get("error"):
        err = data["error"]
        raise MCPError(err.get("message", str(err)) if isinstance(err, dict) else str(err))
    return data.get("result", data) if isinstance(data, dict) else data


def list_tools(server: dict) -> list:
    res = rpc(server["url"], "tools/list", {}, server.get("token", ""), server.get("headers"))
    if isinstance(res, dict):
        return res.get("tools") or []
    return res if isinstance(res, list) else []


def call_tool(server: dict, tool: str, arguments: dict | None = None):
    if not tool:
        raise MCPError("Falta el nombre de la herramienta (tool).")
    return rpc(server["url"], "tools/call", {"name": tool, "arguments": arguments or {}},
               server.get("token", ""), server.get("headers"), timeout=60)
