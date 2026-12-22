"""Notificaciones salientes por webhook (idea de notificaciones de ARTEX, simple).

Configura una URL en `notify_webhook` (kv) o en la variable de entorno
BUGBOUNTY_WEBHOOK_URL. Envía un POST JSON con {event, title, detail, project_id, ts}.
"""
from __future__ import annotations

import json
import urllib.request

from . import db

UA = "BugBounty-AI-Notify/1.0"


def webhook_url() -> str:
    url = ""
    try:
        url = db.get_setting("notify_webhook", "") or ""
    except Exception:  # noqa: BLE001
        url = ""
    if not url:
        import os
        url = os.environ.get("BUGBOUNTY_WEBHOOK_URL", "")
    return str(url).strip()


def is_valid_url(url: str) -> bool:
    return str(url or "").strip().lower().startswith(("http://", "https://"))


def send_event(event: str, title: str = "", detail: str = "", project_id: str = "") -> dict:
    """Envía una notificación si hay webhook configurado. Nunca lanza excepciones."""
    url = webhook_url()
    if not url:
        return {"ok": False, "reason": "webhook no configurado"}
    if not is_valid_url(url):
        return {"ok": False, "reason": "URL de webhook inválida"}
    payload = {
        "event": event,
        "title": title[:300],
        "detail": (detail or "")[:3000],
        "project_id": project_id,
        "ts": db.now(),
    }
    try:
        req = urllib.request.Request(
            url, data=json.dumps(payload, ensure_ascii=False).encode(), method="POST",
            headers={"Content-Type": "application/json", "User-Agent": UA})
        with urllib.request.urlopen(req, timeout=5) as r:
            return {"ok": True, "status": getattr(r, "status", 200)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "reason": str(e)[:200]}
