"""Noise governor por host: ritmo mínimo, jitter y backoff ante 429/503.

Idea inspirada en ARTEX, reimplementada de forma sencilla para los pasos de la app.
- `acquire(host, rate)` espera lo necesario para no superar `rate` peticiones/segundo
  por host (y un pequeño jitter opcional).
- `observe(host, output)` detecta respuestas 429/503/Too Many Requests en la salida de
  una herramienta y activa una ventana de backoff creciente para ese host.
"""
from __future__ import annotations

import asyncio
import random
import time

_last: dict[str, float] = {}
_cooldown_until: dict[str, float] = {}
_backoff: dict[str, float] = {}


def _norm(host: str) -> str:
    return (host or "default").strip().lower()


async def acquire(host: str, rate: float = 10.0, jitter: float = 0.0, cap: float = 30.0) -> float:
    """Espera lo necesario antes de ejecutar una petición contra `host`. Devuelve la espera (s)."""
    host = _norm(host)
    try:
        rate = max(0.5, min(float(rate or 10), 100.0))
    except (TypeError, ValueError):
        rate = 10.0
    now = time.monotonic()
    interval = 1.0 / rate
    wait = max(0.0, (_last.get(host, 0.0) + interval) - now)
    until = _cooldown_until.get(host, 0.0)
    if until > now:
        wait = max(wait, until - now)
    wait = min(wait, cap)
    if wait > 0:
        await asyncio.sleep(wait)
    _last[host] = time.monotonic()
    if jitter and jitter > 0:
        await asyncio.sleep(random.uniform(0, min(jitter, 0.5)))
    return wait


def observe(host: str, output: str) -> bool:
    """Si la salida indica 429/503/rate limit, activa backoff exponencial para el host."""
    host = _norm(host)
    text = (output or "")[:4000].lower()
    signals = (" 429", "status 429", "too many requests", " 503", "service unavailable",
               "rate limit", "retry-after")
    if not any(s in text for s in signals):
        return False
    now = time.monotonic()
    prev = _backoff.get(host, 0.0)
    delay = min(30.0, max(2.0, prev * 2 if prev else 2.0))
    _backoff[host] = delay
    _cooldown_until[host] = now + delay
    return True


def reset(host: str | None = None):
    """Limpia el estado del governor (útil en tests)."""
    if host is None:
        _last.clear(); _cooldown_until.clear(); _backoff.clear()
    else:
        h = _norm(host)
        _last.pop(h, None); _cooldown_until.pop(h, None); _backoff.pop(h, None)


def state(host: str) -> dict:
    h = _norm(host)
    now = time.monotonic()
    return {
        "host": h,
        "last": _last.get(h),
        "cooldown_seconds": max(0.0, _cooldown_until.get(h, 0.0) - now),
        "backoff_seconds": _backoff.get(h, 0.0),
    }
