"""Multi-provider LLM client.

Providers:
- API-key based: OpenAI, Anthropic, Ollama (local).
- Subscription / CLI based: Claude Code (`claude`), Codex (`codex`) and Gemini
  (`gemini`) command-line tools. These reuse the login/subscription already set
  up on the machine (no API key), by shelling out to the installed binary and
  piping the prompt in; the model's reply is read from stdout.

All calls request strict JSON output; parsing is defensive.
"""
import asyncio
import json
import re
import shlex

import httpx

from . import db

# Providers that run a local CLI authenticated with the user's own subscription.
CLI_PROVIDERS = ("claude_cli", "codex_cli", "gemini_cli")

# Platforms the app knows about (kept in sync with the frontend PLATFORMS list).
KNOWN_PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack", "synack", "secur0", "otro")

# Empty per-platform participation template. The user fills these in Settings and
# the AI applies them automatically on the platform chosen for each project.
PLATFORM_RULE_FIELDS = {
    "username": "",     # your handle on this platform (e.g. d1ngirhack)
    "email": "",        # email / alias to register test accounts (e.g. [alias]@imnotahacker.com)
    "user_agent": "",   # required User-Agent (e.g. Secur0-[username]-[user-agent])
    "headers": "",      # required HTTP headers, one "Name: value" per line
    "extra": "",        # any other participation rules (free text)
}

DEFAULT_SETTINGS = {
    "provider": "openai",
    "auto_execute": True,
    "sandbox": False,
    "sandbox_mode": "auto",  # auto (docker -> bwrap) | docker | bwrap
    "command_timeout": 300,
    "author": "",
    "test_email": "",  # mailbox for test accounts, used as user+alias@domain
    "browser_max_actions": 60,
    "browser_max_minutes": 30,
    "openai": {"api_key": "", "model": "gpt-4o-mini", "base_url": "https://api.openai.com/v1"},
    "anthropic": {"api_key": "", "model": "claude-sonnet-4-5", "base_url": "https://api.anthropic.com/v1"},
    "ollama": {"model": "llama3.1", "base_url": "http://localhost:11434"},
    # CLI providers: `command` is run as an argv list (no shell). The prompt is
    # piped on stdin unless the command contains the token {prompt}. {model} is
    # replaced by `model` (and its flag is dropped when model is empty).
    "claude_cli": {"command": "claude -p --output-format text", "model": ""},
    "codex_cli": {"command": "codex exec", "model": ""},
    "gemini_cli": {"command": "gemini -p {prompt}", "model": ""},
    # Per-platform program rules (participation requirements). Pre-seeded with the
    # Secur0 template as an example; every field is editable in Ajustes.
    "platform_rules": {
        "secur0": {
            "username": "",
            "email": "[alias]@imnotahacker.com",
            "user_agent": "Secur0-[username]-[user-agent]",
            "headers": "X-Secur0-Username: [username]",
            "extra": "",
        },
    },
}


def platform_rules_for(platform: str, settings: dict = None) -> dict:
    """Return the saved participation rules for a platform ({} if none)."""
    s = settings or get_settings()
    rules = (s.get("platform_rules") or {}).get((platform or "").lower().strip())
    if not isinstance(rules, dict):
        return {}
    # Only keep known, non-empty fields.
    return {k: str(v).strip() for k, v in rules.items()
            if k in PLATFORM_RULE_FIELDS and str(v).strip()}


def program_constraints_text(project: dict, settings: dict = None) -> str:
    """A human-readable block describing the platform's participation rules and the
    project's own rules, so the AI runs its tests exactly as the program demands.

    The username/[username] placeholder is resolved to the configured handle (or the
    global `author`) so generated commands and guides are ready to use.
    """
    s = settings or get_settings()
    platform = (project or {}).get("platform") or ""
    rules = platform_rules_for(platform, s)
    handle = rules.get("username") or s.get("author") or ""
    lines = []
    if rules or handle:
        lines.append(f"REQUISITOS DE PARTICIPACIÓN DE LA PLATAFORMA «{platform or 'desconocida'}» "
                     "(obligatorio aplicarlos en TODAS las pruebas y comandos):")
        if handle:
            lines.append(f"- Tu usuario/handle en la plataforma: {handle}")
        if rules.get("email"):
            lines.append(f"- Email/alias para registrar cuentas de prueba: {rules['email']} "
                         "(usa este patrón; sustituye [alias] por un alias propio por cuenta).")
        if rules.get("user_agent"):
            ua = rules["user_agent"].replace("[username]", handle) if handle else rules["user_agent"]
            lines.append(f"- User-Agent OBLIGATORIO en cada petición: {ua} "
                         "(añádelo con curl -A, en Burp con Match & Replace, en el navegador, etc.).")
        if rules.get("headers"):
            hdrs = rules["headers"].replace("[username]", handle) if handle else rules["headers"]
            lines.append("- Cabeceras HTTP OBLIGATORIAS en cada petición (añádelas con curl -H, en "
                         "Burp con Proxy > Match and Replace o en Repeater):")
            for ln in hdrs.splitlines():
                if ln.strip():
                    lines.append(f"    {ln.strip()}")
        if rules.get("extra"):
            lines.append(f"- Otras reglas de la plataforma: {rules['extra']}")
    own = str((project or {}).get("rules") or "").strip()
    if own:
        lines.append("REGLAS/NOTAS ESPECÍFICAS DEL PROGRAMA:")
        lines.append(own[:2000])
    return "\n".join(lines).strip()


PLACEHOLDER_RE = re.compile(r"\[[A-Za-z][\w -]{0,40}\]")
IDENTITY_FIELDS = {
    "username": ("Tu usuario en la plataforma", "d1ngirhack"),
    "user_agent": ("User-Agent completo que exige el programa", "MiPrograma-tuusuario"),
    "headers": ("Cabeceras que exige el programa, una por línea", "X-Bug-Bounty: tuusuario"),
}


def program_identity(project: dict, settings: dict = None) -> dict:
    """What every request must carry: {user_agent, headers, missing}.

    `missing` lists the Settings fields that still have to be filled in.
    """
    s = settings or get_settings()
    rules = platform_rules_for((project or {}).get("platform") or "", s)
    handle = rules.get("username") or s.get("author") or ""
    out, missing = {}, []

    def need(key, current=""):
        label, example = IDENTITY_FIELDS[key]
        if not any(m["key"] == key for m in missing):
            missing.append({"key": key, "label": label, "example": example, "current": current})

    for key in ("user_agent", "headers"):
        text = rules.get(key, "")
        if "[username]" in text and not handle:
            need("username")
        text = text.replace("[username]", handle or "x").replace("[user-agent]", "BugBountyAI")
        if PLACEHOLDER_RE.search(text):
            need(key, rules.get(key, ""))
        out[key] = text
    headers = [h.strip() for h in out["headers"].splitlines() if h.strip()]
    if any(not re.match(r"^[A-Za-z0-9-]+:\s*\S", h) for h in headers) or not out["user_agent"].isprintable():
        need("headers" if headers else "user_agent", rules.get("headers", ""))
    return {"user_agent": out["user_agent"], "headers": headers, "missing": missing}


def _header_pairs(text: str) -> list[tuple[str, str]]:
    """Líneas "Nombre: valor" normalizadas a (nombre en minúsculas, valor)."""
    out = []
    for line in str(text or "").splitlines():
        name, sep, value = line.strip().partition(":")
        if sep and name.strip() and value.strip():
            out.append((name.strip().lower(), value.strip()))
    return out


def requirements_checklist(participation: dict, platform: str = "", project: dict = None,
                           settings: dict = None) -> dict:
    """Compara los requisitos de participación del programa con la configuración actual.

    Devuelve una lista de comprobaciones (email, User-Agent, cabeceras, usuario, rate limit,
    cuentas) con su estado para que la UI indique qué falta por configurar y permita aplicarlo.
    """
    s = settings or get_settings()
    part = participation if isinstance(participation, dict) else {}
    rules = platform_rules_for(platform or "", s)
    handle = str(rules.get("username") or s.get("author") or "").strip()
    items = []

    def add(key, label, wanted, current, configured, hint, severity=None):
        sev = severity or ("ok" if configured else "missing")
        items.append({
            "key": key, "label": label, "wanted": wanted, "current": current or "",
            "configured": configured, "severity": sev, "hint": hint,
        })

    email = str(part.get("email") or "").strip()
    user_agent = str(part.get("user_agent") or "").strip()
    headers = str(part.get("headers") or "").strip()
    requires_username = "[username]" in f"{email}\n{user_agent}\n{headers}".lower() \
        or "[username]" in str(rules.get("email") or "").lower() \
        or "[username]" in str(rules.get("user_agent") or "").lower() \
        or "[username]" in str(rules.get("headers") or "").lower()
    if requires_username and (email or user_agent or headers):
        add("username", "Tu usuario / handle en la plataforma",
            "Tu apodo real (sustituye [username])", handle, bool(handle),
            "Ponlo en Ajustes → «Tu apodo / handle» o en Reglas del programa por plataforma.")

    if email:
        current = str(rules.get("email") or "").strip()
        ok = bool(current) and current.lower() == email.lower()
        hint = ("Se usa al crear las cuentas de prueba. Guardado en Reglas del programa por "
                "plataforma; la bandeja de pruebas se indica en Ajustes → Navegador autónomo.")
        if current and not ok:
            hint = f"Tienes «{current}»; el programa pide «{email}». Pulsa Aplicar para usar el del programa."
        add("email", "Email / alias para registrar cuentas", email, current, ok, hint)

    if user_agent:
        current = str(rules.get("user_agent") or "").strip()
        ok = bool(current) and current.lower() == user_agent.lower()
        hint = ("Se añade solo a curl/httpx/nuclei y a las guías. En Burp: Proxy → Match and "
                "Replace para ponerlo en todas las peticiones.")
        if current and not ok:
            hint = f"Tienes «{current}»; el programa pide «{user_agent}». Pulsa Aplicar para usar el del programa."
        add("user_agent", "User-Agent obligatorio", user_agent, current, ok, hint)

    if headers:
        current = str(rules.get("headers") or "").strip()
        wanted_named = []
        for line in headers.splitlines():
            name, sep, value = line.strip().partition(":")
            if sep and name.strip() and value.strip():
                wanted_named.append((name.strip(), value.strip()))
        current_pairs = dict(_header_pairs(current))
        missing_names = [name for name, value in wanted_named
                         if not current_pairs.get(name.lower())]
        mismatched = [name for name, value in wanted_named
                      if current_pairs.get(name.lower())
                      and current_pairs[name.lower()].lower() != value.lower()]
        ok = bool(wanted_named) and not missing_names and not mismatched
        affected = missing_names + [n for n in mismatched if n not in missing_names]
        names_disp = ", ".join(affected)
        if missing_names:
            hint = (f"Faltan cabeceras: {names_disp}. Se añaden a cada petición y comando; en "
                    "Burp: Proxy → Match and Replace.")
        elif mismatched:
            hint = (f"El valor de {names_disp} no coincide con el del programa. Pulsa Aplicar "
                    "para actualizarlo.")
        else:
            hint = ("Se añaden solas a curl/httpx/nuclei y a las guías; en Burp: Proxy → Match "
                    "and Replace.")
        add("headers", "Cabeceras HTTP obligatorias", headers, current, ok, hint)

    rate = part.get("rate_limit")
    try:
        rate = int(rate) if rate is not None and 1 <= int(rate) <= 500 else None
    except (TypeError, ValueError):
        rate = None
    if rate:
        current_rate = (project or {}).get("rate_limit")
        try:
            current_int = int(current_rate) if current_rate is not None else None
        except (TypeError, ValueError):
            current_int = None
        ok = current_int is not None and 1 <= current_int <= rate
        current_disp = f"{current_int} peticiones/s" if current_int is not None else ""
        if ok:
            hint = "Tu límite actual es igual o más prudente que el máximo del programa."
        else:
            hint = (f"El programa pide como máximo {rate} peticiones/s y tienes "
                    f"{current_disp or 'sin límite'}. Pulsa Aplicar para ajustarlo.")
        add("rate_limit", "Límite de peticiones por segundo",
            f"Máx. {rate} peticiones/s", current_disp, ok, hint)

    accounts = str(part.get("accounts") or "").strip()
    if accounts:
        test_email = str(s.get("test_email") or "").strip()
        add("test_email", "Correo para recibir los emails de las cuentas",
            "Un buzón tuyo accesible (se usa como usuario+alias@dominio si el programa no fija patrón)",
            test_email, bool(test_email),
            "Configúralo en Ajustes → Navegador autónomo → «Correo para las cuentas de prueba».",
            severity="ok" if test_email else "warn")
        add("accounts", "Cuentas de prueba", accounts, "", None,
            "Crea las cuentas A y B en el proyecto (o «Auto-crear A y B»).", severity="info")

    missing = [item["key"] for item in items if item["configured"] is False]
    return {
        "items": items,
        "missing": missing,
        "has_requirements": bool(items),
        "all_configured": all(item["configured"] is not False for item in items) if items else True,
    }


def get_settings() -> dict:
    saved = db.get_setting("settings", {})
    out = json.loads(json.dumps(DEFAULT_SETTINGS))
    for k, v in (saved or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k].update(v)
        else:
            out[k] = v
    return out


API_KEY_MASK = "••••••••"


def public_settings() -> dict:
    """Settings for the UI: saved API keys are masked, never returned."""
    out = get_settings()
    for v in out.values():
        if isinstance(v, dict) and v.get("api_key"):
            v["api_key"] = API_KEY_MASK
    return out


def save_settings(data: dict) -> dict:
    current = get_settings()
    # The UI sends the mask back when the key was not edited: keep the saved one.
    data = {k: ({f: x for f, x in v.items() if not (f == "api_key" and x == API_KEY_MASK)}
                if isinstance(v, dict) else v) for k, v in data.items()}
    for k, v in data.items():
        if isinstance(v, dict) and isinstance(current.get(k), dict):
            current[k].update(v)
        else:
            current[k] = v
    db.set_setting("settings", current)
    return current


def is_configured(settings: dict = None) -> bool:
    s = settings or get_settings()
    p = s.get("provider")
    if p == "ollama":
        return bool(s["ollama"].get("base_url"))
    if p in CLI_PROVIDERS:
        return bool((s.get(p, {}).get("command") or "").strip())
    return bool(s.get(p, {}).get("api_key"))


def extract_json(text: str):
    """Parse JSON from an LLM reply, tolerating code fences and prose."""
    if not text:
        raise ValueError("Respuesta vacía del modelo")
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    try:
        return json.loads(text)
    except ValueError:
        pass
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start != -1 and end > start:
            candidate = text[start:end + 1]
            try:
                return json.loads(candidate)
            except ValueError:
                # tolerar comas finales y comentarios tipo // en modelos pequeños
                cleaned = re.sub(r",\s*([}\]])", r"\1", candidate)
                cleaned = re.sub(r"^\s*//.*$", "", cleaned, flags=re.M)
                try:
                    return json.loads(cleaned)
                except ValueError:
                    continue
    raise ValueError("El modelo no devolvió JSON válido")


def _build_cli_argv(command: str, model: str, prompt: str) -> tuple:
    """Turn a command template into an argv list. Returns (argv, use_stdin).

    {prompt} -> the prompt as one argument (and stdin is not used).
    {model}  -> replaced by `model`; if model is empty, the token and its
                preceding flag (e.g. --model / -m) are dropped.
    """
    tokens = shlex.split(command or "")
    argv, use_stdin = [], True
    for tok in tokens:
        if tok == "{prompt}":
            argv.append(prompt)
            use_stdin = False
        elif "{model}" in tok:
            if model:
                argv.append(tok.replace("{model}", model))
            elif argv and argv[-1].startswith("-"):
                argv.pop()  # drop the dangling flag (e.g. "--model")
        else:
            argv.append(tok)
    return argv, use_stdin


async def _chat_cli(cfg: dict, system: str, user: str, json_mode: bool) -> str:
    """Run a local CLI (claude/codex/gemini) with the prompt, return its stdout."""
    prompt = f"{system}\n\n{user}"
    if json_mode:
        prompt += ("\n\nIMPORTANTE: responde ÚNICAMENTE con un objeto JSON válido, "
                   "sin texto antes ni después, sin ``` y sin explicaciones.")
    argv, use_stdin = _build_cli_argv(cfg.get("command", ""), (cfg.get("model") or "").strip(), prompt)
    if not argv:
        raise ValueError("Comando del proveedor CLI vacío. Configúralo en Ajustes.")
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if use_stdin else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(db.DATA_DIR),
        )
    except FileNotFoundError:
        raise ValueError(
            f"No se encontró el ejecutable «{argv[0]}». Instálalo e inicia sesión con tu "
            f"suscripción (p. ej. `claude`, `codex login`, `gemini`), y comprueba que está en el PATH."
        )
    stdin_bytes = prompt.encode() if use_stdin else None
    try:
        out, err = await asyncio.wait_for(proc.communicate(stdin_bytes), timeout=600)
    except asyncio.TimeoutError:
        proc.kill()
        raise ValueError("El CLI tardó demasiado en responder (timeout 600 s).")
    text = (out or b"").decode(errors="replace").strip()
    if proc.returncode != 0 and not text:
        msg = (err or b"").decode(errors="replace").strip() or f"código de salida {proc.returncode}"
        raise ValueError(f"El CLI devolvió un error: {msg[:400]}")
    if not text:
        raise ValueError("El CLI no devolvió salida. Revisa el comando y que la sesión esté iniciada.")
    return text


async def chat(system: str, user: str, json_mode: bool = True, max_tokens: int = 4096,
               num_ctx: int | None = None) -> str:
    s = get_settings()
    provider = s.get("provider", "openai")
    if provider in CLI_PROVIDERS:
        return await _chat_cli(s.get(provider, {}), system, user, json_mode)
    # Local CPU models can take several minutes to write a full detailed guide.
    timeout = httpx.Timeout(600.0, connect=15.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        if provider == "openai":
            cfg = s["openai"]
            body = {
                "model": cfg["model"],
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "temperature": 0.2,
                "max_tokens": max_tokens,
            }
            if json_mode:
                body["response_format"] = {"type": "json_object"}
            r = await client.post(
                cfg["base_url"].rstrip("/") + "/chat/completions",
                headers={"Authorization": f"Bearer {cfg['api_key']}"},
                json=body,
            )
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
        if provider == "anthropic":
            cfg = s["anthropic"]
            r = await client.post(
                cfg["base_url"].rstrip("/") + "/messages",
                headers={
                    "x-api-key": cfg["api_key"],
                    "anthropic-version": "2023-06-01",
                },
                json={
                    "model": cfg["model"],
                    "system": system + ("\nRespond ONLY with valid JSON." if json_mode else ""),
                    "messages": [{"role": "user", "content": user}],
                    "max_tokens": max_tokens,
                    "temperature": 0.2,
                },
            )
            r.raise_for_status()
            return r.json()["content"][0]["text"]
        if provider == "ollama":
            cfg = s["ollama"]
            body = {
                "model": cfg["model"],
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "stream": False,
                # Thinking models (qwen3.x, deepseek-r1…) otherwise spend the whole
                # budget in "thinking" and return empty content for JSON tasks.
                "think": False,
                # Keep the model loaded between requests so only the first call pays
                # the (slow on CPU) model load time.
                "keep_alive": "30m",
                "options": {
                    "temperature": 0.2,
                    "num_predict": max_tokens,
                    # Ollama's default context (4096) is too small for evidence + guides.
                    "num_ctx": num_ctx or 8192,
                },
            }
            if json_mode:
                body["format"] = "json"
            r = await client.post(cfg["base_url"].rstrip("/") + "/api/chat", json=body)
            r.raise_for_status()
            return r.json()["message"]["content"]
    raise ValueError(f"Proveedor desconocido: {provider}")


async def chat_json(system: str, user: str, max_tokens: int = 4096,
                    num_ctx: int | None = None):
    """Llama al LLM pidiendo JSON y reintenta una vez si la respuesta no es JSON válido."""
    try:
        return extract_json(await chat(system, user, json_mode=True, max_tokens=max_tokens,
                                       num_ctx=num_ctx))
    except ValueError:
        retry_system = (system + "\n\nIMPORTANTE: responde SOLO con JSON válido (sin markdown, "
                        "sin texto antes ni después, sin comentarios).")
        return extract_json(await chat(retry_system, user, json_mode=True, max_tokens=max_tokens,
                                       num_ctx=num_ctx))


async def list_ollama_models(base_url: str | None = None) -> dict:
    """List the models downloaded in a local Ollama instance (GET /api/tags).

    Returns {"ok": True, "models": [{name, size, parameter_size, quantization, family, modified_at}]}
    or {"ok": False, "error": "..."} with a Spanish hint when Ollama is not reachable.
    """
    base = (base_url or get_settings()["ollama"].get("base_url") or "http://localhost:11434").strip()
    url = base.rstrip("/") + "/api/tags"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
            r = await client.get(url)
            r.raise_for_status()
            payload = r.json()
    except httpx.ConnectError:
        return {"ok": False, "error": (
            f"No se puede conectar a Ollama en {base}. ¿Está en marcha? Ejecuta `ollama serve` "
            f"(o instálalo desde https://ollama.com/download) y comprueba `curl {base.rstrip('/')}/api/tags`."
        )}
    except httpx.TimeoutException:
        return {"ok": False, "error": f"Ollama en {base} no responde a tiempo. Comprueba que el servicio está activo y vuelve a intentarlo."}
    except httpx.HTTPStatusError as e:
        return {"ok": False, "error": f"HTTP {e.response.status_code} al consultar Ollama: {e.response.text[:200]}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"No se pudo consultar Ollama en {base}: {str(e)[:200]}"}
    models = []
    for m in payload.get("models") or []:
        name = m.get("name") or m.get("model") or ""
        if not name:
            continue
        details = m.get("details") or {}
        models.append({
            "name": name,
            "size": m.get("size") or 0,
            "parameter_size": details.get("parameter_size") or "",
            "quantization": details.get("quantization_level") or "",
            "family": details.get("family") or "",
            "modified_at": m.get("modified_at") or "",
            "cloud": ":cloud" in name or bool(m.get("remote_host")),
        })
    models.sort(key=lambda x: x["name"])
    return {"ok": True, "base_url": base, "models": models}


async def test_connection() -> dict:
    s = get_settings()
    provider = s.get("provider")
    try:
        reply = await chat(
            "You are a connectivity test. Reply with the JSON object {\"ok\": true}.",
            "ping",
            json_mode=True,
            max_tokens=50,
        )
        return {"ok": True, "reply": reply[:200]}
    except httpx.HTTPStatusError as e:
        detail = (e.response.text or "")[:300]
        if provider == "ollama":
            model = s["ollama"].get("model", "").strip() or "qwen2.5:3b"
            if e.response.status_code == 404 or "not found" in detail.lower():
                return {"ok": False, "error": (
                    f"Ollama no tiene el modelo «{model}». Descárgalo con: ollama pull {model} "
                    "(o pulsa «Detectar modelos instalados» para elegir uno disponible)."
                )}
        return {"ok": False, "error": f"HTTP {e.response.status_code}: {detail}"}
    except httpx.ConnectError:
        if provider == "ollama":
            base = s["ollama"].get("base_url", "http://localhost:11434")
            return {"ok": False, "error": (
                f"No se puede conectar a Ollama en {base}. ¿Está en marcha? Ejecuta `ollama serve` "
                f"y comprueba `curl {base.rstrip('/')}/api/tags`."
            )}
        return {"ok": False, "error": "No se pudo conectar con el proveedor de IA. Revisa la API key y la Base URL."}
    except httpx.TimeoutException:
        if provider == "ollama":
            return {"ok": False, "error": (
                "Ollama tardó demasiado en responder. Si el modelo es grande para tu equipo, prueba uno más "
                "ligero (p. ej. qwen2.5:3b o llama3.2:3b) o indica un modelo con etiqueta :cloud."
            )}
        return {"ok": False, "error": "Tiempo de espera agotado al conectar con el proveedor de IA."}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:300]}
