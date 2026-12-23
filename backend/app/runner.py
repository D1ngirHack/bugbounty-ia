"""Runs external tools: own process group, live output, clean stop, optional sandbox."""
import asyncio
import os
import re
import shutil
import signal
import subprocess
import time
import uuid
from pathlib import Path

IS_WINDOWS = os.name == "nt"
MAX_OUTPUT = 20000
GRACE_SECONDS = 5
SAVE_EVERY = 1.5
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r(?!\n)")
BAD_OPTION_RE = re.compile(
    r"flag provided but not defined|unknown (?:shorthand )?flag|unrecognized (?:option|argument)|"
    r"unknown option|no such option|invalid option|unexpected argument|illegal option", re.I)


def _spawn_options() -> dict:
    if IS_WINDOWS:
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _signal_group(proc, force: bool):
    """Signal the tool and everything it launched."""
    try:
        if IS_WINDOWS:
            if force:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                               capture_output=True, timeout=10, check=False)
            else:
                proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(proc.pid, signal.SIGKILL if force else signal.SIGTERM)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass


async def _exited(proc):
    """Wait for the tool itself. Before Python 3.13, proc.wait() also waits for its output to
    close, and a leftover child can keep it open."""
    while proc.returncode is None:
        await asyncio.sleep(0.05)


async def terminate(proc):
    """Ask the tool to finish; after a few seconds, force the whole group to close."""
    if proc.returncode is None:
        if IS_WINDOWS:
            # Children must be closed through their parent, while it is still alive.
            await asyncio.to_thread(_signal_group, proc, True)
        else:
            _signal_group(proc, False)
        try:
            await asyncio.wait_for(_exited(proc), GRACE_SECONDS)
        except asyncio.TimeoutError:
            pass
    if not IS_WINDOWS or proc.returncode is None:
        _signal_group(proc, True)
    try:
        await asyncio.wait_for(_exited(proc), GRACE_SECONDS)
    except asyncio.TimeoutError:
        pass


def clean(raw: bytes) -> str:
    return ANSI_RE.sub("", raw.decode(errors="replace"))[:MAX_OUTPUT]


SANDBOX_MODES = ("auto", "bwrap", "docker")
DOCKER_IMAGE = os.environ.get("BUGBOUNTY_DOCKER_IMAGE", "bugbounty-ai-tools")
SANDBOX_DIR = Path(__file__).resolve().parents[1] / "sandbox"


class SandboxUnavailable(RuntimeError):
    """The requested sandbox cannot be used (never fall back to running unsandboxed)."""


def bwrap_available() -> str | None:
    return shutil.which("bwrap")


def docker_binary() -> str | None:
    return shutil.which("docker")


def _quick(argv: list, timeout: float = 5) -> tuple[int, str]:
    try:
        res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return res.returncode, ((res.stdout or "") + (res.stderr or "")).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


_docker_cache = {"at": 0.0, "info": {}}


def docker_info(force: bool = False) -> dict:
    """Estado de Docker (CLI, daemon e imagen de herramientas), cacheado 30 s."""
    now = time.monotonic()
    if not force and _docker_cache["info"] and now - _docker_cache["at"] < 30:
        return dict(_docker_cache["info"])
    binary = docker_binary()
    info = {"installed": bool(binary), "binary": binary or "", "daemon": False,
            "version": "", "image": DOCKER_IMAGE, "image_present": False,
            "available": False, "detail": ""}
    if not binary:
        info["detail"] = "Docker no está instalado (no se encontró el comando «docker»)."
    else:
        code, out = _quick([binary, "info", "--format", "{{.ServerVersion}}"])
        info["daemon"] = code == 0
        if code != 0:
            info["detail"] = f"El daemon de Docker no responde: {out[:200] or 'sin salida'}"
        else:
            info["version"] = out[:80]
            code_img, _ = _quick([binary, "image", "inspect", DOCKER_IMAGE])
            info["image_present"] = code_img == 0
            info["available"] = True
            if not info["image_present"]:
                info["detail"] = (f"Falta la imagen «{DOCKER_IMAGE}». Créala con "
                                  f"«docker build -t {DOCKER_IMAGE} backend/sandbox».")
    _docker_cache.update(at=now, info=info)
    return dict(info)


def _docker_ready() -> tuple[bool, str]:
    info = docker_info()
    if not info["installed"]:
        return False, info["detail"] or "Docker no está instalado."
    if not info["daemon"]:
        return False, info["detail"] or "El daemon de Docker no responde."
    if not info["image_present"]:
        return False, info["detail"] or f"Falta la imagen Docker «{DOCKER_IMAGE}»."
    return True, ""


def sandbox_kind(mode: str = "auto") -> str:
    """Elige la sandbox a usar; lanza SandboxUnavailable si no hay ninguna disponible."""
    mode = (mode or "auto").strip().lower()
    if mode not in SANDBOX_MODES:
        mode = "auto"
    if mode == "docker":
        ok, reason = _docker_ready()
        if not ok:
            raise SandboxUnavailable(reason)
        return "docker"
    if mode == "bwrap":
        if not bwrap_available():
            raise SandboxUnavailable("bubblewrap (bwrap) no está instalado.")
        return "bwrap"
    ok, _ = _docker_ready()
    if ok:
        return "docker"
    if bwrap_available():
        return "bwrap"
    raise SandboxUnavailable(
        f"No hay sandbox disponible: instala Docker y la imagen «{DOCKER_IMAGE}» "
        "o instala bubblewrap (bwrap).")


def sandbox_argv(argv: list, cwd: str) -> list:
    """Envuelve un comando con bubblewrap: raíz de solo lectura y cwd escribible."""
    bwrap = bwrap_available()
    if not bwrap or not cwd:
        return argv
    return [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp", "--bind", cwd, cwd, "--chdir", cwd,
            "--die-with-parent", "--", *argv]


def docker_argv(argv: list, cwd: str, name: str) -> list:
    """Envuelve un comando en un contenedor Docker efímero y sin privilegios."""
    binary = docker_binary() or "docker"
    tool = os.path.basename(argv[0]) if argv else ""
    try:
        uid, gid = os.getuid(), os.getgid()
    except AttributeError:  # Windows: Docker Desktop maps the user itself
        uid, gid = 1000, 1000
    return [
        binary, "run", "--rm", "--name", name,
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "256", "--memory", "2g", "--cpus", "2",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,size=256m",
        "--user", f"{uid}:{gid}", "--env", "HOME=/tmp",
        "-v", f"{cwd}:/work:rw", "--workdir", "/work",
        DOCKER_IMAGE, tool, *argv[1:],
    ]


def wrap_sandbox(argv: list, cwd: str, mode: str = "auto") -> tuple[list, str | None]:
    """Return the wrapped argv and, for Docker, the container name to clean up."""
    kind = sandbox_kind(mode)
    if not cwd:
        raise SandboxUnavailable("La sandbox necesita un directorio de trabajo.")
    if kind == "docker":
        name = "bugbounty-ai-" + uuid.uuid4().hex[:12]
        return docker_argv(argv, cwd, name), name
    return sandbox_argv(argv, cwd), None


def sandbox_status(force: bool = False) -> dict:
    """Estado para la UI: Docker, imagen, bubblewrap y modos admitidos."""
    docker = docker_info(force=force)
    bwrap = bwrap_available()
    return {
        "modes": list(SANDBOX_MODES),
        "image": DOCKER_IMAGE,
        "docker": docker,
        "bwrap": {"installed": bool(bwrap), "path": bwrap or ""},
        "available": bool((docker["installed"] and docker["daemon"] and docker["image_present"])
                          or bwrap),
    }


def build_docker_image(timeout: int = 1800) -> dict:
    """Construye la imagen de herramientas desde backend/sandbox (bloqueante)."""
    binary = docker_binary()
    if not binary:
        raise SandboxUnavailable("Docker no está instalado (no se encontró el comando «docker»).")
    dockerfile = SANDBOX_DIR / "Dockerfile"
    if not dockerfile.is_file():
        raise SandboxUnavailable(f"No se encontró {dockerfile}.")
    try:
        res = subprocess.run([binary, "build", "-t", DOCKER_IMAGE, "-f", str(dockerfile),
                              str(SANDBOX_DIR)], capture_output=True, text=True,
                             timeout=timeout, check=False)
        output = ((res.stdout or "") + (res.stderr or ""))[-6000:]
        ok = res.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "image": DOCKER_IMAGE, "output": str(exc)}
    _docker_cache.update(at=0.0, info={})
    return {"ok": ok, "image": DOCKER_IMAGE, "output": output}


async def _remove_container(name: str):
    """Fuerza la retirada del contenedor (por si el CLI murió antes de --rm)."""
    binary = docker_binary() or "docker"
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "rm", "-f", name, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(proc.wait(), 10)
    except Exception:  # noqa: BLE001 — best effort cleanup
        pass


async def run(argv: list, cwd: str, timeout: float, on_output, sandbox: bool = False,
              sandbox_mode: str | None = None) -> dict:
    """Run a tool. Returns {output, exit_code, timed_out}. Cancelling it closes the tool."""
    container = None
    if sandbox:
        argv, container = wrap_sandbox(argv, cwd, sandbox_mode or "auto")
    proc = await asyncio.create_subprocess_exec(
        *argv, cwd=cwd, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT, **_spawn_options())
    buf = bytearray()

    async def read():
        saved = time.monotonic()
        while chunk := await proc.stdout.read(8192):
            if len(buf) < MAX_OUTPUT * 4:
                buf.extend(chunk)
            if time.monotonic() - saved >= SAVE_EVERY:
                saved = time.monotonic()
                on_output(clean(bytes(buf)))

    reader = asyncio.create_task(read())
    timed_out = False
    try:
        await asyncio.wait_for(_exited(proc), timeout)
        # A leftover child may keep the output open: do not wait for it.
        await asyncio.wait([reader], timeout=2)
    except asyncio.TimeoutError:
        timed_out = True
    finally:
        reader.cancel()
        # Also after a normal end: a tool may leave children behind.
        await terminate(proc)
        if container:
            await _remove_container(container)
        proc._transport.close()
        on_output(clean(bytes(buf)))
    return {"output": clean(bytes(buf)), "exit_code": proc.returncode, "timed_out": timed_out}


# --------------------------------------------------------------------- scan registry
_active = {}  # scan_id -> (project_id, task)


def active_scan(project_id: str):
    for sid, (pid, task) in list(_active.items()):
        if pid == project_id and not task.done():
            return sid
    return None


def is_active(scan_id: str) -> bool:
    return scan_id in _active and not _active[scan_id][1].done()


def launch(scan_id: str, project_id: str, coro):
    task = asyncio.create_task(coro)
    _active[scan_id] = (project_id, task)

    def forget(done):
        if _active.get(scan_id, (None, None))[1] is done:
            _active.pop(scan_id, None)
    task.add_done_callback(forget)
    return task


async def stop(scan_id: str) -> bool:
    if not is_active(scan_id):
        return False
    task = _active[scan_id][1]
    task.cancel()
    await asyncio.wait([task], timeout=GRACE_SECONDS * 2 + 5)
    return True


async def stop_all():
    await asyncio.gather(*(stop(sid) for sid in list(_active)))
