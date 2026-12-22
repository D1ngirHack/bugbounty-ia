"""Runs external tools: own process group, live output, clean stop."""
import asyncio
import os
import re
import signal
import subprocess
import time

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


def bwrap_available() -> str | None:
    import shutil
    return shutil.which("bwrap")


def sandbox_argv(argv: list, cwd: str) -> list:
    """Envuelve un comando con bubblewrap si está disponible: raíz de solo lectura y cwd escribible."""
    bwrap = bwrap_available()
    if not bwrap or not cwd:
        return argv
    return [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp", "--bind", cwd, cwd, "--chdir", cwd,
            "--die-with-parent", "--", *argv]


async def run(argv: list, cwd: str, timeout: float, on_output, sandbox: bool = False) -> dict:
    """Run a tool. Returns {output, exit_code, timed_out}. Cancelling it closes the tool."""
    if sandbox:
        argv = sandbox_argv(argv, cwd)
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
