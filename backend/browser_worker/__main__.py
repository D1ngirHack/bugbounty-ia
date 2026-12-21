"""Worker process: browser and proxy. Usage: python -m browser_worker PORT WORKDIR CAPTURES

Talks to the app with one JSON per line. When that channel closes, nothing else is
allowed out and the process ends.
"""
import asyncio
import json
import os
import sys

from playwright.async_api import async_playwright

from . import proxy
from .actions import Browser

LINE = 32_000_000


class Worker:
    def __init__(self, reader, writer, workdir, captures):
        self.reader, self.writer, self.workdir, self.captures = reader, writer, workdir, captures
        self.config, self.asking, self.tasks = {}, {}, set()
        self.browser = None

    def send(self, message: dict):
        if not self.writer.is_closing():
            self.writer.write(json.dumps(message).encode() + b"\n")

    async def ask(self, request: dict) -> bool:
        self.asking[request["id"]] = answer = asyncio.get_running_loop().create_future()
        self.send({"type": "ask", "request": request})
        try:
            return await answer
        finally:
            self.asking.pop(request["id"], None)

    async def call(self, message: dict):
        try:
            result = await self.browser.act(message["action"], message["args"])
        except Exception as e:  # noqa: BLE001 - one failed action must not end the session
            result = {"ok": False, "reason": f"{type(e).__name__}: {e}"[:300]}
        self.send({"type": "result", "id": message["id"], "result": result})

    async def run(self):
        self.send({"type": "hello", "token": os.environ.pop("BROWSER_TOKEN", "")})
        start = json.loads(await self.reader.readline())
        self.config = start["config"]
        master, port, spki = await proxy.start(
            self.config, self.ask, lambda e: self.send({"type": "event", "event": e}), self.workdir)
        async with async_playwright() as pw:
            self.browser = Browser(port, self.config, self.captures, lambda: self.send({"type": "window_closed"}))
            try:
                await self.browser.open(pw, spki, start["visible"])
                self.send({"type": "ready"})
                while line := await self.reader.readline():
                    message = json.loads(line)
                    if message["type"] == "close":
                        break
                    if message["type"] in ("config", "answer"):
                        self.config.update(message.get("config") or {})
                    if message["type"] == "answer" and message["id"] in self.asking:
                        future = self.asking[message["id"]]
                        if not future.done():
                            future.set_result(message["allow"])
                    elif message["type"] == "call":
                        task = asyncio.create_task(self.call(message))
                        self.tasks.add(task)
                        task.add_done_callback(self.tasks.discard)
            finally:
                # First of all, close the way out.
                master.addons.get("gate").closed = True
                for future in self.asking.values():
                    if not future.done():
                        future.set_result(False)
                try:
                    await asyncio.wait_for(self.browser.close(), 4)
                finally:
                    await proxy.stop(master)


async def main():
    reader, writer = await asyncio.open_connection("127.0.0.1", int(sys.argv[1]), limit=LINE)
    worker = Worker(reader, writer, sys.argv[2], sys.argv[3])
    try:
        await worker.run()
    except (ConnectionError, asyncio.TimeoutError):
        pass
    except Exception as e:  # noqa: BLE001
        worker.send({"type": "failed", "reason": f"{type(e).__name__}: {e}"[:1000]})
        try:
            await writer.drain()
        except ConnectionError:
            pass


asyncio.run(main())
