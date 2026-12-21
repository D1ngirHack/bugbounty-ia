"""A browser action that waits for the person's permission is not given up too early. No browser needed."""
import asyncio
import unittest
from unittest import mock

from app import browser


def fake_session(waiting: dict) -> browser.Session:
    session = browser.Session.__new__(browser.Session)
    session.closed, session.reason = asyncio.Event(), ""
    session.calls, session.waiting = {}, waiting
    session._send = lambda message: None
    return session


async def answer_later(session, seconds, result):
    await asyncio.sleep(seconds)
    next(iter(session.calls.values())).set_result(result)


class CallWaitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        patcher = mock.patch.object(browser, "CALL_SECONDS", 0.05)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_keeps_waiting_while_a_permission_is_pending(self):
        session = fake_session({"POST example.com/x": {"id": "p1"}})
        asyncio.get_running_loop().create_task(answer_later(session, 0.3, {"ok": True, "status": 200}))
        self.assertEqual(await session.call("repetir_peticion", url="https://example.com/x"),
                         {"ok": True, "status": 200})
        self.assertEqual(session.calls, {})

    async def test_gives_up_when_nothing_is_pending(self):
        session = fake_session({})
        reply = await session.call("abrir", url="https://example.com/")
        self.assertEqual(reply, {"ok": False, "reason": "La página no responde."})
        self.assertEqual(session.calls, {})

    async def test_gives_up_once_the_permission_is_settled(self):
        waiting = {"POST example.com/x": {"id": "p1"}}
        session = fake_session(waiting)

        async def settle():
            await asyncio.sleep(0.2)
            waiting.clear()
        asyncio.get_running_loop().create_task(settle())
        reply = await asyncio.wait_for(session.call("abrir", url="https://example.com/"), 2)
        self.assertEqual(reply["reason"], "La página no responde.")


if __name__ == "__main__":
    unittest.main()
