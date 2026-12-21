"""Cleanup checks without real network connections, workers or browser processes."""
import asyncio
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import AsyncMock, Mock

from tests import browser_base
from tests.webs import _Server


class ResourceCleanupTests(unittest.IsolatedAsyncioTestCase):
    async def test_database_stays_open_until_pending_cleanup_finishes(self):
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.execute("CREATE TABLE sample (n INTEGER)")

            async def finish():
                await asyncio.sleep(0)
                conn.execute("INSERT INTO sample VALUES (1)")

            pending = asyncio.create_task(finish())
            session = Mock(close=AsyncMock(), tasks={pending})
            pending.add_done_callback(session.tasks.discard)
            await browser_base.close_test_session(session)
            self.assertTrue(pending.done())
            self.assertEqual(conn.execute("SELECT n FROM sample").fetchone(), (1,))

    def test_wrapped_socket_closed_on_success_and_failure(self):
        for error in (None, OSError("test")):
            with self.subTest(error=error):
                server = _Server.__new__(_Server)
                server.tls = Mock()
                wrapped = server.tls.wrap_socket.return_value
                server.RequestHandlerClass = Mock(side_effect=error)
                if error:
                    with self.assertRaises(OSError):
                        server.finish_request(Mock(), ("127.0.0.1", 0))
                else:
                    server.finish_request(Mock(), ("127.0.0.1", 0))
                wrapped.close.assert_called_once()
