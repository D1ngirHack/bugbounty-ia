"""Installing the optional browser environment. The real downloads are mocked."""
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import browser  # noqa: E402


class InstallTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.env = Path(self.tmp.name, ".venv-navegador")
        patcher = mock.patch.object(browser, "ENV_DIR", self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ran = []

    def fake_run(self, ok=True, system_chromium=False):
        async def run(argv, **kw):
            self.ran.append(argv)
            if argv == browser.VENV_CMD(self.env):
                browser.python_path().parent.mkdir(parents=True, exist_ok=True)  # bin/ or Scripts\\
                browser.python_path().write_text("")
            return 0 if ok else 1
        mock.patch.object(browser, "_run", run).start()
        mock.patch.object(browser.chromium, "find", lambda: "/usr/bin/chromium" if system_chromium else None).start()
        self.addCleanup(mock.patch.stopall)

    async def test_status_when_not_installed(self):
        status = browser.install_status()
        self.assertFalse(status["installed"])
        self.assertIn("can_show_window", status)

    async def test_install_then_installed(self):
        self.fake_run()
        status = await browser.install()
        self.assertTrue(status["installed"])
        self.assertTrue(browser.install_status()["installed"])
        self.assertTrue(any("playwright" in " ".join(a) and "install" in a for a in self.ran),
                        "chromium must be downloaded when the system has none")

    async def test_system_chromium_is_not_downloaded(self):
        self.fake_run(system_chromium=True)
        await browser.install()
        self.assertFalse(any("playwright" in " ".join(a) and "install" in a for a in self.ran))
        self.assertTrue(browser.install_status()["chromium"])

    async def test_failed_install_is_not_counted_and_can_be_repeated(self):
        self.fake_run(ok=False)
        with self.assertRaises(browser.InstallError):
            await browser.install()
        self.assertFalse(browser.install_status()["installed"])
        self.fake_run(ok=True)
        await browser.install()
        self.assertTrue(browser.install_status()["installed"])


if __name__ == "__main__":
    unittest.main()
