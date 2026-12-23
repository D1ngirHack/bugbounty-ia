"""Docker/bubblewrap sandbox selection, wrapper flags and API (no real Docker needed)."""
import asyncio
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import browser, db, llm, runner, tools

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def docker_state(**overrides):
    state = {"installed": True, "binary": "/usr/bin/docker", "daemon": True, "version": "27.0",
             "image": runner.DOCKER_IMAGE, "image_present": True, "available": True, "detail": ""}
    state.update(overrides)
    return state


class SelectionTests(unittest.TestCase):
    def setUp(self):
        runner._docker_cache.update(at=0.0, info={})

    def test_explicit_docker_without_docker_fails_and_does_not_fall_back(self):
        with mock.patch.object(runner, "docker_info", return_value=docker_state(installed=False)) as info, \
                mock.patch.object(runner, "bwrap_available", return_value="/usr/bin/bwrap"):
            with self.assertRaises(runner.SandboxUnavailable) as ctx:
                runner.sandbox_kind("docker")
        self.assertIn("Docker no está instalado", str(ctx.exception))
        info.assert_called_once()

    def test_explicit_docker_without_daemon_or_image_explains_the_problem(self):
        cases = [
            ({"daemon": False, "detail": "daemon caído"}, "daemon caído"),
            ({"image_present": False, "detail": "falta imagen"}, "falta imagen"),
        ]
        for patch_values, expected in cases:
            with self.subTest(expected=expected), \
                    mock.patch.object(runner, "docker_info", return_value=docker_state(**patch_values)):
                with self.assertRaises(runner.SandboxUnavailable) as ctx:
                    runner.sandbox_kind("docker")
                self.assertIn(expected, str(ctx.exception))

    def test_explicit_bwrap_fails_when_missing(self):
        with mock.patch.object(runner, "bwrap_available", return_value=None), \
                mock.patch.object(runner, "docker_info", return_value=docker_state()):
            with self.assertRaises(runner.SandboxUnavailable):
                runner.sandbox_kind("bwrap")

    def test_auto_prefers_docker_then_bwrap_and_fails_closed(self):
        with mock.patch.object(runner, "docker_info", return_value=docker_state()), \
                mock.patch.object(runner, "bwrap_available", return_value="/usr/bin/bwrap"):
            self.assertEqual(runner.sandbox_kind("auto"), "docker")
        with mock.patch.object(runner, "docker_info", return_value=docker_state(installed=False)), \
                mock.patch.object(runner, "bwrap_available", return_value="/usr/bin/bwrap"):
            self.assertEqual(runner.sandbox_kind("auto"), "bwrap")
        with mock.patch.object(runner, "docker_info", return_value=docker_state(installed=False)), \
                mock.patch.object(runner, "bwrap_available", return_value=None):
            with self.assertRaises(runner.SandboxUnavailable):
                runner.sandbox_kind("auto")

    def test_unknown_mode_is_treated_as_auto(self):
        with mock.patch.object(runner, "docker_info", return_value=docker_state()), \
                mock.patch.object(runner, "bwrap_available", return_value=None):
            self.assertEqual(runner.sandbox_kind("raro"), "docker")

    def test_env_variable_enables_sandbox_and_mode_comes_from_settings(self):
        from app import agent

        with mock.patch.object(llm, "get_settings", return_value={"sandbox": False, "sandbox_mode": "bwrap"}), \
                mock.patch.dict(os.environ, {"BUGBOUNTY_SANDBOX": "1"}):
            self.assertEqual(agent._sandbox_config(), (True, "bwrap"))
        with mock.patch.object(llm, "get_settings", return_value={"sandbox": False}), \
                mock.patch.dict(os.environ, {"BUGBOUNTY_SANDBOX": ""}):
            self.assertEqual(agent._sandbox_config(), (False, "auto"))


class WrapperTests(unittest.TestCase):
    def test_docker_argv_is_restricted_and_mounts_only_the_task_dir(self):
        argv = ["/usr/bin/httpx", "-u", "https://app.example.com", "-silent"]
        with tempfile.TemporaryDirectory() as cwd, \
                mock.patch.object(runner, "docker_binary", return_value="/usr/bin/docker"):
            wrapped = runner.docker_argv(argv, cwd, "bugbounty-ai-testname")
        joined = " ".join(wrapped)
        self.assertEqual(wrapped[0], "/usr/bin/docker")
        self.assertEqual(wrapped[1], "run")
        for expected in ("--rm", "--name bugbounty-ai-testname", "--cap-drop ALL",
                         "--security-opt no-new-privileges:true", "--read-only",
                         "--pids-limit 256", "--memory 2g", "--cpus 2",
                         f"--user {runner.os.getuid()}:{runner.os.getgid()}",
                         f"-v {cwd}:/work:rw", "--workdir /work",
                         f"{runner.DOCKER_IMAGE} httpx -u https://app.example.com -silent"):
            self.assertIn(expected, joined)
        self.assertEqual(joined.count(str(cwd)), 1)
        self.assertIn("--tmpfs /tmp:rw,nosuid,size=256m", joined)

    def test_wrap_sandbox_generates_unique_container_names(self):
        with mock.patch.object(runner, "docker_binary", return_value="/usr/bin/docker"), \
                mock.patch.object(runner, "sandbox_kind", return_value="docker"), \
                tempfile.TemporaryDirectory() as cwd:
            a, name_a = runner.wrap_sandbox(["nmap", "-h"], cwd, "docker")
            b, name_b = runner.wrap_sandbox(["nmap", "-h"], cwd, "docker")
        self.assertTrue(name_a.startswith("bugbounty-ai-"))
        self.assertNotEqual(name_a, name_b)
        self.assertIn(name_a, a)
        self.assertIn(name_b, b)

    def test_wrap_sandbox_bwrap_keeps_read_only_root(self):
        with mock.patch.object(runner, "sandbox_kind", return_value="bwrap"), \
                mock.patch.object(runner, "bwrap_available", return_value="/usr/bin/bwrap"), \
                tempfile.TemporaryDirectory() as cwd:
            argv, container = runner.wrap_sandbox(["curl", "-s", "https://app.example.com"], cwd, "auto")
        self.assertIsNone(container)
        self.assertEqual(argv[:3], ["/usr/bin/bwrap", "--ro-bind", "/"])
        self.assertIn(cwd, argv)
        self.assertIn("--die-with-parent", argv)


class RunAndApiTests(unittest.TestCase):
    def test_run_executes_wrapped_command_and_removes_container(self):
        async def scenario():
            with mock.patch.object(runner, "wrap_sandbox",
                                   return_value=([sys.executable, "-c", "print('desde contenedor')"],
                                                 "bugbounty-ai-fake")), \
                    mock.patch.object(runner, "_remove_container", mock.AsyncMock()) as remove:
                result = await runner.run(["fake"], "/tmp", 10, lambda _: None,
                                          sandbox=True, sandbox_mode="docker")
                self.assertEqual(result["exit_code"], 0)
                self.assertIn("desde contenedor", result["output"])
                remove.assert_awaited_once_with("bugbounty-ai-fake")
        asyncio.run(scenario())

    def test_sandbox_status_reports_docker_image_and_bwrap(self):
        with mock.patch.object(runner, "docker_info", return_value=docker_state()) as info, \
                mock.patch.object(runner, "bwrap_available", return_value="/usr/bin/bwrap"):
            st = runner.sandbox_status(force=True)
        info.assert_called_once_with(force=True)
        self.assertTrue(st["available"])
        self.assertTrue(st["docker"]["image_present"])
        self.assertTrue(st["bwrap"]["installed"])
        self.assertEqual(st["modes"], ["auto", "bwrap", "docker"])

    def test_sandbox_status_endpoint_and_build_endpoint(self):
        from fastapi.testclient import TestClient
        from app.routers import settings_api
        from app.main import app

        client = TestClient(app, base_url="http://127.0.0.1:8000")
        self.addCleanup(client.close)
        with mock.patch.object(runner, "sandbox_status",
                               return_value={"available": True, "modes": ["auto"]}) as status:
            reply = client.get("/api/sandbox/status")
            self.assertEqual(reply.status_code, 200)
            self.assertEqual(reply.json()["available"], True)
            status.assert_called_once()
            with mock.patch.object(runner, "build_docker_image",
                                   return_value={"ok": True, "image": "x", "output": ""}):
                built = client.post("/api/sandbox/build")
                self.assertEqual(built.status_code, 200)
                self.assertTrue(built.json()["ok"])
            with mock.patch.object(runner, "build_docker_image",
                                   side_effect=runner.SandboxUnavailable("Docker no está instalado")):
                bad = client.post("/api/sandbox/build")
                self.assertEqual(bad.status_code, 400)
                self.assertIn("Docker", bad.json()["detail"])
        self.assertIsNotNone(settings_api)

    def test_execute_step_fails_closed_when_docker_is_unavailable(self):
        from app import agent
        import sqlite3

        old = db._conn
        old_root = db.PROJECTS_ROOT
        with tempfile.TemporaryDirectory() as tmp:
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            conn.row_factory = sqlite3.Row
            db._conn = conn
            db.PROJECTS_ROOT = Path(tmp)
            try:
                db.init_db()
                project = db.insert("projects", {
                    "name": "Demo", "platform": "otro",
                    "in_scope": [{"type": "domain", "value": "app.example.com"}]})
                scan = db.insert("scans", {"project_id": project["id"], "status": "running"})
                step = db.insert("steps", {"scan_id": scan["id"], "idx": 0, "tool": "httpx",
                                           "title": "demo", "command": "httpx -u https://app.example.com"})
                llm.save_settings({"auto_execute": True, "sandbox": True, "sandbox_mode": "docker",
                                   "command_timeout": 10})
                with mock.patch.object(tools, "resolve_binary", return_value=("httpx", "/usr/bin/httpx")), \
                        mock.patch.object(runner, "docker_info",
                                          return_value=docker_state(installed=False)), \
                        mock.patch.object(runner, "bwrap_available", return_value="/usr/bin/bwrap"), \
                        mock.patch("asyncio.create_subprocess_exec",
                                   side_effect=AssertionError("no debe lanzar nada")), \
                        mock.patch.object(agent.noise, "acquire", mock.AsyncMock()), \
                        mock.patch.object(agent.noise, "observe"):
                    asyncio.run(agent.execute_step(step))
                saved = db.get("steps", step["id"])
                self.assertEqual(saved["status"], "manual")
                self.assertIn("Sandbox no disponible", saved["reason"])
                self.assertIn("Docker", saved["reason"])
            finally:
                conn.close()
                db._conn = old
                db.PROJECTS_ROOT = old_root


class VerifySandboxTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old_conn, self.old_root = db._conn, db.PROJECTS_ROOT
        db._conn = sqlite3.connect(":memory:", check_same_thread=False)
        db._conn.row_factory = sqlite3.Row
        db.PROJECTS_ROOT = Path(tmp.name)
        self.addCleanup(self.restore)
        db.init_db()
        llm.save_settings({"sandbox": True, "sandbox_mode": "docker"})
        self.project = db.row_out(db.insert("projects", {
            "name": "Demo", "platform": "otro",
            "in_scope": [{"type": "domain", "value": "app.example.com"}]}))
        self.finding = db.row_out(db.insert("findings", {
            "project_id": self.project["id"], "title": "Demo", "severity": "low",
            "reproduction": [{"title": "Paso", "command": "curl -s https://app.example.com/"}]}))

    def restore(self):
        db._conn.close()
        db._conn, db.PROJECTS_ROOT = self.old_conn, self.old_root

    def test_curl_verification_fails_closed_when_docker_is_unavailable(self):
        from app import agent

        with mock.patch.object(runner, "docker_info", return_value=docker_state(installed=False)), \
                mock.patch.object(runner, "bwrap_available", return_value="/usr/bin/bwrap"), \
                mock.patch("asyncio.create_subprocess_exec",
                           side_effect=AssertionError("no debe ejecutar curl")), \
                mock.patch.object(agent, "analyze_reproduction_output", mock.AsyncMock()) as analyze:
            result = asyncio.run(agent.verify_reproduction_step(
                self.finding, self.project, 0, command="curl -s https://app.example.com/"))
        self.assertEqual(result["verdict"], "inconcluso")
        self.assertIn("Sandbox no disponible", result["explicacion"])
        self.assertIn("Docker no está instalado", result["explicacion"])
        self.assertFalse(result["confirma_vulnerabilidad"])
        analyze.assert_not_called()

    def test_read_only_code_verification_fails_closed_without_sandbox(self):
        from app import agent

        with mock.patch.object(runner, "docker_info", return_value=docker_state(installed=False)), \
                mock.patch.object(runner, "bwrap_available", return_value=None), \
                mock.patch("asyncio.create_subprocess_exec",
                           side_effect=AssertionError("no debe ejecutar comandos")), \
                mock.patch.object(agent, "analyze_reproduction_output", mock.AsyncMock()) as analyze:
            result = asyncio.run(agent.verify_reproduction_step(
                self.finding, self.project, 0, command="pwd"))
        self.assertEqual(result["verdict"], "inconcluso")
        self.assertIn("Sandbox no disponible", result["explicacion"])
        self.assertEqual(result["comando_ejecutado"], "pwd")
        analyze.assert_not_called()


if __name__ == "__main__":
    unittest.main()
