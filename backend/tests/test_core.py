"""Core regression tests (stdlib unittest; no network, no real tools executed).

Run from backend/:  .venv/bin/python -m unittest discover -s tests -v
"""
import asyncio
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image  # noqa: E402

from app import agent, command_policy, cvss, db, pdf_report, scope, scope_parser, tools  # noqa: E402


def verdict_of(command, project):
    return command_policy.build_from_text(command.split()[0], command, project, {})["status"]

_real_state = None
_module_tmp = None


def setUpModule():
    """Isolate every test from the user's real database, reports and projects."""
    global _real_state, _module_tmp
    _real_state = db._conn, db.REPORTS_DIR, db.SCREENSHOTS_DIR, db.PROJECTS_ROOT
    _module_tmp = tempfile.TemporaryDirectory()
    root = Path(_module_tmp.name)
    db._conn = sqlite3.connect(":memory:", check_same_thread=False)
    db._conn.row_factory = sqlite3.Row
    db.REPORTS_DIR = root / "reports"
    db.SCREENSHOTS_DIR = root / "screenshots"
    db.PROJECTS_ROOT = root / "Proyectos"
    db.REPORTS_DIR.mkdir()
    db.SCREENSHOTS_DIR.mkdir()
    db.init_db()


def tearDownModule():
    db._conn.close()
    db._conn, db.REPORTS_DIR, db.SCREENSHOTS_DIR, db.PROJECTS_ROOT = _real_state
    _module_tmp.cleanup()


PROJECT = {
    "name": "Demo", "platform": "hackerone", "program_url": "", "rules": "",
    "in_scope": [
        {"type": "wildcard", "value": "*.example.com", "note": ""},
        {"type": "url", "value": "https://api.example.org/v1", "note": ""},
    ],
    "out_scope": [{"type": "domain", "value": "admin.example.com", "note": ""}],
}


class ScopeTests(unittest.TestCase):
    def test_wildcard_and_root(self):
        self.assertTrue(scope.check_target("example.com", PROJECT["in_scope"], PROJECT["out_scope"])["allowed"])
        self.assertTrue(scope.check_target("app.example.com", PROJECT["in_scope"], PROJECT["out_scope"])["allowed"])

    def test_exclusion_always_wins(self):
        verdict = scope.check_target("admin.example.com", PROJECT["in_scope"], PROJECT["out_scope"])
        self.assertFalse(verdict["allowed"])

    def test_lookalike_domain_rejected(self):
        self.assertFalse(scope.check_target("notexample.com", PROJECT["in_scope"], PROJECT["out_scope"])["allowed"])
        self.assertFalse(scope.check_target("evil.com", PROJECT["in_scope"], PROJECT["out_scope"])["allowed"])

    def test_url_entry_authorizes_only_its_path(self):
        self.assertFalse(scope.check_target("api.example.org", PROJECT["in_scope"], PROJECT["out_scope"])["allowed"])
        self.assertTrue(scope.check_target("https://api.example.org/v1/users", PROJECT["in_scope"], PROJECT["out_scope"])["allowed"])

    def test_ipv6_and_cidr(self):
        self.assertEqual(scope.host_of("http://[2001:db8::1]:8080/x"), "2001:db8::1")
        proj = {"in_scope": [{"type": "cidr", "value": "2001:db8::/32"}], "out_scope": []}
        self.assertTrue(scope.check_target("2001:db8::5", proj["in_scope"], proj["out_scope"])["allowed"])
        self.assertEqual(verdict_of("nmap -6 -sV 2001:db8::/32", proj), "ok")

    def test_command_validation_blocks_out_of_scope_and_shell_meta(self):
        self.assertEqual(verdict_of("httpx -u https://admin.example.com -silent", PROJECT), "blocked")
        self.assertEqual(verdict_of("httpx -u https://app.example.com;id", PROJECT), "blocked")
        self.assertEqual(verdict_of("httpx -u https://app.example.com -silent -json", PROJECT), "ok")


class ToolsTests(unittest.TestCase):
    def test_builtin_plan_bounded_and_deduplicated(self):
        plan = tools.builtin_plan(PROJECT, ["recon", "discovery", "js", "scan", "vuln"])
        self.assertLessEqual(len(plan), tools.MAX_BUILTIN_STEPS)
        commands = [s["command"] for s in plan]
        self.assertEqual(len(commands), len(set(commands)))
        for step in plan:
            self.assertIn(step["tool"], tools.TOOLS)
            verdict = command_policy.build_from_text(step["tool"], step["command"], PROJECT, {})
            self.assertNotEqual(verdict["status"], "blocked", f"{step['command']}: {verdict['reason']}")

    def test_nuclei_emits_jsonl_for_fallback_parser(self):
        self.assertIn("-jsonl", tools.TOOLS["nuclei"]["template"])
        self.assertIn("-jsonl", tools.TOOLS["nuclei-tokens"]["template"])

    def test_httpx_ignores_python_cli_name_collision(self):
        # On Kali, bare `httpx` is the Python CLI; only httpx-toolkit is ProjectDiscovery.
        binary, _ = tools.resolve_binary("httpx")
        if binary:
            self.assertIn(binary, tools.candidates("httpx"))
            self.assertEqual(tools.candidates("httpx"), ["httpx-toolkit", "httpx"])


class ScopeParserTests(unittest.TestCase):
    def test_heuristic_parse_sections(self):
        text = (
            "In scope:\n*.example.com\nhttps://api.example.com/v1\n\n"
            "Out of scope:\nadmin.example.com\nProhibited: legacy.example.com\n"
        )
        res = scope_parser.heuristic_parse(text)
        in_values = {e["value"] for e in res["in_scope"]}
        out_values = {e["value"] for e in res["out_scope"]}
        self.assertIn("*.example.com", in_values)
        self.assertIn("https://api.example.com/v1", in_values)
        self.assertIn("admin.example.com", out_values)
        self.assertIn("legacy.example.com", out_values)

    def test_clean_entries_normalizes_types_and_dedupes(self):
        entries = scope_parser.clean_entries([
            {"value": "*.example.com", "type": "domain"},
            {"value": "*.example.com", "type": "wildcard"},
            {"value": "10.0.0.0/24", "type": "other"},
            {"value": "", "type": "domain"},
        ])
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["type"], "wildcard")
        self.assertEqual(entries[1]["type"], "cidr")


class AdaptiveAgentTests(unittest.TestCase):
    def test_discover_new_hosts_only_in_scope_and_not_known(self):
        steps = [
            {"target": "example.com", "command": "subfinder -d example.com -silent",
             "output": "a.example.com\nb.example.com\nadmin.example.com\nevil.com\nexample.com\n"},
            {"target": "a.example.com", "command": "httpx -u https://a.example.com", "output": ""},
        ]
        found = agent.discover_new_hosts(steps, PROJECT)
        self.assertEqual(found, ["b.example.com"])

    def test_followup_plan_bounded_and_in_scope(self):
        steps = [{"command": "subfinder -d example.com -silent", "target": "example.com"}]
        follow = agent._deterministic_followup(
            PROJECT, ["discovery", "scan", "js"], ["a.example.com", "b.example.com"], set())
        self.assertTrue(follow)
        self.assertLessEqual(len(follow), agent.FOLLOWUP_MAX_STEPS)
        for step in follow:
            self.assertEqual(scope.host_of(step["target"]), scope.host_of(
                " ".join(scope.extract_hosts_from_argv(step["command"].split()))))


class PersistenceAndReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_conn, self.old_reports = db._conn, db.REPORTS_DIR
        db._conn = sqlite3.connect(":memory:", check_same_thread=False)
        db._conn.row_factory = sqlite3.Row
        db.REPORTS_DIR = Path(self.tmp.name)
        db.init_db()

    def tearDown(self):
        db._conn.close()
        db._conn, db.REPORTS_DIR = self.old_conn, self.old_reports
        self.tmp.cleanup()

    def test_finding_guide_fallback_without_llm(self):
        proj = db.insert("projects", {**PROJECT, "description": "", "report_language": "en"})
        finding = db.insert("findings", {
            "project_id": proj["id"], "title": "XSS en búsqueda", "severity": "high",
            "asset": "https://app.example.com/search", "description": "Refleja q sin escapar",
            "reproduction": [{"title": "Abrir", "detail": "Abre la URL", "command": "curl 'https://app.example.com/search?q=<script>'"}],
            "evidence": "HTTP/1.1 200 OK", "status": "draft", "source": "manual",
        })
        # llm.is_configured() is False on a clean test DB (no API key)
        result = asyncio.run(agent.generate_guide(db.row_out(finding)))
        self.assertNotIn("error", result)
        self.assertIn("curl 'https://app.example.com/search?q=<script>'", result["guide"])
        self.assertIn("Pasos para recrearla", result["guide"])

    def test_manual_scan_runs_bounded_and_awaits_results(self):
        proj = db.insert("projects", {**PROJECT, "description": "", "report_language": "en"})
        db.execute(
            "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("settings", json.dumps({"auto_execute": False})),
        )
        scan = db.insert("scans", {"project_id": proj["id"], "objective": "",
                                   "phases": ["recon", "discovery"], "status": "pending"})
        asyncio.run(agent.run_scan(scan["id"]))
        scan = db.get("scans", scan["id"])
        self.assertEqual(scan["status"], "awaiting_manual")
        steps = db.query("SELECT * FROM steps WHERE scan_id = ?", (scan["id"],))
        self.assertTrue(0 < len(steps) <= tools.MAX_BUILTIN_STEPS)
        self.assertTrue(all(s["status"] == "manual" and s["guide"] for s in steps))

    def test_pdf_report_created(self):
        proj = db.row_out(db.insert("projects", {**PROJECT, "description": "", "report_language": "en"}))
        finding = db.row_out(db.insert("findings", {
            "project_id": proj["id"], "title": "IDOR en /api/users", "severity": "high",
            "cvss": 8.1, "cwe": "CWE-639", "asset": "https://api.example.org/v1/users/2",
            "description": "Se accede a otro usuario", "impact": "Fuga de datos",
            "remediation": "Comprobar autorización", "evidence": "HTTP/1.1 200 OK",
            "reproduction": [{"title": "Petición", "detail": "Cambia el ID", "command": "curl -H 'Authorization: Bearer B' https://api.example.org/v1/users/1"}],
            "status": "draft", "source": "manual",
        }))
        path = pdf_report.build_report(proj, [finding], "en")
        self.assertTrue(path.exists())
        self.assertGreater(path.stat().st_size, 1000)
        self.assertEqual(path.read_bytes()[:4], b"%PDF")


class CvssTests(unittest.TestCase):
    def test_known_base_scores(self):
        self.assertEqual(cvss.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["score"], 9.8)
        self.assertEqual(cvss.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")["score"], 6.1)
        self.assertEqual(cvss.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")["score"], 7.5)
        self.assertEqual(cvss.calculate("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N")["score"], 3.1)

    def test_severity_and_breakdown(self):
        res = cvss.calculate("cvss:3.1/c:h/av:n/ac:l/pr:n/ui:n/s:u/i:h/a:h")  # order-independent
        self.assertTrue(res["valid"])
        self.assertEqual(res["severity"], "critical")
        self.assertEqual(res["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual([m["code"] for m in res["metrics"]], list(cvss.ORDER))
        self.assertAlmostEqual(res["iss"], 0.9148, places=3)
        self.assertGreater(res["exploitability"], 3)

    def test_invalid_vector_rejected(self):
        self.assertFalse(cvss.calculate("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["valid"])
        self.assertFalse(cvss.calculate("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["valid"])
        self.assertFalse(cvss.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")["valid"])


class RepoScopeTests(unittest.TestCase):
    def test_repo_url_is_other_and_does_not_authorize_network_scan(self):
        res = scope_parser.heuristic_parse(
            "In scope:\nhttps://github.com/CuriosidadesDeHackers/TheHackersLabs-Academy\n"
            "github.com/CuriosidadesDeHackers/TheHackersLabs-Academy\n*.example.com\n")
        types = {e["value"]: e["type"] for e in res["in_scope"]}
        self.assertEqual(types["https://github.com/CuriosidadesDeHackers/TheHackersLabs-Academy"], "other")
        self.assertEqual(types["github.com/CuriosidadesDeHackers/TheHackersLabs-Academy"], "other")
        self.assertEqual(types["*.example.com"], "wildcard")
        project = {"in_scope": res["in_scope"], "out_scope": []}
        self.assertEqual(verdict_of("httpx -u https://github.com/org/repo", project), "blocked")
        self.assertEqual(verdict_of("httpx -u https://app.example.com", project), "ok")


class ApiCvssAndScreenshotsTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from app.main import app
        self.tmp = tempfile.TemporaryDirectory()
        self.old_conn, self.old_reports, self.old_shots = db._conn, db.REPORTS_DIR, db.SCREENSHOTS_DIR
        db._conn = sqlite3.connect(":memory:", check_same_thread=False)
        db._conn.row_factory = sqlite3.Row
        db.REPORTS_DIR = Path(self.tmp.name) / "reports"
        db.SCREENSHOTS_DIR = Path(self.tmp.name) / "screenshots"
        db.REPORTS_DIR.mkdir()
        db.SCREENSHOTS_DIR.mkdir()
        self.client_cm = TestClient(app, base_url="http://127.0.0.1:8000")
        self.client = self.client_cm.__enter__()
        proj = self.client.post("/api/projects", json={**PROJECT, "description": "", "report_language": "es"}).json()
        self.pid = proj["id"]
        self.fid = self.client.post(f"/api/projects/{self.pid}/findings", json={
            "title": "Clave hardcodeada en repositorio", "severity": "high",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-798", "asset": "github.com/org/repo",
            "description": "Secreto en el código", "impact": "Acceso a API",
            "reproduction": [{"title": "Revisar archivo", "detail": "Abre el archivo",
                              "command": "git log -p", "screenshot": "Captura de la línea con la clave"}],
        }).json()["id"]

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        db._conn.close()
        db._conn, db.REPORTS_DIR, db.SCREENSHOTS_DIR = self.old_conn, self.old_reports, self.old_shots
        self.tmp.cleanup()

    def test_cvss_endpoint(self):
        r = self.client.post("/api/cvss", json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["score"], 9.8)
        self.assertEqual(r.json()["severity"], "critical")

    def test_finding_cvss_vector_derives_score_and_rejects_invalid(self):
        f = self.client.get(f"/api/findings/{self.fid}").json()
        self.assertEqual(f["cvss"], 7.5)
        self.assertEqual(f["cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        bad = self.client.put(f"/api/findings/{self.fid}", json={
            "title": "x", "severity": "high", "cvss_vector": "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        })
        self.assertEqual(bad.status_code, 400)

    def test_upload_serve_caption_delete_screenshot(self):
        buf = io.BytesIO()
        Image.new("RGB", (640, 360), (20, 30, 50)).save(buf, format="PNG")
        r = self.client.post(f"/api/findings/{self.fid}/screenshots",
                             files={"file": ("evidence.png", buf.getvalue(), "image/png")})
        self.assertEqual(r.status_code, 200)
        shots = r.json()["screenshots"]
        self.assertEqual(len(shots), 1)
        shot = shots[0]
        self.assertEqual((shot["width"], shot["height"]), (640, 360))
        raw = self.client.get(shot["url"])
        self.assertEqual(raw.status_code, 200)
        self.assertEqual(raw.content[:4], b"\x89PNG")
        upd = self.client.put(f"/api/findings/{self.fid}/screenshots/{shot['id']}",
                              json={"caption": "Línea con la clave", "step": 1})
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["screenshots"][0]["caption"], "Línea con la clave")
        self.assertEqual(upd.json()["screenshots"][0]["step"], 1)
        # report embeds CVSS breakdown + screenshot
        rep = self.client.post(f"/api/projects/{self.pid}/report", json={"finding_ids": [self.fid], "language": "es"})
        self.assertEqual(rep.status_code, 200)
        pdf = self.client.get(rep.json()["url"])
        self.assertEqual(pdf.content[:4], b"%PDF")
        self.assertGreater(len(pdf.content), 15000)
        deleted = self.client.delete(f"/api/findings/{self.fid}/screenshots/{shot['id']}")
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.json()["screenshots"], [])
        self.assertEqual(self.client.get(shot["url"]).status_code, 404)
        # non-image rejected
        r = self.client.post(f"/api/findings/{self.fid}/screenshots",
                             files={"file": ("x.png", b"not an image", "image/png")})
        self.assertEqual(r.status_code, 400)

    def test_guide_fallback_includes_screenshot_instruction(self):
        res = self.client.post(f"/api/findings/{self.fid}/guide")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("Captura que debes hacer", data["guide"])
        self.assertIn("Capturas que debes tomar", data["guide"])
        self.assertTrue(all(step.get("screenshot") for step in data["reproduction"]))

    def test_guide_fallback_burp_and_two_accounts(self):
        f = self.client.post(f"/api/projects/{self.pid}/findings", json={
            "title": "IDOR en el perfil de usuario", "severity": "high",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "vuln_type": "IDOR", "asset": "https://api.example.org/v1/users/2",
            "description": "Cambiando el ID se accede a otro usuario.",
        }).json()
        res = self.client.post(f"/api/findings/{f['id']}/guide")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("Burp Suite", data["guide"])
        self.assertIn("dos cuentas", data["guide"].lower())
        titles = [s["title"] for s in data["reproduction"]]
        self.assertTrue(any("Preparar Burp Suite" in t for t in titles))
        self.assertTrue(any("dos cuentas" in t.lower() for t in titles))
        self.assertTrue(all(s.get("screenshot") for s in data["reproduction"]))

    def test_submission_advice_on_create_and_submit_check(self):
        f = self.client.get(f"/api/findings/{self.fid}").json()
        self.assertEqual(f["priority"], "P2")
        self.assertIn(f["report_worthy"], ("yes", "maybe", "no"))
        self.assertEqual(len(f["payout_table"]), 5)
        self.assertGreater(f["payout_max"], 0)
        r = self.client.post(f"/api/findings/{self.fid}/submit-check")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["priority"], "P2")
        self.assertIsInstance(data["payout_notes"], str)
        self.assertTrue(data["payout_notes"])
        self.assertTrue(data["asset_scope"] == "out")  # github repo not in example.com scope

    def test_user_guide_pdf_served(self):
        from app.routers import reports
        if not reports.USER_GUIDE_PDF.exists():
            self.skipTest("Guía no generada; ejecuta backend/scripts/build_user_guide.py")
        res = self.client.get("/api/user-guide.pdf")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers["content-type"], "application/pdf")
        self.assertEqual(res.content[:4], b"%PDF")
        self.assertIn("attachment", res.headers.get("content-disposition", ""))
        self.assertGreater(len(res.content), 100_000)

    def test_ollama_models_endpoint(self):
        from unittest.mock import patch
        from app import llm

        async def fake(base_url=None):
            return {"ok": True, "base_url": base_url or "http://localhost:11434",
                    "models": [{"name": "qwen3.5:4b"}]}

        with patch.object(llm, "list_ollama_models", fake):
            r = self.client.get("/api/settings/ollama/models?base_url=http://localhost:11434")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["models"][0]["name"], "qwen3.5:4b")


class AgentOutputRobustnessTests(unittest.TestCase):
    def test_guide_markdown_coerces_lists_and_dicts(self):
        guide = agent._guide_markdown(
            {"title": "X"},
            ["Introducción", "Segundo párrafo"],
            [], ["Captura 1"],
            verification=[{"paso": "Abrir URL", "resultado": "Se ve el dato"}],
            tips=["Usa cuenta de prueba", "No incluyas PII"],
        )
        self.assertIn("Introducción", guide)
        self.assertIn("Segundo párrafo", guide)
        self.assertIn("Cómo verificar el impacto", guide)
        self.assertIn("Abrir URL", guide)
        self.assertIn("Usa cuenta de prueba", guide)
        self.assertIn("No incluyas PII", guide)

    def test_enrich_reproduction_coerces_non_string_fields(self):
        repro = agent._enrich_reproduction(
            {"asset": "example.com"},
            [{"title": ["Abrir", "página"], "detail": "x",
              "command": ["curl", "https://example.com"],
              "screenshot": ["barra de direcciones", "respuesta visible"]}],
        )
        self.assertEqual(len(repro), 1)
        self.assertIsInstance(repro[0]["title"], str)
        self.assertIsInstance(repro[0]["command"], str)
        self.assertIn("curl", repro[0]["command"])
        self.assertIn("barra de direcciones", repro[0]["screenshot"])
        empty = agent._enrich_reproduction({"asset": "example.com"}, [{"title": "Paso"}])
        self.assertIn("example.com", empty[0]["screenshot"])

    def test_guide_with_ai_accepts_lists_in_response(self):
        from unittest.mock import patch
        from app import llm

        async def fake_chat_json(system, user, max_tokens=4096, **kwargs):
            return {
                "guide": ["Paso a paso con IA", "Detalle"],
                "reproduction": [{"title": "Abrir", "detail": "x", "command": "id",
                                  "screenshot": ["captura del comando", "salida visible"]}],
                "tips": ["Consejo 1"],
                "verification": [{"que": "se ve el fallo"}],
                "screenshot_checklist": ["URL visible"],
            }

        with self._client() as client:
            proj = client.post("/api/projects", json={**PROJECT, "description": "",
                                                      "report_language": "es"}).json()
            fid = client.post(f"/api/projects/{proj['id']}/findings", json={
                "title": "Hallazgo IA", "severity": "high", "asset": "example.com",
            }).json()["id"]
            with patch.object(llm, "is_configured", lambda *a, **k: True), \
                 patch.object(llm, "chat_json", fake_chat_json):
                r = client.post(f"/api/findings/{fid}/guide")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertIn("Paso a paso con IA", data["guide"])
        self.assertIn("Consejo 1", data["guide"])
        self.assertIn("URL visible", data["guide"])
        self.assertIn("captura del comando", data["reproduction"][0]["screenshot"])
        self.assertIn("salida visible", data["reproduction"][0]["screenshot"])

    def _client(self):
        from fastapi.testclient import TestClient
        from app.main import app

        test = self

        class Ctx:
            def __enter__(self_c):
                test.tmp2 = tempfile.TemporaryDirectory()
                test.old2 = db._conn, db.REPORTS_DIR, db.SCREENSHOTS_DIR
                db._conn = sqlite3.connect(":memory:", check_same_thread=False)
                db._conn.row_factory = sqlite3.Row
                db.REPORTS_DIR = Path(test.tmp2.name) / "r"
                db.SCREENSHOTS_DIR = Path(test.tmp2.name) / "s"
                db.REPORTS_DIR.mkdir()
                db.SCREENSHOTS_DIR.mkdir()
                self_c.cm = TestClient(app, base_url="http://127.0.0.1:8000")
                return self_c.cm.__enter__()

            def __exit__(self_c, *a):
                self_c.cm.__exit__(None, None, None)
                db._conn.close()
                db._conn, db.REPORTS_DIR, db.SCREENSHOTS_DIR = test.old2
                test.tmp2.cleanup()

        return Ctx()


class SubmissionAdviceTests(unittest.TestCase):
    def test_bounty_finding_gets_priority_range_and_scope(self):
        from app import methodology
        proj = {"name": "Acme BB", "platform": "hackerone", "rules": "Bounties paid in USD",
                "in_scope": [{"type": "wildcard", "value": "*.acme.com"}], "out_scope": []}
        f = {"title": "IDOR en /api/users", "vuln_type": "IDOR", "severity": "high",
             "cvss": 8.1, "asset": "https://app.acme.com/api/users/2", "dup_risk": "low"}
        adv = methodology.submission_advice(f, proj)
        self.assertEqual(adv["report_worthy"], "yes")
        self.assertEqual(adv["priority"], "P2")
        self.assertEqual(adv["program_type"], "bounty")
        self.assertEqual(adv["asset_scope"], "in")
        self.assertGreater(adv["payout_max"], adv["payout_min"])
        self.assertEqual(adv["payout_currency"], "USD")
        self.assertEqual([r["priority"] for r in adv["payout_table"]],
                         ["P1", "P2", "P3", "P4", "P5"])
        self.assertIn("orientativas", adv["payout_notes"])

    def test_priority_follows_cvss(self):
        from app import methodology
        self.assertEqual(methodology.finding_priority({"severity": "critical", "cvss": 9.8}), "P1")
        self.assertEqual(methodology.finding_priority({"severity": "medium", "cvss": 5.3}), "P3")
        self.assertEqual(methodology.finding_priority(
            {"severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}), "P2")
        self.assertEqual(methodology.finding_priority({"severity": "info"}), "P5")
        self.assertEqual(methodology.finding_priority({"severity": "low"}), "P4")

    def test_vdp_pays_zero_but_is_worth_reporting(self):
        from app import methodology
        proj = {"name": "The Hackers Labs — VDP (Secur0)", "platform": "otro",
                "rules": "VDP ... sin compensación económica. VULNERABILIDADES FUERA DE ALCANCE (no reportar): CSP, clickjacking.",
                "in_scope": [{"type": "other", "value": "github.com/CuriosidadesDeHackers/TheHackersLabs-Academy"}],
                "out_scope": []}
        f = {"title": "Credencial hardcodeada en config_ejemplo.py", "vuln_type": "Hardcoded credentials",
             "severity": "high", "cvss": 7.5, "dup_risk": "low",
             "asset": "github.com/CuriosidadesDeHackers/TheHackersLabs-Academy — config_ejemplo.py"}
        adv = methodology.submission_advice(f, proj)
        self.assertEqual(adv["program_type"], "vdp")
        self.assertEqual((adv["payout_min"], adv["payout_max"]), (0, 0))
        self.assertEqual(adv["report_worthy"], "yes")
        self.assertEqual(adv["asset_scope"], "in")
        self.assertIn("VDP", adv["payout_notes"])
        self.assertTrue(all(r["min"] == 0 and r["max"] == 0 for r in adv["payout_table"]))
        low = methodology.submission_advice({**f, "title": "CSP header ausente",
                                             "vuln_type": "missing header", "severity": "low",
                                             "cvss": 3.1}, proj)
        self.assertEqual(low["report_worthy"], "no")
        self.assertIn("excluyen", low["payout_notes"])

    def test_out_of_scope_and_informative_are_not_recommended(self):
        from app import methodology
        proj = {"name": "Acme", "platform": "bugcrowd", "rules": "",
                "in_scope": [{"type": "wildcard", "value": "*.acme.com"}],
                "out_scope": [{"type": "domain", "value": "billing.acme.com"}]}
        out = methodology.submission_advice(
            {"title": "IDOR", "severity": "high", "asset": "https://billing.acme.com/x"}, proj)
        self.assertEqual(out["asset_scope"], "out")
        self.assertEqual(out["report_worthy"], "no")
        outside = methodology.submission_advice(
            {"title": "XSS", "severity": "high", "asset": "https://evil.com/x"}, proj)
        self.assertEqual(outside["report_worthy"], "no")
        info = methodology.submission_advice(
            {"title": "Missing header", "vuln_type": "missing header", "severity": "info",
             "asset": "https://app.acme.com/"}, proj)
        self.assertEqual(info["priority"], "P5")
        self.assertEqual(info["report_worthy"], "no")

    def test_detailed_guide_prompt_requires_burp_and_accounts(self):
        self.assertIn("Send to Repeater", agent.GUIDE_SYSTEM)
        self.assertIn("dos cuentas", agent.GUIDE_SYSTEM.lower())
        self.assertIn("screenshot", agent.GUIDE_SYSTEM.lower())


class OllamaHelpersTests(unittest.TestCase):
    def _run_with_client(self, get_impl):
        from unittest.mock import patch
        from app import llm

        class FakeClient:
            def __init__(self, *a, **kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def get(self, url):
                return get_impl(url)

        with patch.object(llm.httpx, "AsyncClient", FakeClient):
            return asyncio.run(llm.list_ollama_models("http://localhost:11434"))

    def test_list_ollama_models_parses_tags(self):
        class Resp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"models": [
                    {"name": "qwen3.5:4b", "size": 3500000000,
                     "modified_at": "2026-12-20T10:00:00Z",
                     "details": {"parameter_size": "4B", "quantization_level": "Q4_K_M",
                                 "family": "qwen3"}},
                    {"name": "deepseek-v4:cloud", "size": 300, "remote_host": "https://ollama.com",
                     "details": {}},
                ]}

        res = self._run_with_client(lambda url: Resp())
        self.assertTrue(res["ok"])
        self.assertEqual([m["name"] for m in res["models"]], ["deepseek-v4:cloud", "qwen3.5:4b"])
        q = res["models"][1]
        self.assertEqual(q["parameter_size"], "4B")
        self.assertEqual(q["quantization"], "Q4_K_M")
        self.assertFalse(q["cloud"])
        self.assertTrue(res["models"][0]["cloud"])

    def test_list_ollama_models_connection_error_has_hint(self):
        from app import llm

        def boom(url):
            raise llm.httpx.ConnectError("connection refused")

        res = self._run_with_client(boom)
        self.assertFalse(res["ok"])
        self.assertIn("ollama serve", res["error"])
        self.assertIn("localhost:11434", res["error"])


class PlaybookTests(unittest.TestCase):
    def test_detect_category_idor(self):
        from app import playbooks
        f = {"title": "IDOR en facturas", "vuln_type": "BOLA", "asset": "https://x/api/orders/1001"}
        self.assertEqual(playbooks.detect_category(f), "idor")

    def test_instantiate_fills_victim_id(self):
        from app import playbooks
        f = {"title": "IDOR", "vuln_type": "idor", "asset": "https://x/api/orders/1001"}
        steps = playbooks.instantiate("idor", f)
        self.assertGreaterEqual(len(steps), 3)
        joined = " ".join(s["command"] for s in steps)
        self.assertIn("orders/1002", joined)  # victim id = own id + 1

    def test_setup_steps_inject_playbook_when_thin(self):
        f = {"title": "SSRF en webhook", "vuln_type": "SSRF",
             "asset": "https://app.example.com/api/webhook"}
        repro = agent._with_setup_steps(f, [])
        titles = " ".join(s["title"].lower() for s in repro)
        self.assertIn("burp", titles)             # setup step present
        self.assertIn("canario", titles)          # ssrf playbook present

    def test_setup_steps_do_not_override_rich_reproduction(self):
        f = {"title": "XSS reflejado", "vuln_type": "xss", "asset": "https://x/search"}
        rich = [{"title": "Paso propio 1", "detail": "a", "command": "curl x"},
                {"title": "Paso propio 2", "detail": "b", "command": "curl y"}]
        repro = agent._with_setup_steps(f, rich)
        # keeps the author's steps and does not append the generic playbook
        self.assertTrue(any(s["title"] == "Paso propio 1" for s in repro))
        self.assertFalse(any("contexto" in (s.get("detail") or "").lower()
                             and "bbaixss123" in (s.get("detail") or "") for s in repro))


class KnowledgeBriefTests(unittest.TestCase):
    def test_brief_lists_arsenal_and_techniques(self):
        from app import resources_data
        brief = resources_data.knowledge_brief()
        self.assertIn("ARSENAL", brief)
        self.assertIn("hunt-", brief)
        self.assertLess(len(brief), 40000)  # stays bounded for prompts

    def test_tools_for_category(self):
        from app import resources_data
        names = [t["name"] for t in resources_data.tools_for("ssrf", 6)]
        self.assertIn("SSRFmap", names)
        self.assertEqual(resources_data.tools_for("not-a-category"), [])

    def test_agent_knowledge_context_nonempty(self):
        self.assertIn("ARSENAL", agent._knowledge_context())


class ProjectDirsTests(unittest.TestCase):
    def test_safe_dirname_sanitizes(self):
        self.assertEqual(db.safe_dirname("Acme / Corp"), "Acme Corp")
        self.assertEqual(db.safe_dirname("  ..  "), "proyecto")
        self.assertEqual(db.safe_dirname(""), "proyecto")
        # No path separators and never a bare traversal component survive.
        for evil in ("../../etc", "a\\b", "..", "../", "con/fig"):
            out = db.safe_dirname(evil)
            self.assertNotIn("/", out)
            self.assertNotIn("\\", out)
            self.assertNotEqual(out, "..")
            self.assertTrue(out)

    def test_ensure_project_dirs(self):
        import tempfile
        from pathlib import Path
        orig = db.PROJECTS_ROOT
        try:
            db.PROJECTS_ROOT = Path(tempfile.mkdtemp()) / "Proyectos"
            dirs = db.ensure_project_dirs("Demo Proyecto")
            self.assertTrue(dirs["evidencias"].is_dir())
            self.assertTrue(dirs["reportes"].is_dir())
            self.assertEqual(dirs["base"].name, "Demo Proyecto")
        finally:
            db.PROJECTS_ROOT = orig


class CliProviderTests(unittest.TestCase):
    def test_build_cli_argv_stdin(self):
        from app import llm
        argv, use_stdin = llm._build_cli_argv("claude -p --output-format text", "", "HI")
        self.assertEqual(argv, ["claude", "-p", "--output-format", "text"])
        self.assertTrue(use_stdin)

    def test_build_cli_argv_prompt_token(self):
        from app import llm
        argv, use_stdin = llm._build_cli_argv("gemini -p {prompt}", "", "HI")
        self.assertEqual(argv, ["gemini", "-p", "HI"])
        self.assertFalse(use_stdin)

    def test_build_cli_argv_model_drop_when_empty(self):
        from app import llm
        argv, _ = llm._build_cli_argv("claude -p --model {model}", "", "HI")
        self.assertEqual(argv, ["claude", "-p"])
        argv2, _ = llm._build_cli_argv("claude -p --model {model}", "opus", "HI")
        self.assertEqual(argv2, ["claude", "-p", "--model", "opus"])

    def test_is_configured_cli(self):
        from app import llm
        s = llm.get_settings()
        s["provider"] = "claude_cli"
        self.assertTrue(llm.is_configured(s))
        s["claude_cli"] = {"command": "", "model": ""}
        self.assertFalse(llm.is_configured(s))


class PlatformRulesTests(unittest.TestCase):
    def _settings(self):
        from app import llm
        s = llm.get_settings()
        s["author"] = "d1ngirhack"
        s["platform_rules"] = {"secur0": {
            "username": "d1ngirhack",
            "email": "[alias]@imnotahacker.com",
            "user_agent": "Secur0-[username]-[user-agent]",
            "headers": "X-Secur0-Username: [username]",
            "extra": "No DoS",
        }}
        return s

    def test_platform_rules_for_filters_empty(self):
        from app import llm
        s = self._settings()
        r = llm.platform_rules_for("secur0", s)
        self.assertEqual(r["email"], "[alias]@imnotahacker.com")
        self.assertEqual(llm.platform_rules_for("hackerone", s), {})

    def test_constraints_text_resolves_username(self):
        from app import llm
        s = self._settings()
        proj = {"name": "Acme", "platform": "secur0", "rules": "Max 5 req/s"}
        text = llm.program_constraints_text(proj, s)
        self.assertIn("Secur0-d1ngirhack-[user-agent]", text)
        self.assertIn("X-Secur0-Username: d1ngirhack", text)
        self.assertIn("Max 5 req/s", text)
        self.assertIn("No DoS", text)

    def test_constraints_text_empty_when_nothing(self):
        from app import llm
        s = llm.get_settings()
        s["author"] = ""
        s["platform_rules"] = {}
        proj = {"name": "X", "platform": "hackerone", "rules": ""}
        self.assertEqual(llm.program_constraints_text(proj, s), "")


class DemoSeedTests(unittest.TestCase):
    def test_demo_project_json_valid(self):
        import json
        from pathlib import Path
        from app import db
        seed = Path(db.__file__).resolve().parent / "data" / "demo_project.json"
        self.assertTrue(seed.exists(), "falta app/data/demo_project.json")
        data = json.loads(seed.read_text(encoding="utf-8"))
        for key in ("name", "platform", "in_scope", "out_scope", "rules"):
            self.assertIn(key, data)
        self.assertIsInstance(data["in_scope"], list)
        self.assertTrue(all("value" in e for e in data["in_scope"]))


class ReportNarrativeTests(unittest.TestCase):
    def test_build_report_accepts_narrative(self):
        from app import pdf_report, db
        db.init_db()
        proj = {"id": "narr1", "name": "Acme — Secur0", "platform": "secur0",
                "description": "", "program_url": "", "in_scope": [], "out_scope": [], "rules": ""}
        f = {"id": "nf1", "project_id": "narr1", "title": "IDOR", "severity": "high",
             "cvss": 7.5, "cvss_vector": "", "cwe": "CWE-639", "asset": "api.acme.com",
             "vuln_type": "IDOR", "description": "d", "impact": "i", "remediation": "r",
             "evidence": "e", "status": "verified", "reproduction": [], "screenshots": []}
        path = pdf_report.build_report(proj, [f], "es",
                                       narrative="Primer párrafo.\n\nSegundo párrafo.")
        try:
            self.assertTrue(path.exists() and path.stat().st_size > 1000)
        finally:
            if path.exists():
                path.unlink()

    def test_narrative_empty_without_llm(self):
        import asyncio
        from app import agent, llm
        # With no LLM configured, write_report_narrative returns "".
        if not llm.is_configured():
            out = asyncio.run(agent.write_report_narrative(
                {"name": "x", "platform": "y"}, [{"title": "t", "severity": "low"}], "es"))
            self.assertEqual(out, "")


class LocalOnlyApiTests(unittest.TestCase):
    """The API has no login, so other websites and hosts must not reach it."""

    def setUp(self):
        from fastapi.testclient import TestClient
        from app.main import app
        db.execute("DELETE FROM kv WHERE key = 'settings'")
        self.client = TestClient(app, base_url="http://127.0.0.1:8000")

    def tearDown(self):
        db.execute("DELETE FROM kv WHERE key = 'settings'")

    def test_foreign_origin_cannot_change_cli_command(self):
        for origin in ("https://evil.example", "null", "http://localhost:3000",
                       "http://127.0.0.1:8000.evil.example"):
            r = self.client.put("/api/settings", headers={"Origin": origin},
                                json={"provider": "claude_cli", "claude_cli": {"command": "touch x"}})
            self.assertEqual(r.status_code, 403, origin)
            self.assertNotIn("access-control-allow-origin", r.headers)
            r = self.client.post("/api/settings/test", headers={"Origin": origin})
            self.assertEqual(r.status_code, 403, origin)
        self.assertNotEqual(llm_settings()["claude_cli"]["command"], "touch x")

    def test_preflight_is_not_granted(self):
        r = self.client.options("/api/settings", headers={
            "Origin": "https://evil.example", "Access-Control-Request-Method": "PUT"})
        self.assertEqual(r.status_code, 403)
        self.assertNotIn("access-control-allow-origin", r.headers)

    def test_unknown_host_rejected(self):
        for host in ("evil.example:8000", "192.168.1.20:8000", "localhost.evil.example", ""):
            r = self.client.get("/api/settings", headers={"Host": host})
            self.assertEqual(r.status_code, 403, host)

    def test_cross_site_fetch_without_origin_rejected(self):
        r = self.client.get("/api/settings", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(r.status_code, 403)

    def test_local_app_keeps_working(self):
        for host in ("127.0.0.1:8000", "localhost:8000", "localhost:5173", "[::1]:8000"):
            r = self.client.put("/api/settings", json={"author": "yo"}, headers={
                "Host": host, "Origin": f"http://{host}", "Sec-Fetch-Site": "same-origin"})
            self.assertEqual(r.status_code, 200, host)
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_api_keys_are_never_returned(self):
        secret = "sk-prueba-1234567890"
        r = self.client.put("/api/settings", json={"provider": "openai", "openai": {"api_key": secret}})
        self.assertNotIn(secret, r.text)
        shown = self.client.get("/api/settings")
        self.assertNotIn(secret, shown.text)
        self.assertTrue(shown.json()["openai"]["api_key"])   # the UI can tell a key is saved
        self.assertEqual(shown.json()["anthropic"]["api_key"], "")
        # Saving the masked form keeps the key; a new value or "" replaces it.
        self.client.put("/api/settings", json=shown.json())
        self.assertEqual(llm_settings()["openai"]["api_key"], secret)
        self.client.put("/api/settings", json={"openai": {"api_key": "sk-nueva"}})
        self.assertEqual(llm_settings()["openai"]["api_key"], "sk-nueva")
        self.client.put("/api/settings", json={"openai": {"api_key": ""}})
        self.assertEqual(llm_settings()["openai"]["api_key"], "")


def llm_settings():
    from app import llm
    return llm.get_settings()


class ResourcesEndpointTests(unittest.TestCase):
    def test_resources_catalog_served(self):
        from fastapi.testclient import TestClient
        from app.main import app
        res = TestClient(app, base_url="http://127.0.0.1:8000").get("/api/resources").json()
        self.assertGreater(res["arsenal"]["tool_count"], 100)
        self.assertGreater(res["bughunter"]["skill_count"], 10)
        self.assertTrue(res["arsenal"]["categories"])
        self.assertIn("github.com", res["bughunter"]["repo"])


if __name__ == "__main__":
    unittest.main()
