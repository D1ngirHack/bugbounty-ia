"""Requisitos de participación del scope: extracción, checklist y endpoints de aplicar."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import db, llm, scope_parser

SECUR0_TEXT = """Secur0 — programa VDP de ejemplo
In scope:
https://heraai.onrender.com/

PARTICIPACIÓN (requisitos de la plataforma Secur0)
- Email: usar alias [alias]@imnotahacker.com
- User-Agent: Secur0-[username]-[user-agent]
- Cabecera HTTP: X-Secur0-Username: [username]
- Rate limit: máximo 50 peticiones por segundo.

CUENTAS
No se proporcionan credenciales de prueba; interactuar solo con cuentas propias o con permiso explícito del titular.
Para incidencias, escribir a incidencias@incibe-cert.es.

ACCIONES NO PERMITIDAS
- Prohibido usar la cabecera X-Forwarded-Host: attacker.com en ataques.
"""

ENGLISH_TEXT = """HackerOne program policy
In scope:
*.example.com
You must register test accounts using the email alias h1-[username]@example.com.
All requests must include User-Agent: AcmeResearch-[username] and header X-Bug-Bounty: [username].
Rate limit: 10 requests per second.
You must create two test accounts (A and B) to demonstrate IDOR.
"""


class ExtractParticipationTests(unittest.TestCase):
    def test_secur0_spanish_requirements_and_noise_are_parsed(self):
        part = scope_parser.extract_participation(SECUR0_TEXT)
        self.assertEqual(part["email"], "[alias]@imnotahacker.com")
        self.assertEqual(part["user_agent"], "Secur0-[username]-[user-agent]")
        self.assertEqual(part["headers"], "X-Secur0-Username: [username]")
        self.assertEqual(part["rate_limit"], 50)
        self.assertIn("credenciales de prueba", part["accounts"])
        self.assertNotIn("incibe", part["accounts"].lower())
        self.assertEqual(scope_parser.detect_platform(SECUR0_TEXT), "secur0")

    def test_english_requirements_are_detected(self):
        part = scope_parser.extract_participation(ENGLISH_TEXT)
        self.assertEqual(part["email"], "h1-[username]@example.com")
        self.assertEqual(part["user_agent"], "AcmeResearch-[username]")
        self.assertEqual(part["headers"], "X-Bug-Bounty: [username]")
        self.assertEqual(part["rate_limit"], 10)
        self.assertIn("two test accounts", part["accounts"])
        self.assertEqual(scope_parser.detect_platform(ENGLISH_TEXT), "hackerone")

    def test_no_numeric_rate_limit_and_prohibited_header_are_ignored(self):
        text = (
            "RATE LIMIT: no se indica un límite numérico. Plazo de remediación: 90 días.\n"
            "Prohibido usar la cabecera X-Forwarded-Host: attacker.com.\n"
        )
        part = scope_parser.extract_participation(text)
        self.assertIsNone(part["rate_limit"])
        self.assertEqual(part["headers"], "")
        self.assertEqual(part["email"], "")

    def test_heuristic_parse_includes_participation_and_platform(self):
        res = scope_parser.heuristic_parse(SECUR0_TEXT)
        self.assertEqual(res["platform"], "secur0")
        self.assertEqual(res["participation"]["user_agent"], "Secur0-[username]-[user-agent]")
        self.assertTrue(any(e["value"] == "https://heraai.onrender.com/" for e in res["in_scope"]))


class ChecklistTests(unittest.TestCase):
    def setUp(self):
        self.part = {
            "email": "[alias]@imnotahacker.com",
            "user_agent": "Secur0-[username]-[user-agent]",
            "headers": "X-Secur0-Username: [username]",
            "rate_limit": 50,
            "accounts": "No se proporcionan credenciales de prueba.",
        }

    def test_missing_and_configured_states(self):
        settings = {"author": "ana", "test_email": "ana@example.com",
                    "platform_rules": {"secur0": {}}}
        project = {"rate_limit": 100}
        res = llm.requirements_checklist(self.part, "secur0", project, settings)
        by_key = {i["key"]: i for i in res["items"]}
        self.assertEqual(set(by_key), {"username", "email", "user_agent", "headers",
                                       "rate_limit", "test_email", "accounts"})
        self.assertTrue(by_key["username"]["configured"])
        self.assertFalse(by_key["email"]["configured"])
        self.assertFalse(by_key["user_agent"]["configured"])
        self.assertFalse(by_key["headers"]["configured"])
        self.assertFalse(by_key["rate_limit"]["configured"])
        self.assertIsNone(by_key["accounts"]["configured"])
        self.assertEqual(by_key["accounts"]["severity"], "info")
        self.assertEqual(set(res["missing"]), {"email", "user_agent", "headers", "rate_limit"})
        self.assertFalse(res["all_configured"])

        settings = {"author": "ana", "test_email": "ana@example.com",
                    "platform_rules": {"secur0": {
                        "email": "[alias]@imnotahacker.com",
                        "user_agent": "Secur0-[username]-[user-agent]",
                        "headers": "X-Secur0-Username: [username]",
                    }}}
        res = llm.requirements_checklist(self.part, "secur0", {"rate_limit": 5}, settings)
        by_key = {i["key"]: i for i in res["items"]}
        self.assertTrue(by_key["email"]["configured"])
        self.assertTrue(by_key["user_agent"]["configured"])
        self.assertTrue(by_key["headers"]["configured"])
        self.assertTrue(by_key["rate_limit"]["configured"])
        self.assertEqual(res["missing"], [])
        self.assertTrue(res["all_configured"])

    def test_wrong_value_is_flagged_and_missing_username_detected(self):
        settings = {"author": "", "test_email": "", "platform_rules": {"secur0": {
            "email": "otro@example.com",
            "headers": "X-Otra: 1",
        }}}
        res = llm.requirements_checklist(self.part, "secur0", {"rate_limit": 10}, settings)
        by_key = {i["key"]: i for i in res["items"]}
        self.assertFalse(by_key["username"]["configured"])
        self.assertFalse(by_key["email"]["configured"])
        self.assertIn("otro@example.com", by_key["email"]["hint"])
        self.assertFalse(by_key["headers"]["configured"])
        self.assertIn("X-Secur0-Username", by_key["headers"]["hint"])
        self.assertFalse(by_key["test_email"]["configured"])
        self.assertEqual(by_key["test_email"]["severity"], "warn")

    def test_empty_participation_has_no_requirements(self):
        res = llm.requirements_checklist({}, "secur0", None, {"platform_rules": {}})
        self.assertEqual(res["items"], [])
        self.assertFalse(res["has_requirements"])
        self.assertTrue(res["all_configured"])


class RequirementsApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_conn, self.old_root = db._conn, db.PROJECTS_ROOT
        db._conn = sqlite3.connect(":memory:", check_same_thread=False)
        db._conn.row_factory = sqlite3.Row
        db.PROJECTS_ROOT = Path(self.tmp.name)
        self.addCleanup(self.restore)
        db.init_db()
        llm.save_settings({"author": "ana", "test_email": "ana@example.com",
                           "platform_rules": {"secur0": {}}})
        from fastapi.testclient import TestClient
        from app.main import app
        self.client = TestClient(app, base_url="http://127.0.0.1:8000")
        self.addCleanup(self.client.close)
        self.project = self.client.post("/api/projects", json={
            "name": "Demo Secur0", "platform": "secur0", "in_scope": [
                {"type": "url", "value": "https://heraai.onrender.com/"}],
            "rules": SECUR0_TEXT, "rate_limit": 100,
        }).json()

    def restore(self):
        db._conn.close()
        db._conn, db.PROJECTS_ROOT = self.old_conn, self.old_root

    def test_parse_scope_returns_participation_and_checklist(self):
        reply = self.client.post("/api/projects/scope/parse", json={
            "text": SECUR0_TEXT, "platform": "secur0", "project_id": self.project["id"],
        })
        self.assertEqual(reply.status_code, 200)
        data = reply.json()
        self.assertEqual(data["source"], "heuristic")
        self.assertEqual(data["platform"], "secur0")
        self.assertEqual(data["applies_to"], "secur0")
        self.assertEqual(data["participation"]["email"], "[alias]@imnotahacker.com")
        self.assertEqual(data["participation"]["user_agent"], "Secur0-[username]-[user-agent]")
        self.assertEqual(data["participation"]["headers"], "X-Secur0-Username: [username]")
        self.assertEqual(data["participation"]["rate_limit"], 50)
        checklist = data["checklist"]
        self.assertTrue(checklist["has_requirements"])
        by_key = {i["key"]: i for i in checklist["items"]}
        self.assertTrue(by_key["username"]["configured"])  # author=ana
        self.assertFalse(by_key["email"]["configured"])
        self.assertFalse(by_key["rate_limit"]["configured"])
        self.assertIn("100 peticiones/s", by_key["rate_limit"]["hint"])

    def test_get_requirements_reads_saved_rules(self):
        reply = self.client.get(f"/api/projects/{self.project['id']}/requirements")
        self.assertEqual(reply.status_code, 200)
        data = reply.json()
        self.assertEqual(data["applies_to"], "secur0")
        self.assertEqual(data["platform"], "secur0")
        self.assertEqual(data["participation"]["user_agent"], "Secur0-[username]-[user-agent]")
        keys = {i["key"] for i in data["checklist"]["items"]}
        self.assertIn("email", keys)
        self.assertIn("rate_limit", keys)

    def test_apply_requirements_updates_platform_rules_and_rate_limit(self):
        reply = self.client.post(f"/api/projects/{self.project['id']}/requirements/apply", json={
            "email": "[alias]@imnotahacker.com",
            "user_agent": "Secur0-[username]-[user-agent]",
            "headers": "X-Secur0-Username: [username]",
            "rate_limit": 50,
        })
        self.assertEqual(reply.status_code, 200)
        data = reply.json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["platform"], "secur0")
        self.assertEqual(data["saved"], ["email", "headers", "user_agent"])
        self.assertEqual(data["project"]["rate_limit"], 50)
        checklist = data["checklist"]
        self.assertEqual(checklist["missing"], [])
        self.assertTrue(checklist["all_configured"])

        settings = self.client.get("/api/settings").json()
        rules = settings["platform_rules"]["secur0"]
        self.assertEqual(rules["email"], "[alias]@imnotahacker.com")
        self.assertEqual(rules["user_agent"], "Secur0-[username]-[user-agent]")
        self.assertEqual(rules["headers"], "X-Secur0-Username: [username]")
        project = self.client.get(f"/api/projects/{self.project['id']}").json()
        self.assertEqual(project["rate_limit"], 50)
        again = self.client.get(f"/api/projects/{self.project['id']}/requirements").json()
        self.assertEqual(again["checklist"]["missing"], [])
        self.assertTrue(again["checklist"]["all_configured"])

    def test_apply_requirements_validates_input(self):
        pid = self.project["id"]
        bad_header = self.client.post(f"/api/projects/{pid}/requirements/apply",
                                      json={"headers": "no-es-cabecera"})
        self.assertEqual(bad_header.status_code, 400)
        bad_email = self.client.post(f"/api/projects/{pid}/requirements/apply",
                                     json={"email": "sin-arroba"})
        self.assertEqual(bad_email.status_code, 400)
        empty = self.client.post(f"/api/projects/{pid}/requirements/apply", json={})
        self.assertEqual(empty.status_code, 400)
        newline_ua = self.client.post(f"/api/projects/{pid}/requirements/apply",
                                      json={"user_agent": "UA\nInyectado: 1"})
        self.assertEqual(newline_ua.status_code, 400)
        project = self.client.get(f"/api/projects/{pid}").json()
        self.assertEqual(project["rate_limit"], 100)
        rules = self.client.get("/api/settings").json()["platform_rules"].get("secur0") or {}
        self.assertNotIn("email", rules)


if __name__ == "__main__":
    unittest.main()
