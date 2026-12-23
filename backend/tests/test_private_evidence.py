"""Evidence, session cookies and integration secrets under BUGBOUNTY_KEY_FILE.

Synthetic secrets only, temporary keys and an in-memory database (plus temporary backup copies).
"""
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from app import browser, db, llm

EVIDENCE_SECRET = "Authorization: Bearer sintetico-evidence-123"
COOKIE_SECRET = "sess=sintetica-cookie-456"
B_SESSION_SECRET = "sess=sintetica-b-789"
MCP_TOKEN = "mcp-token-sintetico-000"
WEBHOOK_SECRET = "https://hooks.example.com/sintetico-webhook-111"


class PrivateEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.key = self.dir / "key" / "settings.key"
        self.key.parent.mkdir()
        self.key.write_bytes(Fernet.generate_key())
        self.key.chmod(0o600)
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(db.SCHEMA)
        self.addCleanup(conn.close)
        self.conn = conn
        self.enter(patch.object(db, "_conn", conn))
        self.enter(patch.dict(os.environ, BUGBOUNTY_KEY_FILE=str(self.key)))
        self.project = db.insert("projects", {"name": "Demo", "platform": "otro"})
        self.finding = db.insert("findings", {
            "project_id": self.project["id"], "title": "IDOR", "severity": "high",
            "status": "draft", "evidence": EVIDENCE_SECRET,
        })

    def enter(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def raw(self, sql, params=()):
        """Read the stored value without the transparent unseal of db.query."""
        row = self.conn.execute(sql, params).fetchone()
        return row[0] if row else None

    def api(self):
        from fastapi.testclient import TestClient
        from app.main import app
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        self.addCleanup(client.close)
        return client

    def test_evidence_and_finding_fields_are_sealed_and_decrypted_on_read(self):
        db.insert("finding_evidence", {
            "finding_id": self.finding["id"], "project_id": self.project["id"],
            "kind": "http_exchange", "title": "Petición", "method": "GET",
            "url": "https://app.example.com/api/pedido/7?token=abc",
            "request": EVIDENCE_SECRET, "response": "HTTP/1.1 200 OK\nsecreto-respuesta",
            "output": "salida-secreta", "source": "manual",
        })
        raw = self.conn.execute("SELECT url, request, response, output FROM finding_evidence").fetchone()
        self.assertTrue(all(str(v).startswith("fernet:v1:") for v in raw))
        self.assertNotIn(EVIDENCE_SECRET, str(tuple(raw)))
        # findings.evidence is sealed too
        stored_evidence = self.raw("SELECT evidence FROM findings WHERE id = ?", (self.finding["id"],))
        self.assertTrue(stored_evidence.startswith("fernet:v1:"))
        self.assertNotIn(EVIDENCE_SECRET, stored_evidence)
        # Transparent reads (db.get, db.query) return the original values
        self.assertEqual(db.get("findings", self.finding["id"])["evidence"], EVIDENCE_SECRET)
        ev = db.query("SELECT * FROM finding_evidence")[0]
        self.assertEqual(ev["request"], EVIDENCE_SECRET)
        self.assertIn("secreto-respuesta", ev["response"])
        self.assertEqual(ev["output"], "salida-secreta")
        self.assertIn("token=abc", ev["url"])
        # API responses also return them decrypted
        client = self.api()
        listed = client.get(f"/api/findings/{self.finding['id']}/evidence")
        self.assertEqual(listed.status_code, 200, listed.text)
        self.assertEqual(listed.json()[0]["request"], EVIDENCE_SECRET)
        finding = client.get(f"/api/findings/{self.finding['id']}")
        self.assertEqual(finding.json()["evidence"], EVIDENCE_SECRET)
        # Updating through the API re-seals the new plaintext
        updated = client.put(f"/api/findings/{self.finding['id']}", json={
            "title": "IDOR", "severity": "high", "status": "draft",
            "evidence": "nueva-evidencia-sintetica",
        })
        self.assertEqual(updated.status_code, 200, updated.text)
        stored = self.raw("SELECT evidence FROM findings WHERE id = ?", (self.finding["id"],))
        self.assertTrue(stored.startswith("fernet:v1:"))
        self.assertNotIn("nueva-evidencia-sintetica", stored)
        self.assertEqual(db.get("findings", self.finding["id"])["evidence"], "nueva-evidencia-sintetica")

    def test_project_sessions_and_browser_cookies_are_sealed_end_to_end(self):
        # Cookies captured by the autonomous browser
        browser._store_browser_cookies(self.project["id"], "sesion1", {
            "account": "A", "host": "app.example.com", "cookies": {"sess": "sintetica-cookie-456"},
        })
        browser._store_browser_cookies(self.project["id"], "sesion1", {
            "account": "B", "host": "app.example.com", "cookies": {"sess": "sintetica-b-789"},
        })
        # A second capture merges, without encrypting the value twice
        browser._store_browser_cookies(self.project["id"], "sesion1", {
            "account": "A", "host": "app.example.com", "cookies": {"otra": "x"},
        })
        raw_cookies = self.conn.execute("SELECT cookies FROM browser_cookies ORDER BY account").fetchall()
        for row in raw_cookies:
            self.assertTrue(row[0].startswith("fernet:v1:"))
            self.assertNotIn(COOKIE_SECRET, row[0])
            self.assertNotIn(B_SESSION_SECRET, row[0])
        merged = db.query_one("SELECT cookies FROM browser_cookies WHERE account = 'A'")
        self.assertEqual(json.loads(merged["cookies"]),
                         {"sess": "sintetica-cookie-456", "otra": "x"})

        exported = browser.export_project_sessions(self.project["id"])
        self.assertTrue(exported["ok"])
        row = self.conn.execute(
            "SELECT cookies, headers, cookies_b, headers_b FROM project_sessions WHERE project_id = ?",
            (self.project["id"],)).fetchone()
        self.assertTrue(all(str(v).startswith("fernet:v1:") for v in row))
        self.assertNotIn(COOKIE_SECRET, str(tuple(row)))
        self.assertNotIn(B_SESSION_SECRET, str(tuple(row)))

        client = self.api()
        session = client.get(f"/api/projects/{self.project['id']}/session")
        self.assertEqual(session.status_code, 200, session.text)
        self.assertEqual(session.json()["cookies"], {"sess": "sintetica-cookie-456", "otra": "x"})
        self.assertEqual(session.json()["cookies_b"], {"sess": "sintetica-b-789"})

    def test_manual_project_session_update_is_sealed(self):
        client = self.api()
        payload = {"cookies": {"sid": "sintetica-cookie-456"}, "headers": {"X-Test": "a"},
                   "cookies_b": {"sid": "sintetica-b-789"}, "headers_b": {"X-Test": "b"}}
        saved = client.post(f"/api/projects/{self.project['id']}/session", json=payload)
        self.assertEqual(saved.status_code, 200, saved.text)
        raw = self.conn.execute(
            "SELECT cookies, headers, cookies_b, headers_b FROM project_sessions WHERE project_id = ?",
            (self.project["id"],)).fetchone()
        self.assertTrue(all(str(v).startswith("fernet:v1:") for v in raw))
        self.assertNotIn(COOKIE_SECRET, str(tuple(raw)))
        again = client.post(f"/api/projects/{self.project['id']}/session", json={
            **payload, "cookies": {"sid": "actualizada-sintetica"}})
        self.assertEqual(again.status_code, 200, again.text)
        listed = client.get(f"/api/projects/{self.project['id']}/session").json()
        self.assertEqual(listed["cookies"], {"sid": "actualizada-sintetica"})
        raw2 = self.conn.execute("SELECT cookies FROM project_sessions WHERE project_id = ?",
                                 (self.project["id"],)).fetchone()[0]
        self.assertTrue(raw2.startswith("fernet:v1:"))
        self.assertNotIn("actualizada-sintetica", raw2)

    def test_kv_values_integrations_are_sealed_and_public_api_hides_tokens(self):
        client = self.api()
        reply = client.post("/api/mcp/servers", json={
            "name": "demo", "url": "http://127.0.0.1:9000/mcp", "token": MCP_TOKEN,
            "headers": "X-Api: valor-secreto"})
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertTrue(reply.json()["has_token"])
        self.assertNotIn(MCP_TOKEN, reply.text)
        self.assertNotIn(MCP_TOKEN, self.raw("SELECT value FROM kv WHERE key = 'mcp_servers'"))
        stored = self.raw("SELECT value FROM kv WHERE key = 'mcp_servers'")
        self.assertTrue(stored.startswith("fernet:v1:"))
        listed = client.get("/api/mcp/servers")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()[0]["name"], "demo")
        self.assertNotIn(MCP_TOKEN, listed.text)
        # The decrypted setting still contains the token for the client
        self.assertEqual(db.get_setting("mcp_servers")[0]["token"], MCP_TOKEN)
        # Webhook URL (may carry a secret path/token) is sealed too
        hook = client.post("/api/settings/notifications", json={"webhook_url": WEBHOOK_SECRET})
        self.assertEqual(hook.status_code, 200, hook.text)
        raw_hook = self.raw("SELECT value FROM kv WHERE key = 'notify_webhook'")
        self.assertTrue(raw_hook.startswith("fernet:v1:"))
        self.assertNotIn("sintetico-webhook", raw_hook)
        shown = client.get("/api/settings/notifications").json()
        self.assertEqual(shown["webhook_url"], WEBHOOK_SECRET)

    def test_locked_key_returns_503_for_sealed_evidence_and_sessions(self):
        db.insert("finding_evidence", {
            "finding_id": self.finding["id"], "project_id": self.project["id"],
            "kind": "note", "title": "Nota", "output": "dato-secreto"})
        browser._store_browser_cookies(self.project["id"], "s1", {
            "account": "A", "host": "app.example.com", "cookies": {"sid": "dato-secreto"}})
        db.insert("project_sessions", {
            "project_id": self.project["id"], "cookies": {"sid": "dato-secreto"}})
        self.key.write_bytes(Fernet.generate_key())  # wrong key
        client = self.api()
        for path in (f"/api/findings/{self.finding['id']}/evidence",
                     f"/api/findings/{self.finding['id']}",
                     f"/api/projects/{self.project['id']}/session"):
            reply = client.get(path)
            self.assertEqual(reply.status_code, 503, path)
            self.assertIn("Ajustes bloqueados", reply.json()["detail"])
            self.assertNotIn("dato-secreto", reply.text)
        # Nothing was overwritten
        self.assertTrue(self.raw("SELECT output FROM finding_evidence").startswith("fernet:v1:"))

    def test_seal_existing_encrypts_legacy_evidence_sessions_and_kv_in_database_and_copies(self):
        main = self.dir / "app.db"
        old_key = os.environ.pop("BUGBOUNTY_KEY_FILE")
        self.addCleanup(lambda: os.environ.__setitem__("BUGBOUNTY_KEY_FILE", old_key))
        # Build a plaintext database on disk without the key, then seal it with the key.
        plain = sqlite3.connect(main)
        plain.row_factory = sqlite3.Row
        self.addCleanup(plain.close)
        plain.executescript(db.SCHEMA)
        db._conn = plain
        project = db.insert("projects", {"name": "Legacy", "platform": "otro"})
        finding = db.insert("findings", {
            "project_id": project["id"], "title": "Viejo", "evidence": EVIDENCE_SECRET})
        db.insert("finding_evidence", {
            "finding_id": finding["id"], "project_id": project["id"], "kind": "note",
            "title": "Nota", "url": "https://app.example.com/?token=abc",
            "request": EVIDENCE_SECRET, "response": "respuesta-legacy", "output": "salida-legacy"})
        db.insert("browser_cookies", {
            "project_id": project["id"], "session_id": "s1", "account": "A",
            "host": "app.example.com", "cookies": {"sid": "sintetica-cookie-456"}})
        db.insert("project_sessions", {
            "project_id": project["id"], "cookies": {"sid": "sintetica-cookie-456"},
            "headers": {"X-Test": "b"}, "cookies_b": {"sid": "sintetica-b-789"},
            "headers_b": {"X-Test": "c"}})
        db.set_setting("mcp_servers", [{"name": "demo", "url": "http://127.0.0.1:9/mcp",
                                        "token": MCP_TOKEN}])
        db.set_setting("notify_webhook", WEBHOOK_SECRET)
        db._backup()
        copies = list(self.dir.glob("app.db.copia-*"))
        self.assertEqual(len(copies), 1)
        before = {p: p.read_bytes() for p in (main, copies[0])}
        self.assertIn(EVIDENCE_SECRET.encode(), before[main])
        self.assertIn(MCP_TOKEN.encode(), before[main])

        os.environ["BUGBOUNTY_KEY_FILE"] = str(self.key)
        result = db.seal_existing()
        # kv settings(2) + finding(1) + evidence(1) + browser_cookies(1) + project_sessions(1) = 6
        self.assertEqual(result["database"], 6)
        self.assertEqual(result["copies"], 1)
        for path, raw in before.items():
            content = path.read_bytes()
            for secret in (EVIDENCE_SECRET, COOKIE_SECRET, B_SESSION_SECRET, MCP_TOKEN,
                           "sintetico-webhook", "respuesta-legacy", "salida-legacy"):
                self.assertNotIn(secret.encode(), content, f"{secret} left in {path.name}")
        self.assertEqual(db.get_setting("mcp_servers")[0]["token"], MCP_TOKEN)
        self.assertEqual(db.get_setting("notify_webhook"), WEBHOOK_SECRET)
        with closing(sqlite3.connect(copies[0])) as copy:
            ev = copy.execute("SELECT url, request, response, output FROM finding_evidence").fetchone()
            self.assertTrue(all(v.startswith("fernet:v1:") for v in ev))
            self.assertEqual(db.unseal(ev[1]), EVIDENCE_SECRET)
        self.assertEqual(db.seal_existing(), {"database": 0, "copies": 0})

    def test_without_key_nothing_is_encrypted_and_values_round_trip(self):
        del os.environ["BUGBOUNTY_KEY_FILE"]
        plain_finding = db.insert("findings", {
            "project_id": self.project["id"], "title": "Plano", "severity": "low",
            "evidence": "evidencia-plana"})
        self.assertEqual(self.raw("SELECT evidence FROM findings WHERE id = ?", (plain_finding["id"],)),
                         "evidencia-plana")
        db.insert("finding_evidence", {
            "finding_id": plain_finding["id"], "project_id": self.project["id"],
            "kind": "note", "title": "Plano", "output": "texto-plano"})
        self.assertEqual(self.raw("SELECT output FROM finding_evidence WHERE title = 'Plano'"),
                         "texto-plano")
        browser._store_browser_cookies(self.project["id"], "s1", {
            "account": "A", "host": "app.example.com", "cookies": {"sid": "plana"}})
        row = self.conn.execute("SELECT cookies FROM browser_cookies").fetchone()[0]
        self.assertIn("plana", row)
        listed = self.api().get(f"/api/findings/{plain_finding['id']}/evidence").json()
        self.assertEqual(listed[0]["output"], "texto-plano")


if __name__ == "__main__":
    unittest.main()
