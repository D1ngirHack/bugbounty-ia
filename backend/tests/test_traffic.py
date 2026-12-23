"""Traffic recorder: full request/response capture, filters, HAR export and evidence."""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from app import browser, db  # noqa: E402
from app.main import app  # noqa: E402


class TrafficTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        for target, attr, value in ((db, "_conn", sqlite3.connect(":memory:", check_same_thread=False)),
                                    (db, "PROJECTS_ROOT", Path(tmp.name)),
                                    (browser, "CAPTURES_DIR", Path(tmp.name, "navegador"))):
            patcher = mock.patch.object(target, attr, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(db._conn.close)
        db._conn.row_factory = sqlite3.Row
        db.init_db()
        self.api = TestClient(app, base_url="http://127.0.0.1:8000")
        self.project = db.insert("projects", {"name": "Tráfico", "platform": "otro",
                                              "in_scope": [{"type": "domain", "value": "app.example.com"}]})
        created = self.api.post(f"/api/projects/{self.project['id']}/accounts",
                                json={"name": "A", "email": "a@x.test", "password": "super-secreta-1"})
        self.assertEqual(created.status_code, 200, created.text)
        self.scan = db.insert("scans", {"project_id": self.project["id"], "phases": ["browser"],
                                        "status": "done"})
        self.session = db.insert("browser_sessions", {"scan_id": self.scan["id"],
                                                      "project_id": self.project["id"]})
        self.base = f"/api/projects/{self.project['id']}"

    def fake_session(self):
        session = browser.Session.__new__(browser.Session)
        session.id, session.project_id, session.blocked = self.session["id"], self.project["id"], {}
        return session

    def record(self, num=1, account="A", method="GET", url="https://app.example.com/api/x",
               host="app.example.com", status=200, body="", request_body="", duration_ms=12,
               content_type="application/json", size=None, location=""):
        self.fake_session()._record({
            "type": "request", "id": num, "account": account, "method": method, "url": url,
            "host": host, "status": status, "content_type": content_type,
            "size": len(body) if size is None else size, "location": location, "body": body,
            "request_headers": [["Content-Type", content_type], ["Cookie", "sid=abc"]],
            "request_body": request_body,
            "response_headers": [["Content-Type", content_type], ["Set-Cookie", "sid=abc; HttpOnly"]],
            "duration_ms": duration_ms})

    def test_record_stores_full_exchange_and_redacts_password(self):
        self.record(method="POST", url="https://app.example.com/api/login?x=1", status=201,
                    request_body="usuario=ana&password=super-secreta-1",
                    body='{"ok":true,"echo":"super-secreta-1"}', duration_ms=42)
        row = db.query_one("SELECT * FROM browser_requests")
        self.assertEqual((row["host"], row["duration_ms"], row["status"]), ("app.example.com", 42, 201))
        self.assertNotIn("super-secreta-1", row["request_body"])
        self.assertNotIn("super-secreta-1", row["body"])
        self.assertIn("usuario=ana", row["request_body"])
        self.assertIn("password=" + browser.rules.HIDDEN, row["request_body"])
        self.assertNotIn("sid=abc", row["request_headers"])
        self.assertNotIn("sid=abc", row["response_headers"])
        detail = self.api.get(f"{self.base}/traffic/{row['id']}")
        self.assertEqual(detail.status_code, 200, detail.text)
        data = detail.json()
        self.assertEqual(data["request_headers"][0], ["Content-Type", "application/json"])
        self.assertEqual(data["response_headers"][1], ["Set-Cookie", browser.rules.HIDDEN])
        self.assertIn("usuario=ana", data["request_body"])
        self.assertEqual(data["duration_ms"], 42)
        self.record(num=2, url="https://app.example.com/api/y?token=abc123&pagina=2",
                    body='{"eco": "ana", "access_token": "token-de-sesion"}')
        row2 = db.query_one("SELECT url, body FROM browser_requests WHERE num = 2")
        self.assertNotIn("abc123", row2["url"])
        self.assertIn("pagina=2", row2["url"])
        self.assertNotIn("token-de-sesion", row2["body"])
        self.assertIn("ana", row2["body"])

    def test_error_exchange_is_recorded(self):
        self.fake_session()._record({
            "type": "request", "id": 9, "account": "A", "method": "GET",
            "url": "https://app.example.com/caida", "host": "app.example.com", "status": 0,
            "content_type": "", "size": 0, "location": "", "request_headers": [],
            "request_body": "", "response_headers": [], "body": "", "duration_ms": 0,
            "error": "connection refused"})
        row = db.query_one("SELECT status, error, host FROM browser_requests WHERE num = 9")
        self.assertEqual((row["status"], row["error"], row["host"]),
                         (0, "connection refused", "app.example.com"))

    def test_filters_facets_and_pagination(self):
        self.record(1, account="A", method="GET", url="https://app.example.com/a", host="app.example.com",
                    status=200)
        self.record(2, account="B", method="POST", url="https://api.example.com/b", host="api.example.com",
                    status=401, request_body="q=secreto", body="denegado")
        self.record(3, account="B", method="GET", url="https://api.example.com/c", host="api.example.com",
                    status=404, body="no existe")
        everything = self.api.get(f"{self.base}/traffic").json()
        self.assertEqual((everything["total"], len(everything["items"])), (3, 3))
        self.assertEqual(everything["items"][0]["num"], 3)  # newest first
        self.assertEqual(everything["filters"]["hosts"], ["api.example.com", "app.example.com"])
        self.assertEqual(everything["filters"]["accounts"], ["A", "B"])
        self.assertEqual(everything["filters"]["methods"], ["GET", "POST"])

        by_host = self.api.get(f"{self.base}/traffic", params={"host": "api.example.com"}).json()
        self.assertEqual([i["num"] for i in by_host["items"]], [3, 2])
        by_method = self.api.get(f"{self.base}/traffic", params={"method": "post"}).json()
        self.assertEqual(by_method["total"], 1)
        by_account = self.api.get(f"{self.base}/traffic", params={"account": "B"}).json()
        self.assertEqual(by_account["total"], 2)
        by_status = self.api.get(f"{self.base}/traffic", params={"status": "4xx"}).json()
        self.assertEqual(by_status["total"], 2)
        exact = self.api.get(f"{self.base}/traffic", params={"status": "200"}).json()
        self.assertEqual(exact["total"], 1)
        by_text = self.api.get(f"{self.base}/traffic", params={"q": "denegado"}).json()
        self.assertEqual([i["num"] for i in by_text["items"]], [2])
        page = self.api.get(f"{self.base}/traffic", params={"limit": 1, "offset": 1}).json()
        self.assertEqual((page["total"], len(page["items"]), page["items"][0]["num"]), (3, 1, 2))
        self.assertEqual(self.api.get(f"{self.base}/traffic", params={"status": "raro"}).status_code, 400)

    def test_export_har_and_json(self):
        self.record(1, method="POST", url="https://app.example.com/api/login?next=/x",
                    request_body="usuario=ana", body='{"ok":true}', duration_ms=15,
                    location="https://app.example.com/x")
        self.record(2, body="hola")
        har = self.api.get(f"{self.base}/traffic/export", params={"format": "har"})
        self.assertEqual(har.status_code, 200, har.text)
        self.assertIn("traffic-", har.headers["content-disposition"])
        data = har.json()
        self.assertEqual(data["log"]["version"], "1.2")
        entries = data["log"]["entries"]
        self.assertEqual(len(entries), 2)
        first = entries[0]
        self.assertEqual((first["request"]["method"], first["request"]["url"],
                          first["response"]["status"]), ("POST", "https://app.example.com/api/login?next=/x", 200))
        self.assertEqual(first["request"]["postData"]["text"], "usuario=ana")
        self.assertEqual(first["request"]["queryString"], [{"name": "next", "value": "/x"}])
        self.assertIn({"name": "Cookie", "value": browser.rules.HIDDEN}, first["request"]["headers"])
        self.assertIn({"name": "Set-Cookie", "value": browser.rules.HIDDEN}, first["response"]["headers"])
        self.assertEqual(first["response"]["content"]["text"], '{"ok":true}')
        self.assertEqual(first["response"]["redirectURL"], "https://app.example.com/x")
        self.assertEqual(first["time"], 15)

        js = self.api.get(f"{self.base}/traffic/export", params={"format": "json"})
        self.assertEqual(js.status_code, 200, js.text)
        self.assertEqual(len(js.json()["entries"]), 2)
        self.assertEqual(self.api.get(f"{self.base}/traffic/export", params={"format": "xml"}).status_code, 400)

    def test_attach_traffic_to_finding_evidence(self):
        self.record(7, method="POST", url="https://app.example.com/api/pedido/7", status=403,
                    request_body="id=7", body="forbidden")
        row = db.query_one("SELECT id FROM browser_requests")
        finding = db.insert("findings", {"project_id": self.project["id"], "title": "IDOR",
                                         "severity": "high", "status": "draft"})
        url = f"{self.base}/traffic/{row['id']}/evidence"
        saved = self.api.post(url, json={"finding_id": finding["id"], "title": "Acceso cruzado"})
        self.assertEqual(saved.status_code, 200, saved.text)
        ev = saved.json()
        self.assertEqual((ev["kind"], ev["source"], ev["finding_id"]),
                         ("http_exchange", "browser-traffic", finding["id"]))
        self.assertIn("POST https://app.example.com/api/pedido/7 HTTP/1.1", ev["request"])
        self.assertIn("Cookie: " + browser.rules.HIDDEN, ev["request"])
        self.assertNotIn("sid=abc", ev["request"])
        self.assertIn("id=7", ev["request"])
        self.assertIn("HTTP/1.1 403", ev["response"])
        self.assertIn("forbidden", ev["response"])
        listed = self.api.get(f"/api/findings/{finding['id']}/evidence").json()
        self.assertEqual([e["id"] for e in listed], [ev["id"]])
        log = db.query("SELECT * FROM exploration_log WHERE finding_id = ?", (finding["id"],))
        self.assertIn("evidence_traffic", [r["action"] for r in log])
        # A finding from another project cannot receive this evidence.
        other = db.insert("projects", {"name": "Otro", "platform": "otro"})
        foreign = db.insert("findings", {"project_id": other["id"], "title": "Ajeno",
                                         "severity": "low", "status": "draft"})
        self.assertEqual(self.api.post(url, json={"finding_id": foreign["id"]}).status_code, 404)

    def test_project_isolation_clear_and_missing(self):
        self.record(1, body="uno")
        other = db.insert("projects", {"name": "Otro", "platform": "otro"})
        other_scan = db.insert("scans", {"project_id": other["id"], "phases": ["browser"], "status": "done"})
        other_session = db.insert("browser_sessions", {"scan_id": other_scan["id"], "project_id": other["id"]})
        other_row = db.insert("browser_requests", {"session_id": other_session["id"], "num": 1,
                                                   "method": "GET", "url": "https://otro.example/",
                                                   "host": "otro.example", "status": 200})
        self.assertEqual(self.api.get(f"/api/projects/{other['id']}/traffic").json()["total"], 1)
        self.assertEqual(self.api.get(f"{self.base}/traffic/{other_row['id']}").status_code, 404)
        cleared = self.api.delete(f"{self.base}/traffic")
        self.assertEqual(cleared.json(), {"ok": True, "deleted": 1})
        self.assertEqual(self.api.get(f"{self.base}/traffic").json()["total"], 0)
        self.assertEqual(self.api.get(f"/api/projects/{other['id']}/traffic").json()["total"], 1)
        self.assertEqual(self.api.get("/api/projects/nope/traffic").status_code, 404)
        self.assertEqual(self.api.delete("/api/projects/nope/traffic").status_code, 404)


if __name__ == "__main__":
    unittest.main()
