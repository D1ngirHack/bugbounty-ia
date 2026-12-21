"""Test accounts and the browser endpoints. No browser is opened."""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from app import browser, db, llm  # noqa: E402
from app.main import app  # noqa: E402


class AccountTests(unittest.TestCase):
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
        self.project = db.insert("projects", {"name": "Tienda Ñu", "platform": "otro", "in_scope": [
            {"type": "domain", "value": "app.example.com"}]})
        self.url = f"/api/projects/{self.project['id']}/accounts"

    def add(self, **data):
        r = self.api.post(self.url, json={"name": "A", "email": "a@x.test", "password": "secreta-1", **data})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_password_is_never_returned_and_the_mask_does_not_replace_it(self):
        account = self.add()
        self.assertEqual(account["password"], llm.API_KEY_MASK)
        self.assertNotIn("secreta-1", self.api.get(self.url).text)
        changed = self.api.put(f"/api/accounts/{account['id']}", json={**account, "role": "admin"})
        self.assertEqual(changed.json()["role"], "admin")
        self.assertEqual(db.get("accounts", account["id"])["password"], "secreta-1")
        self.api.put(f"/api/accounts/{account['id']}", json={**account, "password": "nueva-22"})
        self.assertEqual(db.get("accounts", account["id"])["password"], "nueva-22")

    def test_names_are_simple_and_unique(self):
        self.add()
        for name in ("A", "a", "", "x}}", "anon", "con espacio", "Z" * 21):
            self.assertEqual(self.api.post(self.url, json={"name": name}).status_code, 400, name)

    def test_direct_creation_rejects_invalid_and_duplicate_names(self):
        browser.new_account(self.project, "A")
        for name in ("a", "", "AnOn", "con espacio", "Z" * 21):
            with self.subTest(name=name), self.assertRaises(ValueError):
                browser.new_account(self.project, name)
        self.assertEqual(db.query("SELECT name FROM accounts"), [{"name": "A"}])

    def test_name_check_is_scoped_to_project_and_excludes_edited_account(self):
        first = self.add(name="A")
        self.add(name="B")
        url = f"/api/accounts/{first['id']}"
        self.assertEqual(self.api.put(url, json={"name": "a"}).status_code, 200)
        self.assertEqual(self.api.put(url, json={"name": " b "}).status_code, 400)
        self.assertEqual(db.get("accounts", first["id"])["name"], "a")
        other = db.insert("projects", {"name": "Otra tienda", "platform": "otro"})
        self.assertEqual(browser.new_account(other, "A")["name"], "A")

    def test_create_checks_name_once_without_loading_account_records(self):
        with mock.patch.object(browser, "name_problem", wraps=browser.name_problem) as check, \
                mock.patch.object(browser, "accounts", wraps=browser.accounts) as records:
            self.add(name=" A ")
        check.assert_called_once()
        records.assert_not_called()

    def test_password_can_be_generated(self):
        account = self.add(password="")
        self.assertEqual(len(db.get("accounts", account["id"])["password"]), 20)
        self.assertTrue(account["generated"])

    def test_generated_passwords_meet_the_usual_rules(self):
        for _ in range(50):
            password = browser.new_password()
            self.assertEqual(len(password), 20)
            self.assertTrue(any(c.islower() for c in password) and any(c.isupper() for c in password)
                            and any(c.isdigit() for c in password) and any(not c.isalnum() for c in password), password)

    def test_email_format(self):
        llm.save_settings({"test_email": "pruebas@correo.test"})
        self.assertEqual(browser.account_email(self.project, "A"), "pruebas+tienda-nu-a@correo.test")
        llm.save_settings({"author": "ana", "platform_rules": {"otro": {"email": "[username]+[alias]@programa.test"}}})
        self.assertEqual(browser.account_email(self.project, "B"), "ana+tienda-nu-b@programa.test")
        llm.save_settings({"platform_rules": {"otro": {"email": "ana@programa.test"}}})
        self.assertEqual(browser.account_email(self.project, "B"), "ana@programa.test")
        llm.save_settings({"platform_rules": {"otro": {"email": "[algo raro]@programa.test"}}})
        self.assertEqual(browser.account_email(self.project, "B"), "")
        llm.save_settings({"test_email": "", "platform_rules": {"otro": {"email": ""}}})
        self.assertEqual(browser.account_email(self.project, "B"), "")
        self.assertEqual(self.add(email="", name="C")["email"], "")

    def test_fill(self):
        self.add(username="ana")
        accounts = db.query("SELECT * FROM accounts")
        self.assertEqual(browser.fill("{{cuenta.A.correo}}", accounts), ("a@x.test", False))
        self.assertEqual(browser.fill("hola {{cuenta.a.usuario}}", accounts), ("hola ana", False))
        self.assertEqual(browser.fill("{{cuenta.A.contraseña}}", accounts), ("secreta-1", True))
        self.assertEqual(browser.fill("{{cuenta.A.contrasena}}\n", accounts), ("secreta-1\n", True))
        self.assertEqual(browser.fill("sin nada", accounts), ("sin nada", False))
        for wrong in ("{{cuenta.Z.correo}}", "{{cuenta.A.otra}}", "x{{cuenta.A.contraseña}}", "{{lo que sea}}"):
            with self.assertRaises(ValueError, msg=wrong):
                browser.fill(wrong, accounts)

    def test_deleting(self):
        account = self.add()
        self.assertEqual(self.api.delete(f"/api/accounts/{account['id']}").status_code, 200)
        self.assertEqual(self.api.get(self.url).json(), [])
        self.add()
        scan = db.insert("scans", {"project_id": self.project["id"]})
        db.insert("browser_sessions", {"scan_id": scan["id"], "project_id": self.project["id"]})
        self.api.delete(f"/api/projects/{self.project['id']}")
        self.assertEqual((db.query("SELECT * FROM accounts"), db.query("SELECT * FROM browser_sessions")), ([], []))

    def test_session_endpoints(self):
        scan = db.insert("scans", {"project_id": self.project["id"]})
        self.assertIsNone(self.api.get(f"/api/scans/{scan['id']}/browser").json())
        row = db.insert("browser_sessions", {"scan_id": scan["id"], "project_id": self.project["id"], "status": "running"})
        db.insert("browser_permissions", {"session_id": row["id"], "request": {"method": "POST"}})
        view = self.api.get(f"/api/scans/{scan['id']}/browser").json()
        self.assertEqual(view["permissions"][0]["request"], {"method": "POST"})
        permission = view["permissions"][0]["id"]
        self.assertEqual(self.api.post(f"/api/browser/permissions/{permission}", json={"choice": "once"}).status_code, 409)
        self.assertEqual(self.api.post(f"/api/browser/permissions/{permission}", json={"choice": "todo"}).status_code, 422)
        self.assertEqual(self.api.post(f"/api/browser/{row['id']}/control", json={"manual": True}).status_code, 409)
        self.assertEqual(self.api.post(f"/api/browser/{row['id']}/external", json={"host": "x.y"}).status_code, 409)
        folder = browser.CAPTURES_DIR / row["id"]
        folder.mkdir(parents=True)
        (folder / "001.png").write_bytes(b"png")
        self.assertEqual(self.api.get(f"/api/browser/{row['id']}/captures/001.png").status_code, 200)
        for bad in ("..%2f001.png", "002.png", "x.txt"):
            self.assertEqual(self.api.get(f"/api/browser/{row['id']}/captures/{bad}").status_code, 404, bad)


if __name__ == "__main__":
    unittest.main()
