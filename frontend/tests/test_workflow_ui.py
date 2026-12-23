"""Workflow UI end-to-end tests with Chromium and a synthetic, isolated API.

Covers findings verification, evidence, approval gate, traffic/HAR, MCP servers,
webhook notifications and sandbox controls without touching the real backend.
"""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

from playwright.sync_api import expect, sync_playwright

DIST = Path(os.environ.get("UI_TEST_DIST", Path(__file__).resolve().parents[1] / "dist")).resolve()
MASK = "••••••••"
BASE = "http://127.0.0.1:5173"
PROJECT_URL = f"{BASE}/#/project/p1"
SETTINGS_URL = f"{BASE}/#/settings"


class BrowserCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (DIST / "index.html").is_file():
            raise RuntimeError("Run npm run build in frontend before testing")
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        executable = None if Path(pw.chromium.executable_path).exists() else shutil.which("chromium")
        cls.browser = pw.chromium.launch(executable_path=executable)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.errors = []
        self.page = self.browser.new_page(viewport={"width": 1366, "height": 900},
                                          service_workers="block")
        self.addCleanup(self.page.close)
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda msg: self.errors.append(msg.text) if msg.type == "error" else None)
        self.page.context.route("**/*", self.respond)

    def serve_asset(self, route, path):
        asset = (DIST / ("index.html" if path == "/" else path.lstrip("/"))).resolve()
        if asset.is_relative_to(DIST) and asset.is_file():
            return route.fulfill(path=asset)
        self.errors.append(path)
        return route.abort()


class ProjectWorkflowTests(BrowserCase):
    def setUp(self):
        super().setUp()
        self.evidence = []
        self.verify_calls = []
        self.decide_calls = []
        self.manual_posts = []
        self.traffic_attach_calls = []
        self.har_imports = 0
        self.traffic_export_hits = []
        self.requires_approval = False
        self.project_requirements = {
            "participation": {}, "platform": "", "applies_to": "otro",
            "checklist": {"items": [], "missing": [], "has_requirements": False, "all_configured": True},
        }
        self.scope_parse_response = None
        self.apply_response = None
        self.parse_calls = []
        self.apply_calls = []
        self.command = "curl -s https://app.example.com/api/pedidos/7"
        self.finding = {
            "id": "f1", "project_id": "p1", "title": "IDOR en /api/pedidos",
            "severity": "high", "cvss": 7.5, "cvss_vector": "", "cwe": "CWE-639",
            "asset": "https://app.example.com/api/pedidos/7", "vuln_type": "idor",
            "description": "Un pedido de la cuenta B es accesible con la sesión de A.",
            "impact": "", "remediation": "", "guide": "", "evidence": "",
            "status": "draft", "source": "ai", "screenshots": [],
            "report_worthy": "", "dup_risk": "", "dup_score": None,
            "reproduction": [{
                "title": "Pedir el pedido de B con la cookie de A",
                "detail": "Ejecuta el comando con tu sesión de A.",
                "command": self.command,
                "expected": "HTTP 200 con los datos de B",
                "screenshot": "",
            }],
        }
        self.traffic_item = {
            "id": "t1", "num": 1, "created_at": "2026-01-01T10:00:00", "account": "A",
            "method": "POST", "status": 403, "url": "https://app.example.com/api/pedidos/7",
            "content_type": "application/json", "size": 120, "duration_ms": 23,
        }

    def respond(self, route):
        url = urlsplit(route.request.url)
        path = url.path
        if url.netloc != "127.0.0.1:5173":
            self.errors.append("Unexpected external request")
            return route.abort()
        method = route.request.method
        if path == "/api/projects/p1" and method == "GET":
            return route.fulfill(json={
                "id": "p1", "name": "Demo Corp", "platform": "otro",
                "program_url": "https://example.com/program", "description": "",
                "in_scope": [{"type": "domain", "value": "app.example.com"}],
                "out_scope": [], "rules": "", "rate_limit": 10,
                "findings_count": 1, "tasks_count": 0, "scans_count": 0,
                "reports_count": 0, "hyps_count": 0, "checklists_count": 0,
            })
        if path == "/api/projects/p1/findings" and method == "GET":
            return route.fulfill(json=[self.finding])
        if path == "/api/projects/p1/requirements" and method == "GET":
            return route.fulfill(json=self.project_requirements)
        if path == "/api/projects/scope/parse" and method == "POST":
            self.parse_calls.append(route.request.post_data_json)
            return route.fulfill(json=self.scope_parse_response or {
                "in_scope": [], "out_scope": [], "rules": "", "source": "heuristic",
                "participation": {}, "platform": "", "applies_to": "otro",
                "checklist": {"items": [], "missing": [], "has_requirements": False,
                              "all_configured": True},
            })
        if path == "/api/projects/p1/requirements/apply" and method == "POST":
            self.apply_calls.append(route.request.post_data_json)
            return route.fulfill(json=self.apply_response or {"ok": True})
        if path == "/api/findings/f1/evidence" and method == "GET":
            return route.fulfill(json=self.evidence)
        if path == "/api/payloads/suggest":
            return route.fulfill(json={"categories": [], "payloads": []})
        if path == "/api/findings/f1/verify" and method == "POST":
            data = route.request.post_data_json
            self.verify_calls.append(data)
            if self.requires_approval and not data.get("approval_id"):
                return route.fulfill(json={
                    "requires_approval": True,
                    "approval": {"id": "ap1", "action": "verify",
                                 "detail": "verify paso 0: curl -s https://app.example.com/api/pedidos/7"},
                })
            ev = {
                "id": f"ev-verify-{len(self.verify_calls)}", "finding_id": "f1",
                "kind": "http_exchange", "title": "Salida de verificación (curl)",
                "method": "GET", "url": "https://app.example.com/api/pedidos/7",
                "status_code": 200, "request": self.command,
                "response": "HTTP/1.1 200 OK\n\n{\"pedido\": 7, \"usuario\": \"B\"}",
                "output": "HTTP/1.1 200 OK\n\n{\"pedido\": 7, \"usuario\": \"B\"}",
                "source": "verify", "created_at": "2026-01-01T10:01:00",
            }
            self.evidence.insert(0, ev)
            return route.fulfill(json={
                "verdict": "confirma", "explicacion": "La respuesta 200 devuelve el pedido de la cuenta B.",
                "confirma_vulnerabilidad": True, "por_que": "El objeto pertenece a otra cuenta.",
                "siguiente_paso": "Reportarlo con la evidencia", "consejos": "No adjuntes datos reales de terceros.",
                "capturas_sugeridas": ["Respuesta en Burp"], "comando_ejecutado": self.command,
                "salida_cruda": ev["output"], "exit_code": 0, "timed_out": False, "evidence": ev,
            })
        if path == "/api/approvals/ap1/decide" and method == "POST":
            data = route.request.post_data_json
            self.decide_calls.append(data)
            return route.fulfill(json={"ok": True, "id": "ap1", "decision": data.get("decision")})
        if path == "/api/findings/f1/evidence" and method == "POST":
            data = route.request.post_data_json
            self.manual_posts.append(data)
            ev = {
                "id": "ev-manual", "finding_id": "f1", "kind": data.get("kind"),
                "title": data.get("title"), "method": data.get("method"),
                "url": data.get("url"), "status_code": data.get("status_code"),
                "request": data.get("request"), "response": data.get("response"),
                "output": data.get("output"), "source": "manual",
                "created_at": "2026-01-01T10:02:00",
            }
            self.evidence.insert(0, ev)
            return route.fulfill(json=ev)
        if path == "/api/findings/f1/evidence/from-har" and method == "POST":
            self.har_imports += 1
            ev = {
                "id": "ev-har", "finding_id": "f1", "kind": "http_exchange",
                "title": "HAR: GET https://app.example.com/api/pedidos/7",
                "method": "GET", "url": "https://app.example.com/api/pedidos/7",
                "status_code": 200, "request": "GET /api/pedidos/7",
                "response": "HTTP/1.1 200 OK\n\n{\"ok\":true}", "output": "",
                "source": "har", "created_at": "2026-01-01T10:03:00",
            }
            self.evidence.insert(0, ev)
            return route.fulfill(json={"imported": 1, "skipped": 0, "evidence": [ev]})
        if path == "/api/projects/p1/traffic" and method == "GET":
            return route.fulfill(json={
                "items": [self.traffic_item], "total": 1,
                "filters": {"hosts": ["app.example.com"], "accounts": ["A"], "methods": ["POST"]},
            })
        if path == "/api/projects/p1/traffic/export" and method == "GET":
            self.traffic_export_hits.append(f"{path}?{url.query}")
            har = {"log": {"version": "1.2", "creator": {"name": "BugBounty AI", "version": "1.3"},
                           "entries": []}}
            return route.fulfill(body=json.dumps(har, indent=2), content_type="text/plain; charset=utf-8")
        if path == "/api/projects/p1/traffic/t1" and method == "GET":
            return route.fulfill(json={
                **self.traffic_item, "request_headers": [["Content-Type", "application/json"],
                                                        ["Cookie", "[REDACTADO]"]],
                "request_body": '{"id": 7}', "response_headers": [["Content-Type", "application/json"]],
                "body": '{"error": "forbidden"}', "error": "", "location": "",
            })
        if path == "/api/projects/p1/traffic/t1/evidence" and method == "POST":
            data = route.request.post_data_json
            self.traffic_attach_calls.append(data)
            ev = {
                "id": "ev-traffic", "finding_id": data["finding_id"], "kind": "http_exchange",
                "title": data.get("title") or "Tráfico capturado", "method": "POST",
                "url": self.traffic_item["url"], "status_code": 403,
                "request": "POST /api/pedidos/7 HTTP/1.1", "response": "HTTP/1.1 403 Forbidden",
                "output": "", "source": "browser-traffic", "created_at": "2026-01-01T10:04:00",
            }
            self.evidence.insert(0, ev)
            return route.fulfill(json=ev)
        return self.serve_asset(route, path)

    def scope_payloads(self):
        part = {
            "email": "[alias]@imnotahacker.com",
            "user_agent": "Secur0-[username]-[user-agent]",
            "headers": "X-Secur0-Username: [username]",
            "rate_limit": 50,
            "accounts": "No se proporcionan credenciales de prueba; interactuar solo con cuentas propias.",
        }

        def item(key, label, wanted, current, configured, severity, hint):
            return {"key": key, "label": label, "wanted": wanted, "current": current,
                    "configured": configured, "severity": severity, "hint": hint}

        missing_items = [
            item("username", "Tu usuario / handle en la plataforma",
                 "Tu apodo real (sustituye [username])", "ana", True, "ok",
                 "Ponlo en Ajustes → «Tu apodo / handle»."),
            item("email", "Email / alias para registrar cuentas",
                 part["email"], "", False, "missing",
                 "Se usa al crear las cuentas de prueba."),
            item("user_agent", "User-Agent obligatorio",
                 part["user_agent"], "", False, "missing",
                 "Se añade solo a curl/httpx/nuclei y a las guías."),
            item("headers", "Cabeceras HTTP obligatorias",
                 part["headers"], "", False, "missing",
                 "Faltan cabeceras: X-Secur0-Username."),
            item("rate_limit", "Límite de peticiones por segundo",
                 "Máx. 50 peticiones/s", "100 peticiones/s", False, "missing",
                 "El programa pide como máximo 50 peticiones/s y tienes 100 peticiones/s."),
            item("test_email", "Correo para recibir los emails de las cuentas",
                 "Un buzón tuyo accesible (se usa como usuario+alias@dominio si el programa no fija patrón)",
                 "ana@example.com", True, "ok",
                 "Configúralo en Ajustes → Navegador autónomo."),
            item("accounts", "Cuentas de prueba", part["accounts"], "", None, "info",
                 "Crea las cuentas A y B en el proyecto."),
        ]
        ok_items = []
        for it in missing_items:
            if it["key"] == "accounts":
                ok_items.append(it)
                continue
            current = it["wanted"]
            if it["key"] == "username":
                current = "ana"
            elif it["key"] == "rate_limit":
                current = "50 peticiones/s"
            ok_items.append({**it, "current": current, "configured": True, "severity": "ok",
                             "hint": "Configurado."})
        checklist_missing = {"items": missing_items,
                             "missing": ["email", "user_agent", "headers", "rate_limit"],
                             "has_requirements": True, "all_configured": False}
        checklist_ok = {"items": ok_items, "missing": [], "has_requirements": True,
                        "all_configured": True}
        parse_response = {
            "in_scope": [{"type": "url", "value": "https://heraai.onrender.com/", "note": ""}],
            "out_scope": [], "rules": "Participación: email, User-Agent y cabeceras obligatorias.",
            "source": "heuristic", "participation": part, "platform": "secur0",
            "applies_to": "otro", "checklist": checklist_missing,
        }
        initial = {
            "participation": part, "platform": "secur0", "applies_to": "otro",
            "checklist": checklist_missing,
        }
        apply_response = {
            "ok": True, "platform": "otro", "saved": ["email", "headers", "user_agent"],
            "project": {"id": "p1", "rate_limit": 50}, "participation": part,
            "checklist": checklist_ok,
        }
        return part, parse_response, initial, apply_response

    def test_scope_import_lists_and_applies_participation_config(self):
        part, parse_response, initial, apply_response = self.scope_payloads()
        self.project_requirements = initial
        self.scope_parse_response = parse_response
        self.apply_response = apply_response
        self.open_project()
        self.page.locator(".tab", has_text="Scope").click()
        card = self.page.locator("#requirements-card")
        expect(card).to_be_visible()
        expect(card.get_by_text("Email / alias para registrar cuentas")).to_be_visible()

        self.page.locator("textarea[placeholder^='In scope:']").fill(
            "Secur0 VDP\nIn scope:\nhttps://heraai.onrender.com/\n"
            "Email: [alias]@imnotahacker.com\nUser-Agent: Secur0-[username]-[user-agent]\n"
            "Cabecera HTTP: X-Secur0-Username: [username]\nRate limit: 50 peticiones por segundo\n")
        self.page.get_by_role("button", name="🧠 Extraer scope del texto").click()
        expect(self.page.locator(".toast")).to_contain_text("requisitos de configuración detectados")
        self.assertEqual(len(self.parse_calls), 1)
        self.assertEqual(self.parse_calls[0]["platform"], "otro")
        self.assertEqual(self.parse_calls[0]["project_id"], "p1")
        self.assertIn("[alias]@imnotahacker.com", self.parse_calls[0]["text"])
        expect(card.get_by_text("[alias]@imnotahacker.com").first).to_be_visible()
        expect(card.get_by_text("Secur0-[username]-[user-agent]").first).to_be_visible()
        expect(card.get_by_text("X-Secur0-Username: [username]").first).to_be_visible()
        expect(card.get_by_text("Falta configurar")).to_have_count(4)
        expect(card.get_by_text("Máx. 50 peticiones/s").first).to_be_visible()
        expect(card.get_by_text("100 peticiones/s").first).to_be_visible()
        expect(card.get_by_text(part["accounts"]).first).to_be_visible()

        card.get_by_role("button", name="💾 Aplicar configuración detectada").click()
        expect(self.page.locator(".toast")).to_contain_text(
            "Configuración aplicada a las reglas de «otro»")
        self.assertEqual(self.apply_calls, [{
            "email": "[alias]@imnotahacker.com",
            "user_agent": "Secur0-[username]-[user-agent]",
            "headers": "X-Secur0-Username: [username]",
            "rate_limit": 50,
        }])
        expect(card.get_by_text("✓ Todo configurado")).to_be_visible()
        expect(card.get_by_text("Falta configurar")).to_have_count(0)
        expect(self.page.locator("#rate-limit")).to_have_value("50")
        expect(card.get_by_role("button", name="💾 Aplicar configuración detectada")).to_have_count(0)
        self.assertEqual(self.errors, [])

    def test_scope_file_upload_loads_hackerone_csv(self):
        csv_text = (
            "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission\n"
            "https://*.khealth.com,WILDCARD,Production,true,true\n"
            "*.khealth-test.com,WILDCARD,Lower payout,true,true\n"
            "app.khealth.com,URL,Redirect,false,false\n"
        )
        self.scope_parse_response = {
            "in_scope": [
                {"type": "wildcard", "value": "*.khealth.com", "note": "Production"},
                {"type": "wildcard", "value": "*.khealth-test.com", "note": "Lower payout"},
            ],
            "out_scope": [{"type": "domain", "value": "app.khealth.com", "note": "Redirect"}],
            "rules": "", "source": "structured", "participation": {}, "platform": "hackerone",
            "applies_to": "otro",
            "checklist": {"items": [], "missing": [], "has_requirements": False,
                          "all_configured": True},
        }
        self.open_project()
        self.page.locator(".tab", has_text="Scope").click()
        self.page.get_by_test_id("scope-file-input").set_input_files({
            "name": "scopes_for_khealth.csv", "mimeType": "text/csv", "buffer": csv_text.encode(),
        })
        expect(self.page.locator(".toast")).to_contain_text("scopes_for_khealth.csv")
        textarea = self.page.locator("textarea[placeholder^='In scope:']")
        expect(textarea).to_have_value(csv_text)
        self.page.get_by_role("button", name="🧠 Extraer scope del texto").click()
        expect(self.page.locator(".toast")).to_contain_text("2 in-scope y 1 out-of-scope")
        expect(self.page.locator(".toast")).to_contain_text("CSV/JSON")
        self.assertEqual(len(self.parse_calls), 1)
        self.assertEqual(self.parse_calls[0]["text"], csv_text)
        expect(self.page.locator("input[value='*.khealth.com']")).to_be_visible()
        expect(self.page.locator("input[value='*.khealth-test.com']")).to_be_visible()
        expect(self.page.locator("input[value='app.khealth.com']")).to_be_visible()
        self.assertEqual(self.errors, [])

    def open_project(self):
        self.page.goto(PROJECT_URL)
        expect(self.page).to_have_title("BugBounty AI — Recon & Reporting")
        expect(self.page.get_by_role("heading", name="Demo Corp")).to_be_visible()
        expect(self.page.locator("vite-error-overlay")).to_have_count(0)

    def open_finding(self):
        self.open_project()
        self.page.locator(".tab", has_text="Vulnerabilidades").click()
        expect(self.page.locator("#finding-f1")).to_be_visible()
        self.page.locator("#finding-f1 td").nth(1).click()
        modal = self.page.locator(".modal")
        expect(modal).to_be_visible()
        expect(modal.get_by_text("🔁 Pasos para recrearla")).to_be_visible()
        return modal

    def test_verify_step_evidence_manual_and_har(self):
        modal = self.open_finding()
        modal.get_by_role("button", name="⚡ Verificar automáticamente").click()
        expect(self.page.locator(".toast")).to_contain_text("El comando confirmó el fallo")
        expect(modal.get_by_text("✅ Confirma el fallo")).to_be_visible()
        expect(modal.get_by_text("La respuesta 200 devuelve el pedido de la cuenta B.")).to_be_visible()
        expect(modal.get_by_text("Salida de verificación (curl)")).to_be_visible()
        self.assertEqual(self.verify_calls, [{"step_index": 0, "command": self.command}])

        modal.get_by_role("button", name="＋ Añadir evidencia").click()
        modal.get_by_placeholder("Título (ej. GET /api/users/43 con token de A)").fill("Nota manual")
        modal.get_by_placeholder("URL exacta").fill("https://app.example.com/api/pedidos/7")
        modal.get_by_placeholder("Respuesta (cabeceras + cuerpo)").fill("HTTP/1.1 200 OK\n\n{}")
        modal.get_by_role("button", name="💾 Guardar evidencia").click()
        expect(self.page.locator(".toast")).to_contain_text("Evidencia añadida")
        expect(modal.get_by_text("Nota manual")).to_be_visible()
        self.assertEqual(len(self.manual_posts), 1)
        self.assertEqual(self.manual_posts[0]["title"], "Nota manual")
        self.assertEqual(self.manual_posts[0]["url"], "https://app.example.com/api/pedidos/7")
        self.assertIsNone(self.manual_posts[0]["status_code"])

        with tempfile.TemporaryDirectory() as tmp:
            har = Path(tmp, "captura.har")
            har.write_text(json.dumps({"log": {"version": "1.2", "entries": [{
                "request": {"method": "GET", "url": "https://app.example.com/api/pedidos/7"},
                "response": {"status": 200, "content": {"text": "{}"}},
            }]}}), encoding="utf-8")
            modal.locator('input[type="file"][accept*=".har"]').set_input_files(str(har))
        expect(self.page.locator(".toast")).to_contain_text("HAR importado: 1 evidencias (0 saltadas)")
        expect(modal.get_by_text("HAR: GET https://app.example.com/api/pedidos/7")).to_be_visible()
        self.assertEqual(self.har_imports, 1)
        export_link = modal.get_by_role("link", name="📤 Exportar HAR")
        self.assertIn("/api/findings/f1/evidence/export?format=har",
                      export_link.get_attribute("href"))
        self.assertEqual(self.errors, [])

    def test_approval_gate_confirms_and_retries_with_approval_id(self):
        self.requires_approval = True
        modal = self.open_finding()
        dialogs = []

        def accept(dialog):
            dialogs.append(dialog.message)
            dialog.accept()

        self.page.once("dialog", accept)
        modal.get_by_role("button", name="⚡ Verificar automáticamente").click()
        expect(self.page.locator(".toast")).to_contain_text("El comando confirmó el fallo")
        expect(modal.get_by_text("✅ Confirma el fallo")).to_be_visible()
        expect(modal.get_by_text("Salida de verificación (curl)")).to_be_visible()
        self.assertEqual(len(dialogs), 1)
        self.assertIn("Aprobación humana requerida", dialogs[0])
        self.assertIn("verify paso 0", dialogs[0])
        self.assertEqual(self.decide_calls, [{"decision": "approved"}])
        self.assertEqual(len(self.verify_calls), 2)
        self.assertNotIn("approval_id", self.verify_calls[0])
        self.assertEqual(self.verify_calls[1], {
            "step_index": 0, "command": self.command, "approval_id": "ap1",
        })
        self.assertEqual(self.errors, [])

    def test_traffic_export_har_and_attach_to_finding(self):
        self.open_project()
        self.page.locator(".tab", has_text="Tráfico").click()
        expect(self.page.get_by_text("1 peticiones capturadas", exact=False)).to_be_visible()
        export_link = self.page.get_by_role("link", name="⬇️ Exportar HAR")
        self.assertEqual(export_link.get_attribute("href"),
                         "/api/projects/p1/traffic/export?format=har")
        with self.page.expect_popup() as popup_info:
            export_link.click()
        popup = popup_info.value
        popup.wait_for_load_state()
        expect(popup.locator("body")).to_contain_text('"version": "1.2"')
        popup.close()
        self.assertEqual(self.traffic_export_hits, ["/api/projects/p1/traffic/export?format=har"])

        self.page.locator("tbody tr").first.click()
        modal = self.page.locator(".modal")
        expect(modal.get_by_role("heading", name="Petición #1 · POST app.example.com")).to_be_visible()
        modal.locator("select").select_option("f1")
        modal.get_by_placeholder("p. ej. Acceso cruzado con cookie de B").fill("Acceso cruzado")
        modal.get_by_role("button", name="📎 Adjuntar evidencia").click()
        expect(self.page.locator(".toast")).to_contain_text("Evidencia adjuntada al hallazgo")
        self.assertEqual(self.traffic_attach_calls, [{"finding_id": "f1", "title": "Acceso cruzado"}])
        modal.get_by_role("button", name="✕").click()

        self.page.locator(".tab", has_text="Vulnerabilidades").click()
        self.page.locator("#finding-f1 td").nth(1).click()
        expect(self.page.locator(".modal").get_by_text("Acceso cruzado")).to_be_visible()
        self.assertEqual(self.errors, [])


class SettingsIntegrationsTests(BrowserCase):
    def setUp(self):
        super().setUp()
        self.settings = {
            "provider": "openai", "author": "", "auto_execute": False, "sandbox": False,
            "sandbox_mode": "auto", "command_timeout": 300,
            "openai": {"api_key": MASK, "model": "demo", "base_url": ""},
            "anthropic": {"api_key": "", "model": "", "base_url": ""},
            "ollama": {"model": "", "base_url": ""},
            "platform_rules": {},
        }
        self.settings_puts = []
        self.mcp_raw = []
        self.mcp_posts = []
        self.mcp_deleted = []
        self.mcp_probes = []
        self.webhook_url = ""
        self.webhook_posts = []
        self.notification_tests = 0
        self.sandbox_builds = 0
        self.sandbox_image_present = False

    def mcp_public(self):
        return [{"name": s["name"], "url": s["url"], "has_token": bool(s.get("token")),
                 "headers": s.get("headers") or {}} for s in self.mcp_raw]

    def sandbox_status(self):
        detail = "" if self.sandbox_image_present else (
            "Falta la imagen «bugbounty-ai-tools». Créala con «docker build -t bugbounty-ai-tools backend/sandbox».")
        return {
            "available": True, "modes": ["auto", "bwrap", "docker"], "image": "bugbounty-ai-tools",
            "docker": {"installed": True, "binary": "/usr/bin/docker", "daemon": True,
                       "version": "27.0", "image": "bugbounty-ai-tools",
                       "image_present": self.sandbox_image_present, "available": True,
                       "detail": detail},
            "bwrap": {"installed": True, "path": "/usr/bin/bwrap"},
        }

    def respond(self, route):
        url = urlsplit(route.request.url)
        path = url.path
        if url.netloc != "127.0.0.1:5173":
            self.errors.append("Unexpected external request")
            return route.abort()
        method = route.request.method
        if path == "/api/settings":
            if method == "PUT":
                data = route.request.post_data_json
                self.settings_puts.append(data)
                self.settings.update(data)
            return route.fulfill(json=self.settings)
        if path == "/api/tools":
            return route.fulfill(json=[])
        if path == "/api/browser/status":
            return route.fulfill(json={"installed": False})
        if path == "/api/sandbox/status" and method == "GET":
            return route.fulfill(json=self.sandbox_status())
        if path == "/api/sandbox/build" and method == "POST":
            self.sandbox_builds += 1
            self.sandbox_image_present = True
            return route.fulfill(json={"ok": True, "image": "bugbounty-ai-tools",
                                       "output": "Successfully built abc123"})
        if path == "/api/mcp/servers" and method == "GET":
            return route.fulfill(json=self.mcp_public())
        if path == "/api/mcp/servers" and method == "POST":
            data = route.request.post_data_json
            self.mcp_posts.append(data)
            existing = next((s for s in self.mcp_raw if s["name"] == data["name"]), None)
            if existing:
                existing["url"] = data["url"]
                existing["headers"] = data.get("headers") or {}
                if data.get("token"):
                    existing["token"] = data["token"]
            else:
                self.mcp_raw.append({"name": data["name"], "url": data["url"],
                                     "token": data.get("token") or "",
                                     "headers": data.get("headers") or {}})
            return route.fulfill(json=self.mcp_public()[0])
        if path.startswith("/api/mcp/servers/") and method == "DELETE":
            name = unquote(path.rsplit("/", 1)[1])
            self.mcp_deleted.append(name)
            self.mcp_raw = [s for s in self.mcp_raw if s["name"] != name]
            return route.fulfill(json={"ok": True})
        if path.startswith("/api/mcp/") and path.endswith("/tools") and method == "GET":
            name = unquote(path[len("/api/mcp/"):-len("/tools")])
            self.mcp_probes.append(name)
            return route.fulfill(json={"server": name, "tools": [
                {"name": "burp_history"}, {"name": "burp_repeater"}]})
        if path == "/api/settings/notifications":
            if method == "POST":
                data = route.request.post_data_json
                self.webhook_posts.append(data)
                self.webhook_url = (data.get("webhook_url") or "").strip()
                return route.fulfill(json={"ok": True, "webhook_url": self.webhook_url,
                                           "configured": bool(self.webhook_url)})
            return route.fulfill(json={"webhook_url": self.webhook_url,
                                       "configured": bool(self.webhook_url)})
        if path == "/api/notifications/test" and method == "POST":
            self.notification_tests += 1
            return route.fulfill(json={"ok": True})
        return self.serve_asset(route, path)

    def open_settings(self):
        self.page.goto(SETTINGS_URL)
        expect(self.page).to_have_title("BugBounty AI — Recon & Reporting")
        expect(self.page.get_by_role("heading", name="Ajustes", exact=True)).to_be_visible()
        expect(self.page.locator("vite-error-overlay")).to_have_count(0)

    def test_mcp_add_probe_edit_and_delete(self):
        self.open_settings()
        expect(self.page.get_by_text("Aún no hay servidores MCP configurados.")).to_be_visible()
        self.page.locator("#mcp-name").fill("burp")
        self.page.locator("#mcp-url").fill("http://127.0.0.1:9000/mcp")
        self.page.locator("#mcp-token").fill("secreto-token")
        self.page.locator("#mcp-headers").fill("X-API-Key: abc\nX-Otra: valor")
        self.page.get_by_role("button", name="＋ Añadir servidor MCP").click()
        expect(self.page.locator(".toast")).to_contain_text("Servidor MCP guardado")
        expect(self.page.get_by_text("http://127.0.0.1:9000/mcp")).to_be_visible()
        expect(self.page.get_by_text("token configurado")).to_be_visible()
        self.assertEqual(len(self.mcp_posts), 1)
        self.assertEqual(self.mcp_posts[0], {
            "name": "burp", "url": "http://127.0.0.1:9000/mcp", "token": "secreto-token",
            "headers": {"X-API-Key": "abc", "X-Otra": "valor"},
        })

        self.page.get_by_role("button", name="🔌 Probar herramientas").click()
        expect(self.page.locator(".toast")).to_contain_text("Herramientas de burp consultadas")
        expect(self.page.get_by_text("burp_history")).to_be_visible()
        self.assertEqual(self.mcp_probes, ["burp"])

        self.page.get_by_role("button", name="✏️ Editar").click()
        expect(self.page.locator("#mcp-name")).to_be_disabled()
        expect(self.page.locator("#mcp-token")).to_have_value("")
        self.page.locator("#mcp-url").fill("http://127.0.0.1:9001/mcp")
        self.page.locator("#mcp-headers").fill("X-Nueva: 1")
        self.page.get_by_role("button", name="💾 Guardar cambios del servidor MCP").click()
        expect(self.page.locator(".toast")).to_contain_text("Servidor MCP guardado")
        expect(self.page.get_by_text("http://127.0.0.1:9001/mcp")).to_be_visible()
        expect(self.page.get_by_text("token configurado")).to_be_visible()
        self.assertEqual(len(self.mcp_posts), 2)
        self.assertEqual(self.mcp_posts[1]["name"], "burp")
        self.assertEqual(self.mcp_posts[1]["token"], "")
        self.assertEqual(self.mcp_posts[1]["headers"], {"X-Nueva": "1"})

        self.page.get_by_role("button", name="Eliminar").click()
        expect(self.page.locator(".toast")).to_contain_text("Servidor MCP eliminado")
        expect(self.page.get_by_text("Aún no hay servidores MCP configurados.")).to_be_visible()
        self.assertEqual(self.mcp_deleted, ["burp"])
        self.assertEqual(self.errors, [])

    def test_webhook_sandbox_status_build_and_settings_save(self):
        self.open_settings()
        notify = self.page.locator(".card").filter(has_text="Notificaciones por webhook")
        expect(notify.get_by_text("sin configurar", exact=True)).to_be_visible()
        self.page.locator("#webhook-url").fill("https://hooks.example.com/bb")
        notify.get_by_role("button", name="💾 Guardar webhook").click()
        expect(self.page.locator(".toast")).to_contain_text("Webhook guardado")
        expect(notify.get_by_text("configurado", exact=True)).to_be_visible()
        self.assertEqual(self.webhook_posts, [{"webhook_url": "https://hooks.example.com/bb"}])
        test_button = notify.get_by_role("button", name="📨 Enviar notificación de prueba")
        expect(test_button).to_be_enabled()
        test_button.click()
        expect(self.page.locator(".toast")).to_contain_text("Notificación de prueba enviada")
        self.assertEqual(self.notification_tests, 1)

        sandbox = self.page.locator(".card").filter(has_text="Sandbox de ejecución")
        expect(sandbox.get_by_text("Imagen bugbounty-ai-tools: ausente")).to_be_visible()
        expect(sandbox.get_by_text("Falta la imagen «bugbounty-ai-tools»")).to_be_visible()
        sandbox.get_by_role("button", name="🐳 Construir imagen de herramientas").click()
        expect(self.page.locator(".toast")).to_contain_text("Imagen Docker construida")
        expect(sandbox.locator("pre")).to_contain_text("Successfully built abc123")
        expect(sandbox.get_by_text("Imagen bugbounty-ai-tools: presente")).to_be_visible()
        self.assertEqual(self.sandbox_builds, 1)

        sandbox.locator(".check").click()
        expect(sandbox.locator('input[type="checkbox"]')).to_be_checked()
        self.page.locator("#sandbox-mode").select_option("docker")
        self.page.get_by_role("button", name="Guardar ajustes").click()
        expect(self.page.locator(".toast")).to_contain_text("Ajustes guardados")
        self.assertTrue(self.settings_puts)
        saved = self.settings_puts[-1]
        self.assertIs(saved["sandbox"], True)
        self.assertEqual(saved["sandbox_mode"], "docker")
        self.assertEqual(self.errors, [])


if __name__ == "__main__":
    unittest.main()
