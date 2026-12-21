"""What the browser may do alone, what needs permission and what is never done."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import browser_rules as rules  # noqa: E402

U = "https://app.example.com"


class DecideTests(unittest.TestCase):
    def check(self, expected, *cases):
        for case in cases:
            with self.subTest(case):
                self.assertEqual(rules.decide(case[0], U + case[1], *case[2:]), expected)

    def test_reading_is_free(self):
        self.check("free", ("GET", "/pedidos?id=3"), ("HEAD", "/x"), ("OPTIONS", "/x"), ("GET", "/"),
                   ("GET", "/mis-pagos"), ("GET", "/payments/history"), ("GET", "/static/delete-icon.svg"),
                   ("GET", "/buscar?q=eliminar"), ("GET", "/undelivered"), ("GET", "/address"))

    def test_sending_needs_permission(self):
        self.check("ask", ("POST", "/graphql"), ("PUT", "/perfil"), ("PATCH", "/perfil"), ("RARO", "/x"),
                   ("GET", "/logout"), ("GET", "/cerrar-sesion"), ("GET", "/x?action=enviar"), ("GET", "/delete-help"),
                   ("GET", "/users/3/disable"), ("GET", "/unsubscribe"), ("GET", "/x?do=delete&id=3"),
                   ("GET", "/cart/add?id=3"), ("GET", "/verify?token=abc"), ("GET", "/x?eliminar=3"),
                   ("POST", "/buscar", "q=eliminar"), ("POST", "/comentario", "texto=quiero+pagar+menos"))

    def test_websocket_needs_permission(self):
        self.assertEqual(rules.decide("GET", U + "/ws", websocket=True), "ask")

    def test_paying_and_deleting_never(self):
        self.check("never", ("DELETE", "/x"), ("POST", "/checkout/pay"), ("POST", "/cuenta/eliminar"),
                   ("POST", "/x", "_method=delete"), ("POST", "/x", '{"action": "delete", "id": 3}'),
                   ("POST", "/api/deleteUser"), ("POST", "/orders/place-order"), ("GET", "/account/delete/confirm"),
                   ("POST", "/x", "card_number=4111111111111111&cvv=123"), ("POST", "/account%2Fdelete"),
                   ("POST", "/graphql", '{"query":"mutation { deleteAccount(id: 3) { ok } }"}'),
                   ("GET", "/users/delete?id=3"), ("POST", "/suscripcion/comprar"))

    def test_method_override_header(self):
        self.assertEqual(rules.decide("POST", U + "/x", override="DELETE"), "never")

    def test_labels(self):
        for text in ("Pagar ahora", "Eliminar cuenta", "Delete", "Buy now", "🗑 Borrar", "Place order",
                     "Realizar pedido", "REMOVE", "Darse de baja", "Comprar"):
            with self.subTest(text):
                self.assertTrue(rules.never_label(text))
        for text in ("Mis pagos", "Payment help", "Ver eliminados", "Cómo pagar", "", "Guardar", "Añadir al carrito",
                     "Payslips", "Deleted items"):
            with self.subTest(text):
                self.assertFalse(rules.never_label(text))


class PatternTests(unittest.TestCase):
    def test_same_kind_of_request(self):
        same = rules.pattern("POST", U + "/pedidos/12/nota")
        self.assertEqual(same, rules.pattern("POST", U + "/pedidos/13/nota?x=1"))
        self.assertEqual(rules.pattern("POST", U + "/u/6f1c2a34-1111-4222-8333-444455556666"),
                         rules.pattern("POST", U + "/u/0a1c2a34-1111-4222-8333-444455556667"))

    def test_different_requests(self):
        base = rules.pattern("POST", U + "/pedidos/12/nota")
        for method, url in (("PUT", U + "/pedidos/12/nota"), ("POST", U + "/pedidos/12"),
                            ("POST", "https://otra.example.com/pedidos/12/nota"), ("POST", U + ":8443/pedidos/12/nota")):
            self.assertNotEqual(base, rules.pattern(method, url))

    def test_graphql_operations_are_different(self):
        self.assertNotEqual(rules.pattern("POST", U + "/graphql", '{"operationName":"Buscar","query":"query Buscar{a}"}'),
                            rules.pattern("POST", U + "/graphql", '{"operationName":"Cambiar","query":"mutation Cambiar{b}"}'))


class SummaryTests(unittest.TestCase):
    def ask(self, body, kind="application/x-www-form-urlencoded", **extra):
        return rules.summary({"method": "POST", "url": U + "/registro", "body": body, "content_type": kind,
                              "size": len(body), **extra}, ["S3creta!"])

    def test_form(self):
        out = self.ask("email=a%40b.com&clave=S3creta%21&password=otra")
        self.assertEqual(out["fields"], [{"name": "email", "value": "a@b.com"}, {"name": "clave", "value": rules.HIDDEN},
                                         {"name": "password", "value": rules.HIDDEN}])

    def test_json(self):
        out = self.ask('{"user": {"name": "ana", "pin": "S3creta!"}, "tags": [1, 2]}', "application/json")
        self.assertEqual({f["name"]: f["value"] for f in out["fields"]},
                         {"user.name": "ana", "user.pin": rules.HIDDEN, "tags": "[1, 2]"})

    def test_big_upload_is_a_summary(self):
        body = ('--x\r\nContent-Disposition: form-data; name="nota"\r\n\r\nhola\r\n--x\r\nContent-Disposition: form-data; '
                'name="foto"; filename="dni.png"\r\nContent-Type: image/png\r\n\r\n' + "Z" * 5_000_000 + "\r\n--x--\r\n")
        out = self.ask(body, "multipart/form-data; boundary=x")
        self.assertEqual(out["fields"][0], {"name": "nota", "value": "hola"})
        self.assertIn("dni.png", out["fields"][1]["value"])
        self.assertIn("MB", out["note"])
        self.assertLess(len(json.dumps(out)), 4000)

    def test_many_or_unreadable_fields(self):
        out = self.ask("&".join(f"campo{i}={'v' * 500}" for i in range(500)))
        self.assertLess(len(json.dumps(out)), 4000)
        self.assertIn("más", out["note"])
        self.assertTrue(self.ask("\x00\x01\x02", "application/octet-stream")["note"])


class RedactTests(unittest.TestCase):
    def test_secrets_in_every_form(self):
        secret = "S3creta!ñ&"
        text = "\n".join([secret, quote(secret), json.dumps(secret), "Authorization: Bearer abc.def",
                          "Cookie: sid=valor123", "Set-Cookie: sid=valor123; Path=/", "S3creta%21%C3%B1%26",
                          "x eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-x y"])
        out = rules.redact(text, [secret])
        for bad in (secret, quote(secret), "S3creta", "abc.def", "valor123", "eyJ"):
            self.assertNotIn(bad, out)
        self.assertIn(" y", out)

    def test_short_or_empty_secrets_do_not_break_the_text(self):
        self.assertEqual(rules.redact("hola a todos", ["", None]), "hola a todos")


if __name__ == "__main__":
    unittest.main()
