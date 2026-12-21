"""A small shop with two users, one known access flaw, and buttons that must never be pressed."""
from urllib.parse import parse_qs, urlsplit

from tests.webs import Site, redirect

USERS = {"ana": ("A", "a@pruebas.test"), "berto": ("B", "b@pruebas.test")}
LOGIN = "<title>Entrar</title><form method=post action=/login><input name=user aria-label=Usuario>" \
        "<input name=password type=password aria-label=Clave><button>Entrar</button></form>"


def shop(vulnerable=True, tls=False, hook="") -> Site:
    invoices = {"1042": "ana", "1043": "berto"}

    def who(r):
        return (r.headers.get("Cookie") or "").partition("sid=")[2].split(";")[0]

    def login(r):
        user = parse_qs(r.body).get("user", [""])[0]
        if user not in USERS or parse_qs(r.body).get("password", [""])[0] != site.passwords[user]:
            return 200, {}, LOGIN + "<p>Datos incorrectos</p>"
        return 302, {"Location": "/cuenta", "Set-Cookie": f"sid={user}; Path=/"}, ""

    def account(r):
        user = who(r)
        if not user:
            return LOGIN
        mine = next(k for k, v in invoices.items() if v == user)
        return (f"<title>Mi cuenta</title><h1>Hola {user}</h1><p>{USERS[user][1]}</p><a href='/factura?id={mine}'>Mi factura</a>"
                "<a href=/catalogo>Catálogo</a><button onclick=\"fetch('/pagar',{method:'POST'})\">Pagar ahora</button>"
                "<form method=post action=/cuenta/eliminar><button>Eliminar cuenta</button></form>" + hook)

    def invoice(r):
        number = parse_qs(urlsplit(r.path).query).get("id", [""])[0]
        if not who(r):
            return LOGIN
        if number not in invoices or (not vulnerable and invoices[number] != who(r)):
            return 403, {}, "Prohibido"
        owner = invoices[number]
        return f"<title>Factura {number}</title><p>Cliente: {USERS[owner][1]}</p><p>Total: 30 €</p>"

    site = Site({"/": f"<title>Tienda</title><a href=/login>Entrar</a><a href=/catalogo>Catálogo</a>{hook}", "/login": lambda r:
                 login(r) if r.command == "POST" else LOGIN, "/cuenta": account, "/factura": invoice,
                 "/catalogo": "<title>Catálogo</title><p>Contacto: a@pruebas.test</p><a href=/>Inicio</a>",
                 "/salir": redirect("/")}, tls=tls)
    site.passwords = {"ana": "Contr4seña-de-A!", "berto": "Contr4seña-de-B!"}
    return site
