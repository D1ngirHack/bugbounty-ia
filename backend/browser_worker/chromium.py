"""Opens Chromium so that the proxy is its only way out."""
import shutil

# Loopback is not special here: without this, Chromium would skip the proxy for it.
BYPASS = "<-loopback>"


def find():
    """Chromium already installed in the system, or None to use the one from Playwright."""
    return next((p for n in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
                 if (p := shutil.which(n))), None)


async def launch(pw, port: int, spki: str, visible: bool, **options):
    args = [
        # Accept the session's own authority, and only that one.
        f"--ignore-certificate-errors-spki-list={spki}",
        "--disable-quic", "--disable-extensions", "--disable-background-networking",
        # WebRTC ignores the proxy. The similar --force-webrtc-... option does NOT stop it.
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        # Names are resolved by the proxy, never by the browser.
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    ]
    return await pw.chromium.launch(
        headless=not visible, executable_path=find(), args=args,
        proxy={"server": f"http://127.0.0.1:{port}", "bypass": BYPASS}, **options)


async def new_context(browser, port: int, account: str, token: str, **options):
    """A clean, separate session. The proxy learns the account from the user name."""
    return await browser.new_context(
        service_workers="block", accept_downloads=False,
        proxy={"server": f"http://127.0.0.1:{port}", "bypass": BYPASS, "username": account, "password": token},
        **options)
