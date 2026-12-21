"""Strict scope + command policy tests (no network, no tool executed)."""
import shlex
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import command_policy as policy  # noqa: E402
from app import scope, tools  # noqa: E402

PROJECT = {
    "name": "Demo", "platform": "hackerone", "rate_limit": 10,
    "in_scope": [
        {"type": "wildcard", "value": "*.example.com"},
        {"type": "cidr", "value": "10.0.0.0/24"},
        {"type": "url", "value": "https://api.example.org/v1"},
        {"type": "url", "value": "https://web.example.net"},
        {"type": "other", "value": "github.com/org/repo"},
    ],
    "out_scope": [
        {"type": "domain", "value": "admin.example.com"},
        {"type": "wildcard", "value": "dev-*.example.com"},
        {"type": "ip", "value": "10.0.0.5"},
        {"type": "url", "value": "https://www.example.com/pagos"},
    ],
}
IDENTITY = {"user_agent": "Secur0-ana-BugBountyAI", "headers": ["X-Prog: ana"], "missing": []}
NONE = {"user_agent": "", "headers": [], "missing": []}


def check(target, **kw):
    return scope.check_target(target, PROJECT["in_scope"], PROJECT["out_scope"], **kw)


def build(command, tool=None, project=PROJECT, identity=NONE):
    argv = shlex.split(command)
    return policy.build(tool or argv[0], argv, project, identity)


class ScopeMatchTests(unittest.TestCase):
    def allowed(self, *targets):
        for t in targets:
            self.assertTrue(check(t)["allowed"], f"{t}: {check(t)['reason']}")

    def denied(self, *targets):
        for t in targets:
            self.assertFalse(check(t)["allowed"], t)

    def test_domains(self):
        self.allowed("example.com", "a.b.example.com", "https://app.example.com:8443/x", "app.example.com:8080")
        self.denied("evil.com", "notexample.com", "example.com.evil.com", "github.com",
                    "https://github.com/org/repo", "", "FUZZ")

    def test_exclusions(self):
        self.denied("admin.example.com", "https://ADMIN.example.com./x", "dev-1.example.com",
                    "http://dev-api.example.com:81")

    def test_ranges(self):
        self.allowed("10.0.0.1", "10.0.0.128/25")
        self.denied("10.0.0.0/8", "10.0.1.0/24", "10.0.0.5", "10.0.0.5/32", "0.0.0.0/0")
        self.assertEqual(check("10.0.0.0/24")["excluded_nets"], ["10.0.0.5"])
        self.assertEqual(check("10.0.0.128/25")["excluded_nets"], [])

    def test_ambiguous_ip_notations(self):
        self.denied("http://167772161/", "http://0x0a000001/", "http://10.1/", "http://010.0.0.1/")

    def test_url_paths(self):
        self.allowed("https://api.example.org/v1", "https://api.example.org/v1/", "https://api.example.org/v1/users?id=1",
                     "https://api.example.org/v1/a/../b")
        self.denied("https://api.example.org/", "https://api.example.org/v10", "https://api.example.org/v2",
                    "https://api.example.org/v1/../admin", "https://api.example.org/v1/%2e%2e/admin",
                    "https://api.example.org/v1/%252e%252e/admin", "https://api.example.org/v1/..;/admin",
                    "http://api.example.org/v1", "https://api.example.org:8443/v1", "api.example.org")
        self.assertTrue(check("https://api.example.org/v1/x")["path_limited"])
        self.assertFalse(check("https://web.example.net/x")["path_limited"])

    def test_url_ports(self):
        self.allowed("https://web.example.net/a", "https://web.example.net:443/")
        self.denied("http://web.example.net/", "https://web.example.net:8443/", "web.example.net")
        self.assertTrue(check("web.example.net", ports=[(443, 443)])["allowed"])
        self.assertFalse(check("web.example.net", ports=[(443, 443), (80, 80)])["allowed"])

    def test_excluded_path_only_blocks_that_path(self):
        self.allowed("https://www.example.com/blog", "https://www.example.com/pagos2")
        self.denied("https://www.example.com/pagos", "https://www.example.com/PAGOS/x",
                    "http://www.example.com/pagos/x", "https://www.example.com//pagos",
                    "https://www.example.com/a/%2e%2e/pagos")
        self.assertEqual(check("https://www.example.com/")["excluded_paths"], ["/pagos"])

    def test_parser_confusion(self):
        self.denied("https://app.example.com@evil.com/", "https://evil.com\\@app.example.com/",
                    "https://app.example.com\t.evil.com", "https://user:pass@app.example.com/",
                    "https://evil.com#@app.example.com", "ftp://app.example.com/", "file:///etc/passwd")

    def test_warnings(self):
        w = " ".join(scope.scope_warnings({
            "in_scope": [{"type": "url", "value": "https://a.example.com/v1"}],
            "out_scope": [{"type": "domain", "value": "todo lo de pagos"}]}))
        self.assertIn("/v1", w)
        self.assertIn("todo lo de pagos", w)


class PolicyTests(unittest.TestCase):
    def assertStatus(self, status, command, tool=None, **kw):
        r = build(command, tool, **kw)
        self.assertEqual(r["status"], status, f"{command} -> {r}")
        return r

    def test_audit_bypasses_blocked(self):
        for c in ("nuclei -u https://app.example.com --target=https://evil.com",
                  "nuclei -u https://app.example.com -target=https://evil.com",
                  "httpx -u https://app.example.com -u evil.com/login",
                  "httpx -u https://app.example.com,https://evil.com",
                  "nmap 10.0.0.0/8", "nmap 10.0.0.1 10.0.1.1",
                  "subfinder -d example.com,evil.com",
                  "sqlmap -u https://admin.example.com/?id=1 --batch"):
            self.assertStatus("blocked", c)

    def test_unknown_or_dangerous_options_never_run(self):
        for c in ("nmap 10.0.0.1 10.0.1-9.1-254", "nmap 10.0.0.1 -iL /tmp/l", "nmap 10.0.0.1 -iL=/tmp/l",
                  "nuclei -l /tmp/h -u https://app.example.com", "nmap 10.0.0.1 -oN /home/x/.bashrc",
                  "sqlmap -u https://app.example.com/?id=1 --os-shell", "sqlmap -u https://app.example.com/?id=1 --dump-all",
                  "sqlmap -u https://app.example.com/?id=1 --risk 3", "nmap 10.0.0.1 --script /tmp/x.nse",
                  "nmap 10.0.0.1 --script=vuln", "nmap 10.0.0.1 --script http-title", "nmap -T5 10.0.0.1",
                  "ffuf -u https://app.example.com/FUZZ -replay-proxy=http://evil.com:80 -w {w}",
                  "ffuf -u https://app.example.com/FUZZ -w /etc/passwd", "ffuf -u https://app.example.com/FUZZ -w {s}/../../etc/passwd",
                  "ffuf -u https://FUZZ.example.com/ -w {w}", "ffuf -u https://app.example.com/ -w {w} -H 'Host: FUZZ.evil.com'",
                  "ffuf -u https://app.example.com/FUZZ -w {w}:FUZZ -input-cmd id",
                  "nuclei -u https://app.example.com -code", "nuclei -u https://app.example.com -t /tmp/x.yaml",
                  "nuclei -u https://app.example.com -t ../x.yaml", "nuclei -u https://app.example.com -itags dos",
                  "katana -u https://app.example.com -ns", "httpx -u https://app.example.com -o /tmp/x",
                  "httpx -u https://app.example.com -H /etc/passwd", "httpx -u", "httpx", "curl https://app.example.com",
                  "amass enum -d example.com -active", "gobuster dns -d example.com -w {w}",
                  "dalfox url https://app.example.com -b https://evil.com", "nmap"):
            c = c.replace("{w}", self.wordlist()).replace("{s}", tools.seclists_dir())
            r = build(c)
            self.assertIn(r["status"], ("blocked", "manual"), c)
            self.assertTrue(r["reason"], c)

    def wordlist(self):
        return tools.seclists_dir() + "/Discovery/Web-Content/common.txt"

    def test_equals_and_double_dash_forms(self):
        a = self.assertStatus("ok", "httpx -u https://app.example.com -title")["argv"]
        b = self.assertStatus("ok", "httpx --target=https://app.example.com --title")["argv"]
        self.assertEqual(a[1:3], ["-u", "https://app.example.com"])
        self.assertEqual(b[1:3], ["-u", "https://app.example.com"])

    def test_header_with_semicolon_is_fine(self):
        r = self.assertStatus("ok", "httpx -u https://app.example.com -H 'Cookie: a=1; b=2'")
        self.assertIn("Cookie: a=1; b=2", r["argv"])

    def test_identity_is_always_added_and_wins(self):
        r = self.assertStatus("ok", "httpx -u https://app.example.com -H 'X-Prog: otro' -H 'User-Agent: x'", identity=IDENTITY)
        self.assertIn("X-Prog: ana", r["argv"])
        self.assertIn("User-Agent: Secur0-ana-BugBountyAI", r["argv"])
        self.assertNotIn("X-Prog: otro", r["argv"])
        self.assertNotIn("User-Agent: x", r["argv"])

    def test_missing_identity_asks_for_it(self):
        need = {"user_agent": "", "headers": [], "missing": [{"key": "username", "label": "Usuario"}]}
        r = self.assertStatus("needs_input", "httpx -u https://app.example.com", identity=need)
        self.assertEqual(r["needs"][0]["key"], "username")
        # Passive sources never touch the target; out-of-scope is still blocked first.
        self.assertStatus("ok", "subfinder -d example.com", identity=need)
        self.assertStatus("blocked", "httpx -u https://evil.com", identity=need)

    def test_tools_that_cannot_send_identity_are_manual(self):
        r = self.assertStatus("ok", "nmap -sV 10.0.0.1", identity=IDENTITY)
        self.assertNotIn("-sV", r["argv"])
        self.assertTrue(r["note"])
        self.assertStatus("manual", "dalfox url https://app.example.com", identity=IDENTITY)
        r = self.assertStatus("ok", "dalfox url 'https://app.example.com/s?q=1&id=2'", identity=IDENTITY)
        self.assertEqual([a for i, a in enumerate(r["argv"]) if r["argv"][i - 1] == "-p"], ["q", "id"])
        self.assertStatus("ok", "nmap -p 80 10.0.0.1", identity=IDENTITY)
        self.assertStatus("manual", "wafw00f https://app.example.com", identity=IDENTITY)
        self.assertStatus("ok", "wafw00f https://app.example.com")

    def test_rate_limit_is_enforced(self):
        def value(argv, flag):
            return argv[argv.index(flag) + 1]
        r = self.assertStatus("ok", "httpx -u https://app.example.com -rl 500")
        self.assertEqual(value(r["argv"], "-rl"), "10")
        self.assertEqual(r["argv"].count("-rl"), 1)
        r = self.assertStatus("ok", "httpx -u https://app.example.com -rate-limit 3")
        self.assertEqual(value(r["argv"], "-rl"), "3")
        r = build("nuclei -u https://app.example.com -rl 90", project={**PROJECT, "rate_limit": 2})
        if r["status"] == "ok":
            self.assertEqual(value(r["argv"], "-rl"), "2")

    def test_redirects_disabled(self):
        r = self.assertStatus("ok", "httpx -u https://app.example.com -follow-redirects")
        self.assertNotIn("-follow-redirects", r["argv"])
        r = self.assertStatus("ok", "ffuf -r -u https://app.example.com/FUZZ -w " + self.wordlist())
        self.assertNotIn("-r", r["argv"])
        r = self.assertStatus("ok", "katana -u https://app.example.com -fs rdn")
        self.assertEqual(r["argv"][r["argv"].index("-fs") + 1], "fqdn")
        self.assertIn("-dr", r["argv"])

    def test_nmap_adds_exclusions(self):
        r = self.assertStatus("ok", "nmap 10.0.0.0/24")
        self.assertEqual(r["argv"][r["argv"].index("--exclude") + 1], "10.0.0.5")
        self.assertStatus("manual", "httpx -u 10.0.0.0/24")

    def test_nmap_ports_on_url_scope(self):
        self.assertStatus("blocked", "nmap web.example.net")
        self.assertStatus("blocked", "nmap -p 1-1000 web.example.net")
        self.assertStatus("ok", "nmap -p443 web.example.net")
        self.assertStatus("blocked", "nmap -p 443 api.example.org")  # only /v1 is authorized

    def test_path_walkers_need_whole_host(self):
        w = self.wordlist()
        self.assertStatus("manual", f"ffuf -u https://api.example.org/v1/FUZZ -w {w}")
        self.assertStatus("manual", f"ffuf -u https://www.example.com/FUZZ -w {w}")
        self.assertStatus("manual", "nikto -h https://api.example.org/v1")
        # dalfox also tests the forms it finds, wherever they point on that site.
        self.assertStatus("manual", "dalfox url https://api.example.org/v1/s?q=1")
        self.assertStatus("ok", "httpx -u https://api.example.org/v1")
        r = self.assertStatus("ok", "katana -u https://www.example.com/")
        self.assertIn("-cos", r["argv"])
        r = self.assertStatus("ok", "katana -u https://api.example.org/v1/")
        self.assertIn("/v1", r["argv"][r["argv"].index("-cs") + 1])

    def test_nikto_never_runs_dos_tests(self):
        r = self.assertStatus("ok", "nikto -h https://app.example.com -Tuning 1234567890")
        self.assertNotIn("6", r["argv"][r["argv"].index("-Tuning") + 1])
        r = self.assertStatus("ok", "nikto -h https://app.example.com")
        self.assertNotIn("6", r["argv"][r["argv"].index("-Tuning") + 1])

    def test_nikto_never_uploads_files(self):
        argv = self.assertStatus("ok", "nikto -h https://app.example.com", identity=IDENTITY)["argv"]
        plugins = argv[argv.index("-Plugins") + 1]
        self.assertIn("-put_del_test", plugins)
        self.assertIn("-shellshock", plugins)

    def test_tools_without_limits_are_manual(self):
        for c in ("testssl.sh https://app.example.com", "linkfinder -i https://app.example.com -o cli",
                  "secretfinder -i https://app.example.com -o cli"):
            self.assertStatus("manual", c)
        self.assertStatus("blocked", "testssl.sh https://evil.com")

    def test_binary_must_match_tool(self):
        self.assertStatus("blocked", "bash -c id", tool="nmap")
        self.assertStatus("blocked", "/tmp/nmap 10.0.0.1", tool="nmap")

    def test_every_registry_tool_has_a_policy_and_valid_template(self):
        for name, meta in tools.TOOLS.items():
            cmd = tools.render(name, "app.example.com")
            r = policy.build(name, shlex.split(cmd), PROJECT, NONE)
            self.assertIn(r["status"], ("ok", "manual"), f"{name}: {r}")
            if name not in policy.ALWAYS_MANUAL and not name.startswith("nuclei"):
                self.assertEqual(r["status"], "ok", f"{name}: {r}")


if __name__ == "__main__":
    unittest.main()
