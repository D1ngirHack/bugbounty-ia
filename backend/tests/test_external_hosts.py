"""Hosts the person allows for one browser session: what is stored and what it lets through."""
import unittest

from app import scope


class ExternalKeyTests(unittest.TestCase):
    def test_host_url_and_port_forms(self):
        for given, key in [("cdn.example.com", "cdn.example.com"),
                           ("CDN.Example.com.", "cdn.example.com"),
                           ("cdn.example.com:443", "cdn.example.com:443"),
                           ("https://cdn.example.com/a?b=1", "cdn.example.com"),
                           ("https://cdn.example.com:8443/", "cdn.example.com:8443"),
                           ("//user@cdn.example.com:81", "cdn.example.com:81"),
                           ("[::1]:8080", "[::1]:8080"),
                           ("127.0.0.2:9000", "127.0.0.2:9000")]:
            with self.subTest(given=given):
                self.assertEqual(scope.external_key(given), key)

    def test_invalid_values_give_nothing(self):
        for given in ("", "   ", "https://", "cdn.example.com:99999", "a b.com", "cdn.example.com:x"):
            with self.subTest(given=given):
                self.assertEqual(scope.external_key(given), "")


class ExternalMatchTests(unittest.TestCase):
    def test_explicit_default_port_matches_url_without_port(self):
        self.assertTrue(scope.external_match("https://cdn.example.com/logo.png", ["cdn.example.com:443"]))
        self.assertTrue(scope.external_match("http://cdn.example.com/logo.png", ["cdn.example.com:80"]))

    def test_port_is_respected(self):
        allowed = ["127.0.0.2:9000"]
        self.assertTrue(scope.external_match("http://127.0.0.2:9000/a", allowed))
        self.assertFalse(scope.external_match("http://127.0.0.2:9001/a", allowed))
        self.assertFalse(scope.external_match("https://cdn.example.com:8443/", ["cdn.example.com:443"]))

    def test_bare_host_allows_any_port(self):
        self.assertTrue(scope.external_match("https://cdn.example.com:8443/", ["cdn.example.com"]))

    def test_other_hosts_and_lookalikes_do_not_match(self):
        allowed = ["cdn.example.com"]
        for url in ("https://evil.com/", "https://cdn.example.com.evil.com/", "https://xcdn.example.com/",
                    "https://cdn.example.com@evil.com/"):
            with self.subTest(url=url):
                self.assertFalse(scope.external_match(url, allowed))

    def test_ipv6(self):
        self.assertTrue(scope.external_match("http://[::1]:8080/", ["[::1]:8080"]))
        self.assertFalse(scope.external_match("http://[::1]:8081/", ["[::1]:8080"]))


if __name__ == "__main__":
    unittest.main()
