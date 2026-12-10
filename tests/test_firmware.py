"""Tests for the firmware modules that need no SDK: the HTTP request line
and the status page.

Run with `make test`, which builds build/fw_check first.
"""

import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FW_CHECK = os.path.join(ROOT, "build", "fw_check")


def http(request: bytes):
    out = subprocess.run([FW_CHECK, "http"], input=request,
                         capture_output=True, check=True).stdout.decode()
    return tuple(out.rstrip("\n").split(" ", 1))


def page(ssid: str):
    r = subprocess.run([FW_CHECK, "page", ssid], capture_output=True)
    return r.stdout.decode() if r.returncode == 0 else None


class HttpTests(unittest.TestCase):
    def test_requests(self):
        cases = [
            (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", ("get", "/")),
            (b"GET /rules?a=1 HTTP/1.0\n\n", ("get", "/rules?a=1")),
            (b"GET / HTTP/1.1\r\nHost: x\r\n", ("incomplete", "")),
            (b"", ("incomplete", "")),
            (b"POST /off HTTP/1.1\r\n\r\n", ("method", "")),
            (b"GET / HTTP/2.0\r\n\r\n", ("bad", "")),
            (b"GET / HTTP/1.2\r\n\r\n", ("bad", "")),
            (b"GET /\r\n\r\n", ("bad", "")),
            (b"GET  / HTTP/1.1\r\n\r\n", ("bad", "")),
            (b"GET x HTTP/1.1\r\n\r\n", ("bad", "")),
            (b"GET /\x01 HTTP/1.1\r\n\r\n", ("bad", "")),
            (b" / HTTP/1.1\r\n\r\n", ("bad", "")),
            (b"GET /" + b"a" * 127 + b" HTTP/1.1\r\n\r\n", ("bad", "")),
            (b"GET /" + b"a" * 126 + b" HTTP/1.1\r\n\r\n",
             ("get", "/" + "a" * 126)),
        ]
        for request, expected in cases:
            with self.subTest(request=request[:40]):
                got = http(request)
                self.assertEqual(got[0], expected[0])
                if expected[0] == "get":
                    self.assertEqual(got[1], expected[1])


class PageTests(unittest.TestCase):
    def test_page_shows_the_values(self):
        html = page("Casa")
        for text in ("PicoAdBlocker", ">Casa<", "-61 dBm", "192.168.1.50",
                     "1d 01:01:01", "firmware test"):
            self.assertIn(text, html)

    def test_ssid_is_escaped(self):
        html = page("<script>'&\"")
        self.assertIn("&lt;script&gt;&#39;&amp;&quot;", html)
        self.assertNotIn("<script>", html)

    def test_worst_case_ssid_fits(self):
        self.assertIsNotNone(page("&" * 32))
        self.assertLess(len(page("&" * 32)), 4096)


if __name__ == "__main__":
    unittest.main()
