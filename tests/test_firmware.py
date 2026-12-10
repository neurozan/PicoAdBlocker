"""Tests for the firmware modules that need no SDK: the DNS decisions, the
DNS protocol code, the HTTP request parser, the pages and the web routes.

Run with `make test`, which builds the C programs in build/ first (with
AddressSanitizer and UndefinedBehaviorSanitizer).
"""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import build_list  # noqa: E402

BUILD = os.path.join(ROOT, "build")
FW_CHECK = os.path.join(BUILD, "fw_check")


def run(*args, data=None):
    return subprocess.run(list(args), input=data, capture_output=True,
                          check=True).stdout.decode()


def http(request: bytes):
    return run(FW_CHECK, "http", data=request).rstrip("\n").split(" ", 4)


def page(ssid: str):
    r = subprocess.run([FW_CHECK, "page", ssid], capture_output=True)
    return r.stdout.decode() if r.returncode == 0 else None


def web(*requests: bytes):
    """Runs the requests in order through web.c; returns the responses."""
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for i, req in enumerate(requests):
            path = os.path.join(d, f"{i}.req")
            with open(path, "wb") as f:
                f.write(req)
            paths.append(path)
        out = run(FW_CHECK, "web", *paths)
    return out.split("\n=====\n")[:len(requests)]


def post(path: str, body: str = "", origin: str = "http://192.168.1.50"):
    head = f"POST {path} HTTP/1.1\r\nHost: x\r\n"
    if origin:
        head += f"Origin: {origin}\r\n"
    head += f"Content-Length: {len(body)}\r\n\r\n"
    return (head + body).encode()


def get(path: str):
    return f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode()


class CTests(unittest.TestCase):
    def test_dns_protocol(self):
        # The ESP32 project's tests, unchanged.
        self.assertIn("ok", run(os.path.join(BUILD, "test_dns_protocol")))

    def test_engine(self):
        domains = ["ads.example.com", "tracker.test"] + [
            f"f{i}.filler.test" for i in range(1000)]
        text = ("\n".join(domains) + "\n").encode()
        image, _, _, _ = build_list.build(text, "pro", 0)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.img")
            with open(path, "wb") as f:
                f.write(image)
            self.assertIn("ok", run(os.path.join(BUILD, "test_engine"), path))


class HttpTests(unittest.TestCase):
    def test_requests(self):
        cases = [
            (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", ["ok", "get", "/", "-", ""]),
            (b"GET /rules?a=1 HTTP/1.0\n\n",
             ["ok", "get", "/rules?a=1", "-", ""]),
            (b"GET / HTTP/1.1\r\nHost: x\r\n", ["incomplete"]),
            (b"", ["incomplete"]),
            (b"DELETE /x HTTP/1.1\r\n\r\n", ["method"]),
            (b"GET / HTTP/2.0\r\n\r\n", ["bad"]),
            (b"GET / HTTP/1.2\r\n\r\n", ["bad"]),
            (b"GET /\r\n\r\n", ["bad"]),
            (b"GET  / HTTP/1.1\r\n\r\n", ["bad"]),
            (b"GET x HTTP/1.1\r\n\r\n", ["bad"]),
            (b"GET /\x01 HTTP/1.1\r\n\r\n", ["bad"]),
            (b" / HTTP/1.1\r\n\r\n", ["bad"]),
            (b"GET /" + b"a" * 127 + b" HTTP/1.1\r\n\r\n", ["bad"]),
            (b"GET /" + b"a" * 126 + b" HTTP/1.1\r\n\r\n",
             ["ok", "get", "/" + "a" * 126, "-", ""]),
            # POST: the body must be all there.
            (b"POST /on HTTP/1.1\r\nContent-Length: 4\r\n\r\nab",
             ["incomplete"]),
            (b"POST /on HTTP/1.1\r\ncontent-length:  4 \r\n\r\nabcdEXTRA",
             ["ok", "post", "/on", "-", "abcd"]),
            (b"POST /on HTTP/1.1\r\nContent-Length: x\r\n\r\n", ["bad"]),
            (b"POST /on HTTP/1.1\r\nContent-Length: 99999\r\n\r\n", ["bad"]),
            (b"POST /on HTTP/1.1\r\nOrigin: http://192.168.1.50\r\n\r\n",
             ["ok", "post", "/on", "http://192.168.1.50", ""]),
            (b"POST /on HTTP/1.1\r\nOrigin: " + b"x" * 64 + b"\r\n\r\n",
             ["bad"]),
        ]
        for request, expected in cases:
            with self.subTest(request=request[:50]):
                got = http(request)
                self.assertEqual(got[:len(expected)], expected)


class PageTests(unittest.TestCase):
    def test_status_page_shows_the_values(self):
        html = page("Casa")
        for text in ("PicoAdBlocker", ">Casa<", "-61 dBm", "192.168.1.50",
                     "1d 1h 1m", "firmware test", "ACTIVE",
                     "234808 domains", "512 / 512", "246 (12.3%)",
                     "Pause 5 min", "width:100%;"):
            self.assertIn(text, html)

    def test_ssid_is_escaped(self):
        html = page("<script>'&\"")
        self.assertIn("&lt;script&gt;&#39;&amp;&quot;", html)
        self.assertNotIn("<script>", html)

    def test_worst_case_ssid_fits(self):
        self.assertIsNotNone(page("&" * 32))


class WebTests(unittest.TestCase):
    def test_pages(self):
        status, rules, missing = web(get("/"), get("/rules"), get("/nope"))
        self.assertTrue(status.startswith("HTTP/1.1 200 OK\r\n"))
        body = status.split("\r\n\r\n", 1)[1]
        length = int(status.split("Content-Length: ")[1].split("\r\n")[0])
        self.assertEqual(len(body.encode()), length)
        self.assertIn("Local rules", rules)
        self.assertIn("None yet", rules)
        self.assertTrue(missing.startswith("HTTP/1.1 404"))

    def test_rules_round_trip(self):
        responses = web(
            post("/rules", "domain=Example.COM&rule=deny"),
            post("/rules", "domain=ok.example.org&rule=allow"),
            get("/rules"),
            post("/rules", "domain=example.com&rule=remove"),
            get("/rules"))
        self.assertTrue(responses[0].startswith("HTTP/1.1 303"))
        self.assertIn("Location: /rules\r\n", responses[0])
        self.assertIn("<li>example.com <form", responses[2])
        self.assertIn("<li>ok.example.org <form", responses[2])
        self.assertNotIn("<li>example.com <form", responses[4])
        self.assertIn("<li>ok.example.org <form", responses[4])

    def test_bad_forms(self):
        for body in ("domain=https%3A%2F%2Fx.com&rule=deny",
                     "domain=x.com&rule=drop", "domain=com&rule=deny",
                     "rule=deny&domain=x.com", "domain=&rule=deny", ""):
            with self.subTest(body=body):
                (r,) = web(post("/rules", body))
                self.assertTrue(r.startswith("HTTP/1.1 400"), r[:40])

    def test_origin_must_be_this_page(self):
        ok, no_origin, foreign = web(
            post("/off"), post("/on", origin=None),
            post("/off", origin="http://evil.example"))
        self.assertTrue(ok.startswith("HTTP/1.1 303"))
        self.assertTrue(no_origin.startswith("HTTP/1.1 303"))
        self.assertTrue(foreign.startswith("HTTP/1.1 403"))
        self.assertIn("http://192.168.1.50/", foreign)

    def test_protection_buttons(self):
        off, page_off, paused, page_paused, bad = web(
            post("/off"), get("/"), post("/off?minutes=30"), get("/"),
            post("/off?minutes=2000"))
        self.assertTrue(off.startswith("HTTP/1.1 303"))
        self.assertIn("BYPASS", page_off)
        self.assertIn("Enable protection", page_off)
        self.assertTrue(paused.startswith("HTTP/1.1 303"))
        self.assertIn("PAUSED (30m left)", page_paused)
        self.assertTrue(bad.startswith("HTTP/1.1 400"))

    def test_other_errors(self):
        too_big, bad, method = web(
            b"GET / HTTP/1.1\r\n", b"GET x HTTP/1.1\r\n\r\n",
            b"PUT / HTTP/1.1\r\n\r\n")
        self.assertTrue(too_big.startswith("HTTP/1.1 431"))
        self.assertTrue(bad.startswith("HTTP/1.1 400"))
        self.assertTrue(method.startswith("HTTP/1.1 405"))


if __name__ == "__main__":
    unittest.main()
