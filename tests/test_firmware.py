"""Tests for the firmware modules that need no SDK: the DNS decisions, the
DNS protocol code and the HTTP response head of the list download.

Run with `make test`, which builds the C programs in build/ first (with
AddressSanitizer and UndefinedBehaviorSanitizer).
"""

import os
import subprocess
import tempfile
import unittest

import reference

BUILD = os.path.join(reference.ROOT, "build")


def run(*args):
    return subprocess.run(list(args), capture_output=True,
                          check=True).stdout.decode()


class CTests(unittest.TestCase):
    def test_dns_protocol(self):
        # The ESP32 project's tests, unchanged.
        self.assertIn("ok", run(os.path.join(BUILD, "test_dns_protocol")))

    def test_dns_tcp(self):
        self.assertIn("ok", run(os.path.join(BUILD, "test_dns_tcp")))

    def test_http_response(self):
        self.assertIn("ok", run(os.path.join(BUILD, "test_http_response")))

    def test_engine(self):
        domains = [b"ads.example.com", b"tracker.test"] + [
            b"f%d.filler.test" % i for i in range(1000)]
        image, _ = reference.build_copy(domains)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.img")
            with open(path, "wb") as f:
                f.write(image)
            self.assertIn("ok", run(os.path.join(BUILD, "test_engine"), path))


if __name__ == "__main__":
    unittest.main()
