"""DNS over TLS end to end: the firmware's DNS code on the PC (tests/pc/
board.c) between clients, a router and a resolver played here.

Needs build/board and build/certs, which `make test` builds when it finds
mbedTLS (PICO_MBEDTLS_PATH); skipped without them.
"""

import os
import random
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest

import reference

BOARD = os.environ.get("BOARD", os.path.join(reference.ROOT, "build", "board"))
CERTS = os.environ.get("CERTS", os.path.join(reference.ROOT, "build", "certs"))
A, CNAME, OPT = 1, 5, 41
SERVFAIL, NXDOMAIN = 2, 3
RESOLVER, ROUTER = bytes([1, 2, 3, 4]), bytes([5, 6, 7, 8])


def wire(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")
                    if p) + b"\0"


def query(name, ident=None, opt=b"", flags=0x0100):
    ident = random.randrange(65536) if ident is None else ident
    return (struct.pack(">6H", ident, flags, 1, 0, 0, 1 if opt else 0) +
            wire(name) + struct.pack(">2H", A, 1) + opt)


def edns(size, do=False, data=b""):
    return b"\0" + struct.pack(">HHBBHH", OPT, size, 0, 0,
                               0x8000 if do else 0, len(data)) + data


def name_of(msg):
    parts, at = [], 12
    while msg[at]:
        parts.append(msg[at + 1:at + 1 + msg[at]].decode())
        at += 1 + msg[at]
    return ".".join(parts), at + 5


def answer(q, address):
    """What the name asks for: a CNAME, big-<bytes>, or one A."""
    name, end = name_of(q)
    rr = b""
    count = 1
    if name == "alias.example":
        target = wire("x.ads.example.com")
        rr = struct.pack(">HHHIH", 0xC00C, CNAME, 1, 60, len(target)) + target
    elif name == "broken.example":
        rr = struct.pack(">HHHIH", 0xC00C, A, 1, 60, 400) + address
    elif name.startswith("big-"):
        rr = struct.pack(">HHHIH", 0xC00C, A, 1, 60, 4) + address
        count = int(name[4:].split(".")[0]) // len(rr)
        rr *= count
    else:
        rr = struct.pack(">HHHIH", 0xC00C, A, 1, 60, 4) + address
    return q[:2] + struct.pack(">5H", 0x8180, 1, count, 0, 0) + q[12:end] + rr


def read_exactly(conn, n):
    out = b""
    while len(out) < n:
        piece = conn.recv(n - len(out))
        if not piece:
            raise EOFError
        out += piece
    return out


def listen(port=0):
    s = socket.create_server(("127.0.0.1", port), backlog=16)
    return s, s.getsockname()[1]


class Resolver:
    """A DNS over TLS server that can misbehave."""

    def __init__(self, cert="good", port=0):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        path = os.path.join(CERTS, cert)
        self.context.load_cert_chain(path + ".pem", path + ".key")
        self.close_after = None   # queries per connection, then it closes
        self.stalls = False       # accepts, and never shakes hands
        self.silent = False       # reads queries, answers none
        self.garbage = None       # bytes sent instead of the first reply
        self.queries, self.resumed, self.connections = [], [], 0
        self.conns = []
        self.sock, self.port = listen(port)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            self.conns.append(conn)
            threading.Thread(target=self.serve, args=(conn,),
                             daemon=True).start()

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.drop()

    def drop(self):
        for c in self.conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            c.close()
        self.conns = []

    def serve(self, raw):
        if self.stalls:
            return
        try:
            conn = self.context.wrap_socket(raw, server_side=True)
            self.conns.append(conn)
            self.resumed.append(conn.session_reused)
            held = []
            n = 0
            while True:
                size, = struct.unpack(">H", read_exactly(conn, 2))
                q = read_exactly(conn, size)
                self.queries.append(q)
                n += 1
                if self.silent or name_of(q)[0].startswith("silent."):
                    continue
                if self.garbage:
                    conn.sendall(self.garbage)
                    self.garbage = None
                    continue
                r = answer(q, RESOLVER)
                r = struct.pack(">H", len(r)) + r
                if name_of(q)[0].startswith("late."):
                    held.append(r)  # answered after the next one
                    continue
                r = r + b"".join(held)
                held = []
                cut = random.randrange(len(r))  # messages split anywhere
                conn.sendall(r[:cut])
                conn.sendall(r[cut:])
                if self.close_after and n >= self.close_after:
                    conn.unwrap()
                    conn.close()
                    return
        except (EOFError, OSError):
            raw.close()


class Router:
    def __init__(self):
        self.names = []
        self.tcp, self.port = listen()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.port))
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def serve_udp(self):
        while True:
            q, who = self.udp.recvfrom(5000)
            self.names.append(name_of(q)[0])
            self.udp.sendto(answer(q, ROUTER), who)

    def serve_tcp(self):
        while True:
            conn, _ = self.tcp.accept()
            q = read_exactly(conn, struct.unpack(">H", read_exactly(conn, 2))[0])
            self.names.append(name_of(q)[0])
            r = answer(q, ROUTER)
            conn.sendall(struct.pack(">H", len(r)) + r)


@unittest.skipUnless(os.path.exists(BOARD), "no build/board (mbedTLS)")
class DotTests(unittest.TestCase):
    def setUp(self):
        self.router = Router()
        self.first, self.second = Resolver(), Resolver()

    def start(self):
        image, _ = reference.build_copy(
            [b"ads.example.com"] + [b"f%d.filler.test" % i
                                    for i in range(1000)])
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        path = os.path.join(self.dir.name, "l.img")
        with open(path, "wb") as f:
            f.write(image)
        s, self.port = listen()  # a port free for both UDP and TCP
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.bind(("127.0.0.1", self.port))
        s.close()
        self.board = subprocess.Popen(
            [BOARD, path, str(self.port), str(self.router.port),
             str(self.first.port), str(self.second.port)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop)
        self.assertIn("listening", self.board.stdout.readline())

    def stop(self):
        code = self.board.poll()
        self.board.stdin.close()
        self.board.wait(10)
        self.board.stdout.close()
        self.assertIsNone(code, "the board stopped")
        for r in (self.first, self.second):
            try:
                r.close()
            except OSError:
                pass

    def stats(self):
        self.board.stdin.write("stats\n")
        self.board.stdin.flush()
        while True:
            line = self.board.stdout.readline()
            if line.startswith("queries="):
                return {k: int(v) for k, v in
                        (p.split("=") for p in line.split())}

    def ask(self, name, opt=b"", timeout=4):
        """(rcode, reply) over UDP."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect(("127.0.0.1", self.port))
            q = query(name, opt=opt)
            s.send(q)
            r = s.recv(5000)
        self.assertEqual(r[:2], q[:2])
        self.assertEqual(name_of(r)[0], name)
        return r[3] & 15, r

    def ask_tcp(self, *names):
        with socket.create_connection(("127.0.0.1", self.port), 6) as s:
            for n in names:
                q = query(n)
                s.sendall(struct.pack(">H", len(q)) + q)
            return [read_exactly(s, struct.unpack(">H", read_exactly(s, 2))[0])
                    for _ in names]

    def good(self, name, address=RESOLVER):
        code, r = self.ask(name)
        self.assertEqual((code, r[-4:]), (0, address), name)

    def test_where_names_go(self):
        self.start()
        self.good("www.example.com")
        self.assertEqual(self.ask("ads.example.com")[0], NXDOMAIN)
        self.assertEqual(self.ask("alias.example")[0], NXDOMAIN)
        local = ["nas", "nas.lan", "lan", "7.1.168.192.in-addr.arpa",
                 "1.31.172.in-addr.arpa"]
        for n in local:
            self.good(n, ROUTER)
        for n in ["plan.example", "1.32.172.in-addr.arpa",
                  "8.8.8.8.in-addr.arpa"]:
            self.good(n)
        self.assertEqual([r[-4:] for r in self.ask_tcp(
            "a.example", "b.lan", "c.example")], [RESOLVER, ROUTER, RESOLVER])
        self.assertEqual(self.router.names, local + ["b.lan"])
        asked = [name_of(q)[0] for q in self.first.queries]
        self.assertEqual(asked, ["www.example.com", "alias.example",
                                 "plan.example", "1.32.172.in-addr.arpa",
                                 "8.8.8.8.in-addr.arpa", "a.example",
                                 "c.example"])
        self.assertEqual(self.first.connections, 1)
        s = self.stats()
        self.assertEqual((s["queries"], s["blocked"], s["errors"],
                          s["timeouts"], s["rejected"]), (14, 2, 0, 0, 0))

    def test_what_the_resolver_sees(self):
        self.start()
        cookie = struct.pack(">HH", 10, 8) + b"clientid"
        self.assertEqual(self.ask("a.example", edns(1232, True, cookie))[0], 0)
        q = self.first.queries[0]
        end = name_of(q)[1]
        self.assertEqual(q[end:], edns(1232, True))
        self.assertEqual(q[2:12], struct.pack(">5H", 0x0100, 1, 0, 0, 1))
        self.assertEqual(self.ask("b.example")[0], 0)
        q = self.first.queries[1]
        self.assertEqual(len(q), name_of(q)[1])

    def test_large_replies(self):
        self.start()
        for size, opt, whole in [(400, b"", True), (600, b"", False),
                                 (1100, edns(1232), True),
                                 (1300, edns(4096), False),
                                 (4000, edns(1232), False),
                                 (9000, b"", False), (60000, b"", False)]:
            name = "big-%d.example" % size
            code, r = self.ask(name, opt)
            self.assertEqual((code, bool(r[2] & 2)), (0, not whole), size)
            self.assertLessEqual(len(r), 1232)
            r = self.ask_tcp(name)[0]
            self.assertEqual(r[12:], answer(query(name), RESOLVER)[12:])
        self.assertEqual(self.first.connections, 1)

    def many(self, names, prefix=""):
        """Asks for all at once, over UDP. Returns the bad replies."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(4)
        s.connect(("127.0.0.1", self.port))
        want = {}
        for i, n in enumerate(names):
            want[i] = n
            s.send(query(prefix + n, ident=i))
        bad = []
        try:
            while want:
                r = s.recv(5000)
                n = want.pop(struct.unpack(">H", r[:2])[0])
                if (name_of(r)[0], r[3] & 15, r[-4:]) != (prefix + n, 0,
                                                          RESOLVER):
                    bad.append((n, r[3] & 15))
        except socket.timeout:
            bad += [(n, None) for n in want.values()]
        s.close()
        return bad

    def test_nothing_lost_when_the_resolver_closes(self):
        self.first.close_after = 7
        self.start()
        for turn in range(20):
            self.assertEqual(
                self.many(["n%d-%d.example" % (turn, i) for i in range(50)]),
                [])
        self.assertGreater(self.first.connections, 20)
        self.assertEqual(self.second.connections, 0)
        self.assertFalse(self.first.resumed[0])
        self.assertTrue(all(self.first.resumed[1:]))
        self.assertEqual(self.stats()["errors"], 0)

    def test_replies_out_of_order(self):
        self.start()
        got = []
        t = threading.Thread(target=lambda: got.append(
            self.ask("late.example")))
        t.start()
        time.sleep(0.3)
        self.good("next.example")
        t.join()
        self.assertEqual(got[0][0], 0)

    def test_idle_close(self):
        self.start()
        for i in range(4):
            self.good("a%d.example" % i)
            self.first.drop()
            time.sleep(0.1)
            self.assertEqual(self.stats()["connected"], 0)
        # No query waited, so nothing reconnected by itself.
        self.assertEqual(self.first.connections, 4)

    def second_takes_over(self):
        self.start()
        self.good("a.example")
        self.assertEqual(self.first.queries, [])
        self.assertEqual(len(self.second.queries), 1)
        s = self.stats()
        self.assertEqual((s["failures"], s["handshakes"], s["errors"]),
                         (1, 1, 0))

    def test_first_address_refuses(self):
        self.first.close()
        self.second_takes_over()

    def test_certificate_for_another_name(self):
        self.first = Resolver("wrong-name")
        self.second_takes_over()

    def test_certificate_from_an_unknown_ca(self):
        self.first = Resolver("wrong-ca")
        self.second_takes_over()

    def test_no_resolver(self):
        self.first.close()
        self.second.close()
        self.start()
        began = time.monotonic()
        self.assertEqual(self.ask("a.example")[0], SERVFAIL)
        self.assertEqual(self.ask("b.example")[0], SERVFAIL)
        r = self.ask_tcp("c.example")[0]
        self.assertEqual(r[3] & 15, SERVFAIL)
        self.assertLess(time.monotonic() - began, 1)
        self.assertEqual(self.router.names, [])  # never in the clear
        self.good("nas.lan", ROUTER)
        self.assertEqual(self.ask("ads.example.com")[0], NXDOMAIN)

    def test_comes_back(self):
        self.first.silent = self.second.silent = True
        self.start()
        self.assertEqual(self.ask("a.example")[0], SERVFAIL)
        self.assertEqual(self.ask("b.example")[0], SERVFAIL)
        self.first.silent = self.second.silent = False
        time.sleep(5.2)
        self.good("c.example")

    def test_a_silent_connection_is_replaced(self):
        self.start()
        self.good("a.example")
        self.first.silent = True
        self.assertEqual(self.ask("b.example")[0], SERVFAIL)
        self.first.silent = False
        self.good("c.example")
        self.assertEqual(self.first.connections, 2)

    def test_one_slow_name_costs_only_itself(self):
        self.start()
        got = []
        t = threading.Thread(target=lambda: got.append(
            self.ask("silent.example")))
        t.start()
        while t.is_alive():
            self.good("a%d.example" % random.randrange(1000))
            time.sleep(0.05)
        self.assertEqual(got[0][0], SERVFAIL)
        self.assertEqual(self.first.connections, 1)

    def test_a_handshake_holds_nothing_up(self):
        self.first.stalls = True
        self.start()
        got = []
        t = threading.Thread(target=lambda: got.append(
            self.ask("a.example")))
        t.start()
        time.sleep(0.2)
        began = time.monotonic()
        for i in range(50):
            self.assertEqual(self.ask("ads.example.com")[0], NXDOMAIN)
            self.good("nas.lan", ROUTER)
        self.assertLess(time.monotonic() - began, 2)
        t.join()
        self.assertEqual(got[0][0], SERVFAIL)
        self.first.drop()
        self.good("b.example")
        self.assertEqual(len(self.second.queries), 1)

    def test_a_stalled_handshake_is_given_up(self):
        self.first.stalls = True
        self.start()
        self.assertEqual(self.ask("a.example")[0], SERVFAIL)
        time.sleep(8)  # of the 10 s it may take
        self.good("b.example")
        self.assertEqual(len(self.second.queries), 1)

    def test_the_pause_ends(self):
        ports = self.first.port, self.second.port
        self.first.close()
        self.second.close()
        self.start()
        self.assertEqual(self.ask("a.example")[0], SERVFAIL)
        self.first = Resolver(port=ports[0])
        self.second = Resolver(port=ports[1])
        self.assertEqual(self.ask("b.example")[0], SERVFAIL)
        time.sleep(5.2)
        self.good("c.example")
        self.assertEqual(len(self.first.queries), 1)

    def test_tcp_client(self):
        self.start()
        # The connection ends with its query unanswered: asked again.
        self.good("a.example")
        self.first.silent = True
        got = []
        t = threading.Thread(target=lambda: got.append(
            self.ask_tcp("b.example")[0]))
        t.start()
        time.sleep(0.5)
        self.first.silent = False
        self.first.drop()
        t.join()
        self.assertEqual((got[0][3] & 15, got[0][-4:]), (0, RESOLVER))
        # A name nobody answers fails alone; the next one is answered.
        replies = self.ask_tcp("silent.example", "c.example")
        self.assertEqual([r[3] & 15 for r in replies], [SERVFAIL, 0])

    def test_a_malformed_reply(self):
        self.start()
        self.assertEqual(self.ask("broken.example")[0], SERVFAIL)
        r = self.ask_tcp("broken.example")[0]
        self.assertEqual(r[3] & 15, SERVFAIL)
        self.good("a.example")
        self.assertEqual(self.first.connections, 1)

    def test_garbage(self):
        self.start()
        self.good("a.example")
        for garbage in [b"\0\0", b"\0\5hello", b"\0\x0c" + b"\xff" * 12,
                        b"\xff\xff" + b"\x55" * 65535]:
            self.first.garbage = garbage
            self.ask("b.example")
            self.good("c.example")


if __name__ == "__main__":
    unittest.main()
