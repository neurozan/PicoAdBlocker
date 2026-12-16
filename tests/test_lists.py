"""Tests for the board's list code (common/), run on the PC through
build/list_check and checked against tests/reference.py.

Run with `make test`, which builds build/list_check first.
"""

import os
import random
import subprocess
import tempfile
import unittest

import reference as ref


def sample_domains(n=3000, seed=1):
    rng = random.Random(seed)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_"
    tlds = ["com", "net", "org", "de", "co.uk", "io"]
    out = set()
    while len(out) < n:
        label = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12)))
        label = label.strip("-") or "a"
        name = f"{label}.{rng.choice(tlds)}"
        if rng.random() < 0.3:
            name = f"ads{rng.randint(0, 9)}.{name}"
        out.add(name)
    return sorted(out)


def c_hashes(names):
    out = subprocess.run([ref.LIST_CHECK, "hash"],
                         input="\n".join(names) + "\n", text=True,
                         capture_output=True, check=True).stdout.split()
    return [int(h, 16) for h in out]


def summary(line):
    """'domains=3 version=2026' as a dict of ints."""
    return {k: int(v) for k, v in (f.split("=") for f in line.split())}


def blocked(image, names):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "l.img")
        with open(path, "wb") as f:
            f.write(image)
        return ref.c_blocked(path, names)


# Lines the parser must take or skip, in both C and Python.
TRICKY = (
    b"# Title: test\r\n"
    b"#   Version:   2026.1214.1130.07\r\n"
    b"# Version: 1999.0101.0000\n"         # only the first one counts
    b"\n   \n\t\n"
    b"Ads.Example.COM\r\n"                 # lowered
    b"  spaced.example.com  \n"
    b"dotted.example.com.\n"               # trailing dot
    b"under_score.example.com\n"
    b"localhost\n"                         # one label: skipped
    b"bad..example.com\n"                  # empty label
    b".lead.example.com\n"
    b"sp ace.example.com\n"
    b"ex\xc3\xa1mple.com\n"                # not ASCII
    b"0.0.0.0 hosts.style.com\n"           # a hosts line: skipped
    b"*.wild.example.com\n"
    + b"a" * 64 + b".com\n"                # label too long
    + b"b" * 63 + b".com\n"
    + (b"c" * 62 + b".") * 4 + b"com\n"    # longer than 253
    + b"d" * 300 + b"\n"                   # longer than a line may be
    + b"x." * 127 + b"com\n"               # 257 bytes: skipped whole
    + b"last.example.com"                  # no newline at the end
)


class ParseTests(unittest.TestCase):
    def test_hash_matches(self):
        names = sample_domains(500) + ["a.b", "x" * 63 + ".com"]
        want = [ref.hash_name(n.encode()) for n in names]
        self.assertEqual(c_hashes(names), want)

    def test_tricky_lines(self):
        domains, version = ref.parse_list(TRICKY)
        self.assertEqual(version, 202612141130)
        self.assertIn(b"ads.example.com", domains)
        self.assertIn(b"dotted.example.com", domains)
        self.assertIn(b"last.example.com", domains)
        self.assertNotIn(b"localhost", domains)
        self.assertEqual(len(domains), 6)
        for chunk in (1, 3, 4096):
            copy, line = ref.c_build(TRICKY, chunk)
            info = summary(line)
            self.assertEqual(info["domains"], len(domains))
            self.assertEqual(info["version"], version)
            self.assertEqual(copy, ref.build_copy(domains, version)[0])

    def test_version_forms(self):
        cases = {
            b"# Version: 2026.1214.1130": 202612141130,
            b"#Version:2026.0101.0000.99": 202601010000,
            b"# Version: 2026.1214": 0,
            b"# Version: 2026.12a4.1130": 0,
            b"# version: 2026.1214.1130": 0,
            b"# Title: Version: 2026.1214.1130": 0,
        }
        for line, want in cases.items():
            text = line + b"\n" + "\n".join(sample_domains(10)).encode()
            self.assertEqual(ref.parse_list(text)[1], want, line)
            self.assertEqual(summary(ref.c_build(text)[1])["version"],
                             want, line)


VERSION = 202612051503  # list_text()'s


def sector_of_name(name):
    return ref.sector_of(ref.hash_name(name.encode()))


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


class BuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.domains = sample_domains()
        cls.text = ref.list_text(cls.domains)
        cls.copy, cls.counts = ref.build_copy(
            ref.parse_list(cls.text)[0], VERSION)

    def test_same_copy_in_any_pieces(self):
        # The keys reach the flash in batches; the copy is the same however
        # the network cuts the list.
        for chunk in (1, 7, 1460, 100000):
            copy, line = ref.c_build(self.text, chunk)
            self.assertEqual(copy, self.copy, chunk)
            info = summary(line)
            self.assertEqual(info["domains"], len(self.domains))
            self.assertEqual(info["version"], VERSION)

    def test_sequence_number(self):
        copy, _ = ref.c_build(self.text, 1000, seq=7)
        self.assertEqual(copy, ref.build_copy(
            ref.parse_list(self.text)[0], VERSION, seq=7)[0])

    def test_repeated_names_kept(self):
        names = self.domains + self.domains[:500]
        copy, line = ref.c_build(ref.list_text(names))
        self.assertEqual(copy, ref.build_copy(
            [n.encode() for n in names], VERSION)[0])
        self.assertEqual(summary(line)["domains"], len(names))

    def test_full_sector_leaves_the_rest_out(self):
        # 820 names that all fall in sector 0.
        rng = random.Random(7)
        names = [f"n{rng.getrandbits(48):x}.test" for _ in range(600000)]
        full = [n for n, h in zip(names, c_hashes(names))
                if ref.sector_of(h) == 0][:ref.SECTOR_CAPACITY + 1]
        self.assertEqual(len(full), ref.SECTOR_CAPACITY + 1)
        copy, line = ref.c_build(ref.list_text(full))
        self.assertEqual(summary(line)["dropped"], 1)
        # The first 819 fill the sector to its last byte; the last name is
        # out.
        self.assertEqual(copy, ref.build_copy(
            [n.encode() for n in full], VERSION)[0])
        self.assertEqual(copy, ref.build_copy(
            [n.encode() for n in full[:-1]], VERSION)[0])
        self.assertFalse(blocked(copy, [full[-1]])[0])
        self.assertTrue(all(blocked(copy, full[:-1])))

    def test_room_to_grow(self):
        # The PRO list has about 240,000 names; 300,000 still leave every
        # sector short of full.
        names = [f"g{i}.example" for i in range(300000)]
        counts = [0] * ref.SECTOR_COUNT
        for h in c_hashes(names):
            counts[ref.sector_of(h)] += 1
        self.assertLess(max(counts), ref.SECTOR_CAPACITY)


class LookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.domains = sample_domains()
        cls.copy, _ = ref.build_copy([d.encode() for d in cls.domains])
        cls.listed = set(cls.domains)

    def expect(self, copy, listed):
        """Each name blocked if it or a parent is in `listed`."""
        got = blocked(copy, self.domains)
        for name, hit in zip(self.domains, got):
            labels = name.split(".")
            want = any(listed(".".join(labels[i:]))
                       for i in range(len(labels) - 1))
            self.assertEqual(hit, want, name)

    def test_lookups_match_reference(self):
        names = ref.queries(self.domains) + [
            "ADS1.Example.Com.", "com", "", "a" * 300 + ".com"]
        want = [ref.reference_blocked(n, self.listed) for n in names]
        self.assertEqual(blocked(self.copy, names), want)
        self.assertFalse(any(blocked(self.copy, ref.CONTROLS)))

    def test_bad_sector_holds_nothing(self):
        copy = bytearray(self.copy)
        bad = sector_of_name(self.domains[0])
        copy[(1 + bad) * ref.SECTOR_SIZE] ^= 1  # its first key: CRC fails
        got = blocked(bytes(copy), self.domains)
        self.assertIn(False, got)
        self.expect(bytes(copy), lambda n: n in self.listed and
                    sector_of_name(n) != bad)

    def test_incomplete_copy_holds_nothing(self):
        for at in (0, 20, ref.HEADER_CRC):  # magic, a row, the CRC
            copy = bytearray(self.copy)
            copy[at] ^= 1
            self.assertFalse(any(blocked(bytes(copy), self.domains)), at)
        erased = b"\xff" * ref.COPY_SIZE  # an update erases the header first
        self.assertFalse(any(blocked(erased, self.domains)))


class PickTests(unittest.TestCase):
    def pick(self, a, b):
        with tempfile.TemporaryDirectory() as d:
            pa, pb = os.path.join(d, "a"), os.path.join(d, "b")
            write(pa, a)
            write(pb, b)
            return int(subprocess.run([ref.LIST_CHECK, "pick", pa, pb],
                                      capture_output=True, text=True,
                                      check=True).stdout)

    def test_newest_complete_copy(self):
        names = [d.encode() for d in sample_domains(2000)]
        old, _ = ref.build_copy(names, seq=1)
        new, _ = ref.build_copy(names, seq=2)
        erased = b"\xff" * ref.COPY_SIZE
        self.assertEqual(self.pick(old, new), 1)
        self.assertEqual(self.pick(new, old), 0)
        self.assertEqual(self.pick(erased, old), 1)
        self.assertEqual(self.pick(old, erased), 0)
        self.assertEqual(self.pick(erased, erased), -1)
        # An update cut short: the new copy's header never came.
        broken = bytearray(new)
        broken[ref.HEADER_CRC] ^= 1
        self.assertEqual(self.pick(old, bytes(broken)), 0)


if __name__ == "__main__":
    unittest.main()
