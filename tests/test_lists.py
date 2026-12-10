"""Tests for the list generator (Python) and the firmware's list code (C).

Run with `make test`, which builds build/list_check first.
"""

import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import build_list as bl  # noqa: E402
import selftest  # noqa: E402

LIST_CHECK = os.path.join(ROOT, "build", "list_check")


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


def list_text(domains, version="2026.1205.1503.58", declared=True):
    lines = ["# Title: test list", f"# Version: {version}"]
    if declared:
        lines.append(f"# Number of entries: {len(domains)}")
    lines.append("#")
    return ("\n".join(lines + list(domains)) + "\n").encode()


def build(domains, **kw):
    image, manifest, counts, _ = bl.build(list_text(domains, **kw), "pro",
                                          1765000000)
    return image, manifest, counts


def write(directory, name, data):
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def run_verify(image, manifest):
    with tempfile.TemporaryDirectory() as d:
        return subprocess.run(
            [LIST_CHECK, "verify", write(d, "l.img", image),
             write(d, "l.man", manifest)],
            capture_output=True, text=True).returncode == 0


def run_query(image, names):
    with tempfile.TemporaryDirectory() as d:
        return selftest.c_blocked(write(d, "l.img", image), names)


def resign_sector(image, manifest, index, sector):
    """Put a sector in the image with a matching SHA-256 in the manifest,
    so only the structural checks can reject it."""
    import hashlib
    image = bytearray(image)
    manifest = bytearray(manifest)
    start = index * bl.SECTOR_SIZE
    image[start:start + bl.SECTOR_SIZE] = sector
    manifest[64 + 32 * index:64 + 32 * (index + 1)] = (
        hashlib.sha256(sector).digest())
    return bytes(image), bytes(manifest)


def sector_bytes(index, keys, count=None):
    entries = b"".join(k.to_bytes(5, "little") for k in keys)
    head = b"HZSE" + struct.pack("<HH", len(keys) if count is None else count,
                                 index)
    crc = zlib.crc32(entries, zlib.crc32(head))
    data = head + struct.pack("<I", crc) + b"\xff" * 4 + entries
    return data + b"\xff" * (bl.SECTOR_SIZE - len(data))


class ParseTests(unittest.TestCase):
    def test_accepts_plain_domains_and_skips_the_rest(self):
        text = (b"# comment\n\n   \n# Version: 2026.1209.0634.12\n"
                b"Example.COM\n  ads.example.com.  \r\ncom\nlocalhost\n"
                b"under_score.example.org\n")
        domains, version = bl.parse_list(text)
        self.assertEqual(domains, [b"example.com", b"ads.example.com",
                                   b"under_score.example.org"])
        self.assertEqual(version, 202612090634)

    def test_refuses_anything_that_is_not_a_domain(self):
        bad = [
            b"||ads.example.com^", b"0.0.0.0 ads.example.com",
            b"ads.example.com # tracker", b"*.example.com", b"a..b.com",
            b".example.com", b"exa mple.com", b"<html>", b"caf\xc3\xa9.fr",
            b"a" * 64 + b".com", (b"a" * 63 + b".") * 4 + b"com",
        ]
        for line in bad:
            with self.subTest(line=line):
                with self.assertRaises(bl.ListError):
                    bl.parse_list(b"good.example.com\n" + line + b"\n")

    def test_longest_valid_name(self):
        name = b".".join([b"a" * 63] * 3 + [b"b" * 61])  # 253 bytes
        self.assertEqual(bl.parse_list(name + b"\n")[0], [name])

    def test_entry_count_must_match_header(self):
        domains = sample_domains(10)
        text = list_text(domains)
        self.assertEqual(len(bl.parse_list(text)[0]), 10)
        cut = text[:text.rindex(b"\n", 0, len(text) - 1) + 1]
        with self.assertRaises(bl.ListError):
            bl.parse_list(cut)

    def test_header_is_optional(self):
        domains, version = bl.parse_list(b"a.example.com\n")
        self.assertEqual((domains, version), ([b"a.example.com"], 0))

    def test_too_few_domains(self):
        with self.assertRaises(bl.ListError):
            build(sample_domains(500))


class HashTests(unittest.TestCase):
    def test_c_and_python_agree(self):
        names = sample_domains(2000) + ["a", "a.b", "x" * 253]
        out = subprocess.run([LIST_CHECK, "hash"], input="\n".join(names) +
                             "\n", text=True, capture_output=True,
                             check=True).stdout.split()
        self.assertEqual(out, [f"{bl.hash_name(n.encode()):016x}"
                               for n in names])

    def test_known_value(self):
        # FNV-1a 64 of "moc.elpmaxe", then the MurmurHash3 finalizer.
        h = 0xcbf29ce484222325
        for c in b"moc.elpmaxe":
            h = ((h ^ c) * 0x100000001b3) & (2**64 - 1)
        h ^= h >> 33
        h = (h * 0xff51afd7ed558ccd) & (2**64 - 1)
        h ^= h >> 33
        h = (h * 0xc4ceb9fe1a85ec53) & (2**64 - 1)
        h ^= h >> 33
        self.assertEqual(bl.hash_name(b"example.com"), h)


class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.domains = sample_domains()
        cls.image, cls.manifest, cls.counts = build(cls.domains)

    def test_sizes_and_layout(self):
        self.assertEqual(len(self.image), 2 * 1024 * 1024)
        self.assertEqual(len(self.manifest), 64 + 512 * 32)
        self.assertEqual(self.manifest[:4], b"HZBM")
        self.assertEqual(sum(self.counts), len(self.domains))

    def test_same_input_gives_same_image(self):
        self.assertEqual(build(self.domains)[0], self.image)

    def test_c_verifier_accepts_it(self):
        self.assertTrue(run_verify(self.image, self.manifest))

    def test_lookup_matches_reference(self):
        listed = set(self.domains)
        names = selftest.queries(self.domains) + [
            "com", "co.uk", "", "nothing.example.net",
            "ADS1." + self.domains[0].upper(), self.domains[1] + ".",
            "deep.sub." + self.domains[2],
        ]
        got = run_query(self.image, names)
        for name, blocked in zip(names, got):
            self.assertEqual(blocked, selftest.reference_blocked(name, listed),
                             name)

    def test_query_tool_reads_one_answer_per_line(self):
        d = self.domains[0]
        got = run_query(self.image, [f"  {d}  ", "a." * 1000 + d, "", d])
        self.assertEqual(got, [True, False, False, True])

    def test_sector_overflow_fails_the_build(self):
        with mock.patch.object(bl, "SECTOR_CAPACITY", 3):
            with self.assertRaises(bl.ListError):
                build(self.domains)


class VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.domains = sample_domains()
        cls.image, cls.manifest, _ = build(cls.domains)

    def flip(self, data, offset):
        data = bytearray(data)
        data[offset] ^= 0x01
        return bytes(data)

    def test_any_flipped_bit_in_the_manifest_header(self):
        for offset in range(64):
            with self.subTest(offset=offset):
                if 16 <= offset < 32:
                    continue  # build_time and source_version are free
                self.assertFalse(run_verify(
                    self.image, self.flip(self.manifest, offset)))

    def test_flipped_bit_in_sector_hashes_or_image(self):
        for offset in (64, 64 + 32 * 300 + 7, len(self.manifest) - 1):
            self.assertFalse(run_verify(self.image,
                                        self.flip(self.manifest, offset)))
        for offset in (0, 5, 9, 16, 4095, 4096 * 200 + 20, len(self.image) - 1):
            self.assertFalse(run_verify(self.flip(self.image, offset),
                                        self.manifest))

    def test_truncated_files(self):
        self.assertFalse(run_verify(self.image[:-1], self.manifest))
        self.assertFalse(run_verify(self.image, self.manifest[:-1]))
        self.assertFalse(run_verify(self.image, self.manifest + b"\0"))

    def test_structure_is_checked_even_with_a_matching_sha(self):
        index = 7
        start = index * bl.SECTOR_SIZE
        count = struct.unpack_from("<H", self.image, start + 4)[0]
        entries = start + bl.SECTOR_HEADER
        keys = [int.from_bytes(self.image[entries + 5 * i:entries + 5 * i + 5],
                               "little") for i in range(count)]
        self.assertGreater(len(keys), 2)
        cases = {
            "keys out of order": sector_bytes(index, [keys[1], keys[0]] +
                                              keys[2:]),
            "duplicate key": sector_bytes(index, [keys[0]] + keys),
            "wrong index": sector_bytes(index + 1, keys),
            "count over capacity": sector_bytes(index, keys, count=817),
            "erased": b"\xff" * bl.SECTOR_SIZE,
        }
        bad_crc = bytearray(sector_bytes(index, keys))
        bad_crc[8] ^= 1
        cases["bad crc"] = bytes(bad_crc)
        for name, sector in cases.items():
            with self.subTest(case=name):
                self.assertFalse(run_verify(*resign_sector(
                    self.image, self.manifest, index, sector)))
        # The control: the same rebuild of a good sector passes.
        self.assertTrue(run_verify(*resign_sector(
            self.image, self.manifest, index, sector_bytes(index, keys))))

    def test_manifest_count_must_match_sectors(self):
        manifest = bytearray(self.manifest)
        struct.pack_into("<I", manifest, 8, len(self.domains) + 1)
        self.assertFalse(run_verify(self.image, bytes(manifest)))


class UpdateTests(unittest.TestCase):
    """The device replaces sectors one at a time, so between two versions
    the flash mixes sectors of both. Every name must still be decided by
    its own sectors, each a complete version."""

    def test_mixed_sectors_decide_like_their_versions(self):
        rng = random.Random(7)
        old = sample_domains(4000, seed=2)
        new = sorted(set(old[:3000]) | set(sample_domains(1500, seed=3)))
        old_img = build(old)[0]
        new_img = build(new)[0]

        use_new = [rng.random() < 0.5 for _ in range(bl.SECTOR_COUNT)]
        mixed = bytearray(old_img)
        for i, take in enumerate(use_new):
            if take:
                s = slice(i * bl.SECTOR_SIZE, (i + 1) * bl.SECTOR_SIZE)
                mixed[s] = new_img[s]

        old_set, new_set = set(old), set(new)

        def expected(name):
            labels = name.split(".")
            for i in range(len(labels) - 1):
                suffix = ".".join(labels[i:])
                sector = bl.sector_and_key(bl.hash_name(suffix.encode()))[0]
                if suffix in (new_set if use_new[sector] else old_set):
                    return True
            return False

        names = selftest.queries(sorted(old_set | new_set))
        got = run_query(bytes(mixed), names)
        for name, blocked in zip(names, got):
            self.assertEqual(blocked, expected(name), name)

    def test_erased_sector_blocks_nothing_and_others_still_work(self):
        domains = sample_domains()
        image = bytearray(build(domains)[0])
        image[0:bl.SECTOR_SIZE] = b"\xff" * bl.SECTOR_SIZE
        got = run_query(bytes(image), domains)
        for name, blocked in zip(domains, got):
            in_sector_0 = bl.sector_and_key(bl.hash_name(name.encode()))[0] == 0
            self.assertEqual(blocked, not in_sector_0, name)



if __name__ == "__main__":
    unittest.main()
