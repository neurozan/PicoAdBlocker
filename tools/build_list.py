#!/usr/bin/env python3
"""Build the flash image and manifest for one HaGeZi list.

    build_list.py --list pro --input pro-onlydomains.txt --out out/pro

writes out/pro.img (the exact bytes of the list area of the flash) and
out/pro.man (format, versions and the SHA-256 of every sector). The layout
is described in common/list_format.h; the constants below must match it.

The input must be a HaGeZi "Wildcard Domains" list: one plain domain per
line, comments starting with '#'. Any other line means the format changed
or the download is not the list, and the build fails instead of guessing.
"""

import argparse
import hashlib
import os
import re
import struct
import sys
import time
import zlib

SECTOR_SIZE = 4096
SECTOR_BITS = 9
SECTOR_COUNT = 1 << SECTOR_BITS
KEY_BITS = 40
ENTRY_SIZE = 5
SECTOR_HEADER = 16
SECTOR_CAPACITY = (SECTOR_SIZE - SECTOR_HEADER) // ENTRY_SIZE  # 816
IMAGE_SIZE = SECTOR_SIZE * SECTOR_COUNT

FORMAT = 2
HASH_FNV1A64_RTL = 2
MIN_COUNT = 1000
LIST_IDS = {"mini": 1, "pro": 2}

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
MASK64 = (1 << 64) - 1

LABEL_CHARS = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_")
VERSION_RE = re.compile(rb"^#\s*Version:\s*(\d{4})\.(\d{4})\.(\d{4})")
ENTRIES_RE = re.compile(rb"^#\s*Number of entries:\s*(\d+)\s*$")


class ListError(Exception):
    pass


def hash_name(name: bytes) -> int:
    """FNV-1a 64 over the name read from its last byte to its first, then
    the MurmurHash3 finalizer (see common/hash64.h for why)."""
    h = FNV_OFFSET
    for c in reversed(name):
        h = ((h ^ c) * FNV_PRIME) & MASK64
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & MASK64
    h ^= h >> 33
    h = (h * 0xC4CEB9FE1A85EC53) & MASK64
    h ^= h >> 33
    return h


def sector_and_key(h: int):
    return h >> (64 - SECTOR_BITS), (h >> (64 - SECTOR_BITS - KEY_BITS)) & (
        (1 << KEY_BITS) - 1)


def normalize(line: bytes):
    """Return the lowercase domain, None for a line to skip, or raise."""
    name = line[:-1] if line.endswith(b".") else line
    if not name or len(name) > 253:
        raise ValueError
    name = name.lower()
    labels = name.split(b".")
    for label in labels:
        if not label or len(label) > 63 or not LABEL_CHARS.issuperset(label):
            raise ValueError
    # A single label (a top-level domain) is never looked up on its own.
    return name if len(labels) > 1 else None


def parse_list(data: bytes):
    """Return (domains, source_version) or raise ListError."""
    domains = []
    entries = 0
    source_version = 0
    declared = None
    for line_no, raw in enumerate(data.split(b"\n"), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith(b"#"):
            m = VERSION_RE.match(line)
            if m and not source_version:
                source_version = int(b"".join(m.groups()))
            m = ENTRIES_RE.match(line)
            if m and declared is None:
                declared = int(m.group(1))
            continue
        try:
            name = normalize(line)
        except ValueError:
            raise ListError(
                f"line {line_no} is not a domain name; list format changed?")
        entries += 1
        if name is not None:
            domains.append(name)
    # A download cut short at a line break would still parse; the header
    # says how many entries there should be.
    if declared is not None and declared != entries:
        raise ListError(
            f"header declares {declared} entries, found {entries}")
    return domains, source_version


def build_image(domains):
    """Return (image bytes, entries per sector)."""
    keys = [set() for _ in range(SECTOR_COUNT)]
    for name in domains:
        sector, key = sector_and_key(hash_name(name))
        keys[sector].add(key)

    image = bytearray(b"\xff" * IMAGE_SIZE)
    counts = []
    for index, sector_keys in enumerate(keys):
        if len(sector_keys) > SECTOR_CAPACITY:
            raise ListError(
                f"sector {index} has {len(sector_keys)} domains, "
                f"capacity is {SECTOR_CAPACITY}")
        entries = b"".join(
            k.to_bytes(ENTRY_SIZE, "little") for k in sorted(sector_keys))
        head = b"HZSE" + struct.pack("<HH", len(sector_keys), index)
        crc = zlib.crc32(entries, zlib.crc32(head))
        sector = head + struct.pack("<I", crc) + b"\xff" * 4 + entries
        start = index * SECTOR_SIZE
        image[start:start + len(sector)] = sector
        counts.append(len(sector_keys))
    return bytes(image), counts


def build_manifest(image, total, list_id, build_time, source_version):
    head = b"HZBM" + struct.pack(
        "<HHIIQQH", FORMAT, HASH_FNV1A64_RTL, total, list_id, build_time,
        source_version, SECTOR_COUNT)
    head += b"\x00" * (64 - len(head))
    shas = b"".join(
        hashlib.sha256(image[i:i + SECTOR_SIZE]).digest()
        for i in range(0, IMAGE_SIZE, SECTOR_SIZE))
    return head + shas


def build(data: bytes, list_name: str, build_time: int):
    domains, source_version = parse_list(data)
    image, counts = build_image(domains)
    total = sum(counts)
    if total < MIN_COUNT:
        raise ListError(f"only {total} domains, expected at least {MIN_COUNT}")
    manifest = build_manifest(image, total, LIST_IDS[list_name], build_time,
                              source_version)
    return image, manifest, counts, source_version


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--list", choices=sorted(LIST_IDS), required=True)
    parser.add_argument("--input", required=True,
                        help="the downloaded list, or - for stdin")
    parser.add_argument("--out", required=True,
                        help="output prefix; writes PREFIX.img and PREFIX.man")
    parser.add_argument("--build-time", type=int,
                        default=int(os.environ.get("SOURCE_DATE_EPOCH",
                                                   time.time())))
    args = parser.parse_args()

    if args.input == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(args.input, "rb") as f:
            data = f.read()

    try:
        image, manifest, counts, version = build(data, args.list,
                                                 args.build_time)
    except ListError as e:
        sys.exit(f"{args.input}: {e}")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out + ".img", "wb") as f:
        f.write(image)
    with open(args.out + ".man", "wb") as f:
        f.write(manifest)
    total = sum(counts)
    print(f"{args.list}: {total} domains, version {version}, "
          f"average {total / SECTOR_COUNT:.0f} per sector, "
          f"fullest {max(counts)}/{SECTOR_CAPACITY}")


if __name__ == "__main__":
    main()
