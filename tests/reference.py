"""The block list in plain Python, to check the board's C code against.

build_copy() makes the bytes a copy of the list in the flash should hold
after an update, from the same rules as common/list_build.c, in the
simplest way. reference_blocked() answers a lookup with string compares.
"""

import os
import struct
import subprocess
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIST_CHECK = os.path.join(ROOT, "build", "list_check")

SECTOR_SIZE = 4096
SECTOR_COUNT = 416
COPY_SIZE = SECTOR_SIZE * (1 + SECTOR_COUNT)
KEY_BITS = 40
ENTRY_SIZE = 5
SECTOR_CAPACITY = SECTOR_SIZE // ENTRY_SIZE  # 819
HEADER_TABLE = 16
HEADER_ROW = 6
HEADER_CRC = HEADER_TABLE + HEADER_ROW * SECTOR_COUNT
LINE_MAX = 255  # longer lines are skipped
MIN_COUNT = 1000

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
MASK64 = (1 << 64) - 1

LABEL_CHARS = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_")

# Names no HaGeZi list blocks; if one ever is, a person should look.
CONTROLS = [
    "github.com", "www.github.com", "raw.githubusercontent.com",
    "en.wikipedia.org", "www.debian.org", "www.kernel.org",
    "www.python.org", "www.raspberrypi.com",
]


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


def normalize(line: bytes):
    """The lowercase domain, or None for a line that is not one (a single
    label included)."""
    name = line[:-1] if line.endswith(b".") else line
    if not name or len(name) > 253:
        return None
    name = name.lower()
    labels = name.split(b".")
    for label in labels:
        if not label or len(label) > 63 or not LABEL_CHARS.issuperset(label):
            return None
    return name if len(labels) > 1 else None


def parse_version(line: bytes) -> int:
    """'# Version: 2026.1214.1130.07' gives 202612141130, else 0."""
    rest = line[1:].lstrip()
    if not rest.startswith(b"Version:"):
        return 0
    rest = rest[8:].lstrip()
    parts = rest[:14].split(b".")
    if (len(rest) < 14 or len(parts) < 3 or
            any(len(p) != 4 or not p.isdigit() for p in parts[:3])):
        return 0
    return int(b"".join(parts[:3]))


def parse_list(data: bytes):
    """Return (domains, version)."""
    domains = []
    version = 0
    for raw in data.split(b"\n"):
        if len(raw) > LINE_MAX:
            continue
        line = raw.strip()
        if not line:
            continue
        if line.startswith(b"#"):
            if not version:
                version = parse_version(line)
            continue
        name = normalize(line)
        if name is not None:
            domains.append(name)
    return domains, version


def sector_of(h):
    return ((h >> KEY_BITS) * SECTOR_COUNT) >> 24


def key_of(h):
    return h & ((1 << KEY_BITS) - 1)


def build_copy(domains, version=0, seq=1):
    """Return (copy bytes, keys per sector). Names keep the list's order,
    repeats included, as the board writes them; a name whose sector is
    full is left out."""
    keys = [[] for _ in range(SECTOR_COUNT)]
    for name in domains:
        h = hash_name(name)
        if len(keys[sector_of(h)]) < SECTOR_CAPACITY:
            keys[sector_of(h)].append(key_of(h))
    data = [b"".join(k.to_bytes(ENTRY_SIZE, "little") for k in sector_keys)
            for sector_keys in keys]
    header = b"HZL2" + struct.pack("<IQ", seq, version)
    header += b"".join(struct.pack("<HI", len(d) // ENTRY_SIZE, zlib.crc32(d))
                       for d in data)
    header += struct.pack("<I", zlib.crc32(header))
    sectors = [header] + data
    copy = b"".join(d + b"\xff" * (SECTOR_SIZE - len(d)) for d in sectors)
    return copy, [len(k) for k in keys]


def list_text(domains, version="2026.1205.1503.58"):
    lines = ["# Title: test list", f"# Version: {version}",
             f"# Number of entries: {len(domains)}", "#"]
    return ("\n".join(lines + list(domains)) + "\n").encode()


def c_build(text: bytes, chunk: int = 1000, seq: int = 1):
    """Build a copy with the board's C code (build/list_check), the list fed
    in pieces of `chunk` bytes. Returns (copy, summary line), or (None,
    error)."""
    out = subprocess.run([LIST_CHECK, "build", str(chunk), str(seq)],
                         input=text, capture_output=True)
    if out.returncode != 0:
        return None, out.stderr.decode().strip()
    return out.stdout, out.stderr.decode().strip()


def c_blocked(img: str, names):
    out = subprocess.run([LIST_CHECK, "query", img],
                         input="\n".join(names) + "\n", text=True,
                         capture_output=True, check=True).stdout.split()
    assert len(out) == len(names), "list_check returned a wrong line count"
    return [v == "1" for v in out]


def reference_blocked(name: str, listed: set) -> bool:
    """The name or a parent with at least two labels is listed."""
    labels = name.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in listed
               for i in range(len(labels) - 1))


def queries(domains):
    names = list(domains)
    names += ["x0." + d for d in domains]
    names += [d.split(".", 1)[1] for d in domains]
    names += CONTROLS
    return names
