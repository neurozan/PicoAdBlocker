#!/usr/bin/env python3
"""Check a built image against the list it came from.

    selftest.py --input pro-onlydomains.txt --img out/pro.img

Asks the C lookup (build/list_check, the firmware's code) about every listed
domain, a subdomain of each, the parent of each and some names that must
never be blocked, and compares each answer with a plain string-set lookup
in Python. Any difference fails.
"""

import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_list  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIST_CHECK = os.path.join(ROOT, "build", "list_check")

# Names no HaGeZi list blocks; if one ever is, a person should look.
CONTROLS = [
    "github.com", "www.github.com", "raw.githubusercontent.com",
    "en.wikipedia.org", "www.debian.org", "www.kernel.org",
    "www.python.org", "www.raspberrypi.com",
]


def reference_blocked(name: str, listed: set) -> bool:
    """The name or a parent with at least two labels is listed."""
    labels = name.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in listed
               for i in range(len(labels) - 1))


def c_blocked(img: str, names):
    out = subprocess.run([LIST_CHECK, "query", img],
                         input="\n".join(names) + "\n", text=True,
                         capture_output=True, check=True).stdout.split()
    assert len(out) == len(names), "list_check returned a wrong line count"
    return [v == "1" for v in out]


def queries(domains):
    names = list(domains)
    names += ["x0." + d for d in domains]
    names += [d.split(".", 1)[1] for d in domains]
    names += CONTROLS
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--input", required=True)
    parser.add_argument("--img", required=True)
    args = parser.parse_args()

    with open(args.input, "rb") as f:
        domains, _ = build_list.parse_list(f.read())
    domains = [d.decode() for d in domains]
    listed = set(domains)

    names = queries(domains)
    got = c_blocked(args.img, names)
    wrong = [n for n, g in zip(names, got) if g != reference_blocked(n, listed)]
    blocked_controls = [n for n in CONTROLS if reference_blocked(n, listed)]

    print(f"{len(names)} names checked, {len(wrong)} differ")
    for n in wrong[:20]:
        print(f"  differs: {n}")
    for n in blocked_controls:
        print(f"  control name is in the list: {n}")
    sys.exit(1 if wrong or blocked_controls else 0)


if __name__ == "__main__":
    main()
