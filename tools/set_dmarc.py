#!/usr/bin/env python3
"""Rewrite the victim.test DMARC policy and bump the SOA serial.

    python3 tools/set_dmarc.py none 2026121402
    python3 tools/set_dmarc.py quarantine 2026121403
    python3 tools/set_dmarc.py reject 2026121404

Only touches two things in dns/zones/victim.test.db:
  * the `_dmarc IN TXT ...` line,
  * the first 10-digit SOA serial.
Line endings are normalised to LF, newline="" on read so CRLF files work too.

Used by run_all.sh, and imported by tools/preflight.py so the rewriting logic
is tested rather than trusted.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZONE = ROOT / "dns" / "zones" / "victim.test.db"

VALID = ("none", "quarantine", "reject")


def rewrite(text: str, policy: str, serial: str) -> str:
    if policy not in VALID:
        raise ValueError(f"policy must be one of {VALID}, got {policy!r}")
    if not re.fullmatch(r"\d{10}", serial):
        raise ValueError(f"serial must be 10 digits, got {serial!r}")

    text = re.sub(
        r"(?m)^_dmarc IN TXT .*$",
        f'_dmarc IN TXT "v=DMARC1; p={policy}; rua=mailto:dmarc@victim.test"',
        text,
    )
    text, count = re.subn(
        r"(?m)^(\s+)(\d{10})(\s*)$",
        lambda m: m.group(1) + serial + m.group(3),
        text,
        count=1,
    )
    if count != 1:
        raise RuntimeError("could not find a 10-digit SOA serial to bump")
    return text


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2

    policy, serial = sys.argv[1], sys.argv[2]
    with open(ZONE, encoding="utf-8", newline="") as handle:
        original = handle.read()
    updated = rewrite(original, policy, serial)
    with open(ZONE, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(updated)

    for line in updated.splitlines():
        if line.startswith("_dmarc") or re.match(r"^\s+\d{10}\s*$", line):
            print(line.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
