#!/usr/bin/env python3
"""Generate the laboratory's DKIM keys and publish them in the DNS zones.

`keys/` is gitignored and the zone files carry the `p=` of the original run, so
a fresh clone cannot verify a single signature: scenarios 4, 5, 6, 7a-c, 8, 9
and 10 would all report `dkim=fail`.  This script makes a clone runnable:

    python3 tools/gen_keys.py            # create keys if they are missing
    python3 tools/gen_keys.py --force    # replace keys that already exist

For each domain it

  1. writes `keys/<name>_private.pem` (RSA 2048) plus the public halves,
  2. exports the SubjectPublicKeyInfo DER as base64 (the `p=` DKIM expects),
  3. rewrites `selector1._domainkey` in `dns/zones/<domain>.db`,
  4. bumps the SOA serial so resolvers pick the new record up.

Requires the openssl CLI. No Docker, no third-party Python packages.
"""

from __future__ import annotations

import argparse
import base64
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZONES = ROOT / "dns" / "zones"
KEYS = ROOT / "keys"
SELECTOR = "selector1"
DEFAULT_BITS = "2048"

DOMAINS = (
    ("victim.test", "victim"),
    ("attacker.test", "attacker"),
)


def openssl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True)


def generate(private_key: Path, bits: str) -> None:
    private_key.parent.mkdir(parents=True, exist_ok=True)
    result = openssl("genpkey", "-algorithm", "RSA",
                     "-pkeyopt", f"rsa_keygen_bits:{bits}",
                     "-out", str(private_key))
    if result.returncode != 0:
        message = result.stderr.decode(errors="replace").strip()
        raise SystemExit(f"openssl genpkey failed: {message}")


def export_public(private_key: Path, public_pem: Path,
                  public_der: Path) -> str:
    """Write the public halves and return the SPKI DER as base64."""
    pem = openssl("pkey", "-in", str(private_key),
                  "-pubout", "-out", str(public_pem))
    der = openssl("pkey", "-in", str(private_key),
                  "-pubout", "-outform", "DER")
    if pem.returncode != 0 or der.returncode != 0:
        message = (der.stderr or pem.stderr).decode(errors="replace").strip()
        raise SystemExit(f"openssl could not export the public key: {message}")
    public_der.write_bytes(der.stdout)
    return base64.b64encode(der.stdout).decode("ascii")


def publish(zone_text: str, public_b64: str) -> str:
    """Rewrite the selector1 `p=` value; fail loudly if the record is absent."""
    pattern = (r'(?m)^(' + re.escape(SELECTOR) + r'\._domainkey\s+IN\s+TXT\s+'
               r'"v=DKIM1;\s*k=rsa;\s*p=)[^"]*(")')
    updated, count = re.subn(
        pattern,
        lambda match: match.group(1) + public_b64 + match.group(2),
        zone_text,
    )
    if count != 1:
        raise SystemExit(
            f"could not find a {SELECTOR}._domainkey record to update")
    return updated


def bump_serial(zone_text: str) -> tuple[str, str]:
    """Set the SOA serial to today's date with a counter that always grows."""
    match = re.search(r"(?m)^(\s+)(\d{10})(\s*)$", zone_text)
    if not match:
        raise SystemExit("could not find a 10-digit SOA serial in the zone")

    today = time.strftime("%Y%m%d")
    previous = match.group(2)
    counter = int(previous[8:]) + 1 if previous[:8] == today else 1
    serial = f"{today}{counter:02d}"
    updated = zone_text[:match.start(2)] + serial + zone_text[match.end(2):]
    return updated, serial


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true",
                        help="replace keys that already exist")
    parser.add_argument("--bits", default=DEFAULT_BITS,
                        help=f"RSA key size (default {DEFAULT_BITS})")
    args = parser.parse_args()

    existing = [KEYS / f"{name}_private.pem" for _, name in DOMAINS
                if (KEYS / f"{name}_private.pem").exists()]
    if existing and not args.force:
        print("Keys already exist:")
        for path in existing:
            print(f"  {path.relative_to(ROOT)}")
        print("Use --force to replace them.")
        return 1

    for domain, name in DOMAINS:
        private_key = KEYS / f"{name}_private.pem"
        generate(private_key, args.bits)
        public_b64 = export_public(private_key,
                                   KEYS / f"{name}_public.pem",
                                   KEYS / f"{name}_public.der")

        zone_file = ZONES / f"{domain}.db"
        with open(zone_file, encoding="utf-8", newline="") as handle:
            zone_text = handle.read()

        zone_text = publish(zone_text, public_b64)
        zone_text, serial = bump_serial(zone_text)

        with open(zone_file, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(zone_text)

        print(f"{domain:<14} key {private_key.relative_to(ROOT)} "
              f"({len(public_b64)} b64 chars), SOA serial {serial}")

    print("\nRun `python tools/preflight.py` to confirm the zones now match.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
