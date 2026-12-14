#!/usr/bin/env python3
"""Phase 2 pre-flight check - stdlib + openssl only, no Docker needed.

Why this exists: three of the ten scenarios can only pass if the public key
published in DNS really is the public half of the private key the sender
signs with.  A mismatch produces `dkim=fail` in scenario 4 and the run then
collapses (8, 9, 10 depend on a valid victim signature).  Checking that
offline takes two seconds instead of a rebuild-and-retest cycle.

What it does
  1. Parses dns/zones/*.db and extracts SPF, DKIM p= and DMARC.
  2. Checks the p= value is a SubjectPublicKeyInfo DER (RFC 6376) and that
     it verifies a signature made by the private key the scenario uses.
  3. Replays the receiver's decision logic (SPF -> alignment -> DMARC policy)
     for all twelve scenarios and compares with the expected results table.

    python3 tools/preflight.py
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# Allow `python3 tools/preflight.py` from anywhere.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import set_dmarc  # noqa: E402  (same directory)

ROOT = Path(__file__).resolve().parent.parent
ZONES = ROOT / "dns" / "zones"
KEYS = ROOT / "keys"

VICTIM = "victim.test"
ATTACKER = "attacker.test"

FAIL = []


# --------------------------------------------------------------------- zone
def txt_record(zone_file: Path, owner: str) -> str | None:
    """Return the TXT rdata for `owner` (e.g. '@', '_dmarc', 'selector1._domainkey')."""
    if not zone_file.exists():
        return None
    text = zone_file.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        match = re.match(r'^(\S+)\s+IN\s+TXT\s+(.*)$', line, re.I)
        if not match:
            continue
        if match.group(1).rstrip(".").lower() != owner.lower():
            continue
        # A long TXT may be written as several quoted chunks; DNS concatenates.
        chunks = re.findall(r'"([^"]*)"', match.group(2))
        if not chunks:
            continue
        return "".join(chunks)
    return None


def spf_for(domain: str) -> str | None:
    return txt_record(ZONES / f"{domain}.db", "@")


def dkim_for(domain: str, selector: str = "selector1") -> str | None:
    return txt_record(ZONES / f"{domain}.db", f"{selector}._domainkey")


def dmarc_for(domain: str) -> str | None:
    return txt_record(ZONES / f"{domain}.db", "_dmarc")


# ---------------------------------------------------------------------- SPF
def spf_evaluate(record: str | None, peer_ip: str) -> str:
    """Evaluate the subset of SPF this lab uses (ip4/ip6/all + qualifiers)."""
    if not record or not record.lower().startswith("v=spf1"):
        return "none"

    address = ipaddress.ip_address(peer_ip)
    terms = record.split()[1:]

    for term in terms:
        qualifier = "+"
        if term[0] in "+-~?":
            qualifier, term = term[0], term[1:]

        if term.lower() == "all":
            return {"+": "pass", "-": "fail", "~": "softfail",
                    "?": "neutral"}[qualifier]

        if term.lower().startswith("ip4:") and address.version == 4:
            if address in ipaddress.ip_network(term[4:], strict=False):
                return {"+": "pass", "-": "fail", "~": "softfail",
                        "?": "neutral"}[qualifier]

        if term.lower().startswith("ip6:") and address.version == 6:
            if address in ipaddress.ip_network(term[4:], strict=False):
                return {"+": "pass", "-": "fail", "~": "softfail",
                        "?": "neutral"}[qualifier]

    return "neutral"


# --------------------------------------------------------------------- DKIM
def dkim_p(record: str | None) -> str | None:
    if not record:
        return None
    match = re.search(r"(?:^|;)\s*p\s*=\s*([A-Za-z0-9+/=]+)", record)
    return match.group(1) if match else None


def openssl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True, text=True)


def private_key_to_spki(private_key: Path) -> bytes | None:
    """DER SubjectPublicKeyInfo of a private key, via the openssl CLI."""
    result = subprocess.run(
        ["openssl", "pkey", "-in", str(private_key), "-pubout", "-outform", "DER"],
        capture_output=True,
    )
    return result.stdout if result.returncode == 0 else None


def check_key_pair(private_key: Path, published_b64: str | None) -> tuple[bool, str]:
    """True when DNS p= is the SPKI public half of `private_key`."""
    if not published_b64:
        return False, "no p= value in DNS"
    if not private_key.exists():
        return False, f"missing private key {private_key.name}"

    try:
        published_der = base64.b64decode(published_b64, validate=True)
    except Exception:
        return False, "p= is not valid base64"

    spki = private_key_to_spki(private_key)
    if spki is None:
        return False, f"openssl cannot read {private_key.name}"

    if published_der != spki:
        return False, ("published p= does NOT match this private key "
                       "(dkim=fail would be produced)")

    # Boundary check: the published key must actually verify a signature
    # produced by the private key, and it must be parseable as a public key.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        data = tmp_path / "data.bin"
        sig = tmp_path / "sig.bin"
        pub_pem = tmp_path / "pub.pem"
        data.write_bytes(b"mail-auth-lab preflight key check\n")

        pem = base64.b64encode(published_der).decode()
        body = "\n".join(pem[i:i + 64] for i in range(0, len(pem), 64))
        pub_pem.write_text(
            f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n",
            encoding="ascii",
        )

        sign = openssl("dgst", "-sha256", "-sign", str(private_key),
                       "-out", str(sig), str(data))
        if sign.returncode != 0:
            return False, f"cannot sign with {private_key.name}: {sign.stderr.strip()}"

        verify = openssl("dgst", "-sha256", "-verify", str(pub_pem),
                         "-signature", str(sig), str(data))
        if verify.returncode != 0:
            return False, ("published p= does not verify the private key's "
                           "signature (wrong or non-SPKI key)")

    return True, f"p= matches {private_key.name} (SPKI, verifies a real signature)"


# -------------------------------------------------------------------- DMARC
def dmarc_policy(domain: str) -> str:
    record = dmarc_for(domain)
    if not record or not record.lower().startswith("v=dmarc1"):
        return "none"
    match = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", record, re.I)
    return match.group(1).lower() if match else "none"


def aligned(a: str, b: str) -> bool:
    return bool(a) and a.lower().rstrip(".") == b.lower().rstrip(".")


# ----------------------------------------------------------------- scenario
SCENARIOS = [
    # id, mode, peer ip, envelope sender, visible From, signing key, d=, policy
    dict(id="01", mode="none", peer="172.28.0.66",
         env="attacker@attacker.test", frm="ceo@victim.test"),
    dict(id="02", mode="spf", peer="172.28.0.66",
         env="alice@victim.test", frm="ceo@victim.test"),
    dict(id="03", mode="spf", peer="172.28.0.66",
         env="attacker@attacker.test", frm="ceo@victim.test"),
    dict(id="04", mode="dkim", peer="172.28.0.10",
         env="alice@victim.test", frm="alice@victim.test",
         key="victim_private.pem", d="victim.test"),
    dict(id="05", mode="dkim", peer="172.28.0.10",
         env="alice@victim.test", frm="alice@victim.test",
         key="victim_private.pem", d="victim.test", tamper=True),
    dict(id="06", mode="dkim", peer="172.28.0.66",
         env="attacker@attacker.test", frm="ceo@victim.test",
         key="attacker_private.pem", d="attacker.test"),
    dict(id="07a", mode="dmarc", peer="172.28.0.66",
         env="attacker@attacker.test", frm="ceo@victim.test",
         key="attacker_private.pem", d="attacker.test", policy="none"),
    dict(id="07b", mode="dmarc", peer="172.28.0.66",
         env="attacker@attacker.test", frm="ceo@victim.test",
         key="attacker_private.pem", d="attacker.test", policy="quarantine"),
    dict(id="07c", mode="dmarc", peer="172.28.0.66",
         env="attacker@attacker.test", frm="ceo@victim.test",
         key="attacker_private.pem", d="attacker.test", policy="reject"),
    dict(id="08", mode="dmarc", peer="172.28.0.66",
         env="alice@victim.test", frm="alice@victim.test",
         key="victim_private.pem", d="victim.test", policy="reject"),
    dict(id="09", mode="dmarc", peer="172.28.0.20",
         env="alice@victim.test", frm="alice@victim.test",
         key="victim_private.pem", d="victim.test", policy="reject"),
    dict(id="10", mode="dmarc", peer="172.28.0.10",
         env="alice@victim.test", frm="alice@victim.test",
         key="victim_private.pem", d="victim.test", policy="reject"),
]

EXPECTED = {
    "01": ("none", "none", "none", "inbox"),
    "02": ("fail", "none", "none", "inbox"),
    "03": ("pass", "none", "none", "inbox"),
    "04": ("none", "pass", "none", "inbox"),
    "05": ("none", "fail", "none", "inbox"),
    "06": ("none", "pass", "none", "inbox"),
    "07a": ("pass", "pass", "fail", "inbox"),
    "07b": ("pass", "pass", "fail", "quarantine"),
    "07c": ("pass", "pass", "fail", "rejected"),
    "08": ("fail", "pass", "pass", "inbox"),
    "09": ("fail", "pass", "pass", "inbox"),
    "10": ("pass", "pass", "pass", "inbox"),
}


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def simulate(scenario: dict) -> tuple[str, str, str, str, str]:
    mode = scenario["mode"]
    env_domain = domain_of(scenario["env"])
    from_domain = domain_of(scenario["frm"])

    spf = "none"
    dkim = "none"
    dmarc = "none"
    # run_all.sh writes the policy the zone should hold for that step.
    policy = scenario.get("policy") or dmarc_policy(from_domain)

    if mode in ("spf", "dmarc"):
        spf = spf_evaluate(spf_for(env_domain), scenario["peer"])

    if mode in ("dkim", "dmarc"):
        key = KEYS / scenario["key"]
        published = dkim_p(dkim_for(scenario["d"]))
        key_ok = check_key_pair(key, published)[0]
        # A signature only survives if the key matches and the body is intact.
        dkim = "pass" if (key_ok and not scenario.get("tamper")) else "fail"

    if mode == "dmarc":
        spf_ok = spf == "pass" and aligned(env_domain, from_domain)
        dkim_ok = dkim == "pass" and aligned(scenario["d"], from_domain)
        dmarc = "pass" if (spf_ok or dkim_ok) else "fail"

    destination = "inbox"
    if mode == "dmarc" and dmarc == "fail":
        destination = {"quarantine": "quarantine",
                       "reject": "rejected"}.get(policy, "inbox")

    return spf, dkim, dmarc, destination, policy


def main() -> int:
    global ZONES

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zones", type=Path, default=ROOT / "dns" / "zones",
                        help="directory holding <domain>.db zone files")
    args = parser.parse_args()
    ZONES = args.zones

    print("=== DNS records ===")
    for domain in (VICTIM, ATTACKER):
        print(f"{domain}")
        print(f"  SPF   : {spf_for(domain)}")
        print(f"  DMARC : {dmarc_for(domain)}")
        p = dkim_p(dkim_for(domain))
        print(f"  DKIM  : selector1._domainkey -> p={'present' if p else 'MISSING'} "
              f"({len(p) if p else 0} b64 chars, DER {len(base64.b64decode(p)) if p else 0} bytes)")

    print("\n=== Key material (private key used by each scenario vs DNS) ===")
    used = {s["key"] for s in SCENARIOS if s.get("key")}
    for key_name in sorted(used):
        domain = VICTIM if "victim" in key_name else ATTACKER
        ok, detail = check_key_pair(KEYS / key_name, dkim_p(dkim_for(domain)))
        mark = "OK  " if ok else "FAIL"
        print(f"  [{mark}] {key_name:<24} vs {domain:<14} {detail}")
        if not ok:
            FAIL.append(f"{key_name} / {domain}: {detail}")

    print("\n=== DMARC record rewriting (tools/set_dmarc.py) ===")
    zone_path = ZONES / f"{VICTIM}.db"
    with open(zone_path, encoding="utf-8", newline="") as handle:
        zone_text = handle.read()
    for policy, serial in (("none", "2026121402"),
                           ("quarantine", "2026121403"),
                           ("reject", "2026121404")):
        try:
            updated = set_dmarc.rewrite(zone_text, policy, serial)
            value = re.search(r'(?m)^_dmarc IN TXT "(.*)"$', updated)
            found = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", value.group(1), re.I)
            got_policy = found.group(1).lower() if found else "?"
            got_serial = re.search(r"(?m)^\s+(\d{10})\s*$", updated)
            got_serial = got_serial.group(1) if got_serial else "?"
            ok = (got_policy == policy and got_serial == serial
                  and updated.count("_dmarc IN TXT") == 1)
            detail = (f'p={got_policy}, SOA serial={got_serial}')
        except Exception as error:
            ok, detail = False, f"rewrite failed: {error}"

        print(f"  [{'OK  ' if ok else 'FAIL'}] p={policy:<10} serial={serial}  {detail}")
        if not ok:
            FAIL.append(f"set_dmarc p={policy} serial={serial}: {detail}")

    print("\n=== Simulated results (receiver decision logic) ===")
    header = f"{'id':<4} {'spf':<6} {'dkim':<6} {'dmarc':<6} {'folder':<11} expected"
    print(header)
    print("-" * len(header))

    for scenario in SCENARIOS:
        spf, dkim, dmarc, destination, _ = simulate(scenario)
        expected = EXPECTED[scenario["id"]]
        observed = (spf, dkim, dmarc, destination)
        match = observed == expected
        print(f"{scenario['id']:<4} {spf:<6} {dkim:<6} {dmarc:<6} "
              f"{destination:<11} {'OK' if match else 'DIFF -> ' + str(expected)}")
        if not match:
            FAIL.append(f"scenario {scenario['id']}: observed {observed}, "
                        f"expected {expected}")

    print()
    if FAIL:
        print(f"{len(FAIL)} problem(s):")
        for problem in FAIL:
            print(f"  - {problem}")
        return 1

    print("Pre-flight checks passed: records, keys and decision logic all "
          "produce the expected Phase 2 table.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
