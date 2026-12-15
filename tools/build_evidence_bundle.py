#!/usr/bin/env python3
"""Assemble the complete evidence bundle: configuration and 12 scenarios.

A bare set of .eml files does not make a usable evidence folder, so this
script stages two things under evidence/ and zips the lot:

    evidence/phase2/          12 scenarios: command, DNS, output, exit status,
                              receiver log, delivered .eml, README
    evidence/configuration/   the laboratory itself: compose file, sources,
                              DNS zones, .env, runner scripts

and writes evidence/README.md as the index a reader opens first.

    python3 tools/build_evidence_bundle.py
"""

from __future__ import annotations

import shutil
import sys
import zipfile
from pathlib import Path

# Allow `python3 tools/build_evidence_bundle.py` from anywhere.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import scenarios  # noqa: E402  (same directory)

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"
OUT = ROOT / "deliverables"
ZIP_NAME = "evidence_bundle.zip"

CONFIG_FILES = [
    "docker-compose.yml",
    ".env",
    "run_all.sh",
    "capture.sh",
    "app/auth.py",
    "app/receiver.py",
    "app/send.py",
    "app/forwarder.py",
    "app/Dockerfile",
    "app/requirements.txt",
    "dns/Corefile",
    "dns/zones/victim.test.db",
    "dns/zones/attacker.test.db",
]

def stage_configuration() -> int:
    """Copy the laboratory's own configuration into evidence/configuration/."""
    target = EVIDENCE / "configuration"
    if target.exists():
        shutil.rmtree(target)

    copied = 0
    for relative in CONFIG_FILES:
        source = ROOT / relative
        if not source.exists():
            print(f"  ! missing {relative}")
            continue
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        copied += 1

    (target / "README.md").write_text(
        "# Laboratory configuration\n\n"
        "Exact copy of the files that define the experimental environment,\n"
        "as they were when the scenarios ran.\n\n"
        "| File | Role |\n|---|---|\n"
        "| `docker-compose.yml` | five containers, 172.28.0.0/24 network, volumes |\n"
        "| `.env` | active authentication mode (`AUTH_MODE`) |\n"
        "| `dns/zones/*.db` | SPF, DKIM and DMARC records for both domains |\n"
        "| `dns/Corefile` | CoreDNS authoritative for both zones |\n"
        "| `app/receiver.py` | SMTP receiver: SPF, DKIM, DMARC alignment, policy |\n"
        "| `app/send.py` | sender: envelope, From, DKIM signature, `--tamper`, `--replay` |\n"
        "| `app/forwarder.py` | SMTP relay used by scenario 9 |\n"
        "| `run_all.sh` | runs the twelve captures, manages `.env` and the SOA serial |\n"
        "| `capture.sh` | collects the evidence of one scenario |\n",
        encoding="utf-8",
    )
    return copied


def write_index() -> None:
    rows = []
    for scenario in scenarios.SCENARIOS:
        status = "OK  "
        folder_path = EVIDENCE / "phase2" / scenario.folder
        if not folder_path.is_dir():
            status = "MISSING"
        rows.append(f"| `{scenario.folder}` | {scenario.title} "
                    f"| `{scenario.spf}` | `{scenario.dkim}` "
                    f"| `{scenario.dmarc}` | `{scenario.destination}` "
                    f"| {status} |")

    index = f"""# Evidence bundle — SPF, DKIM and DMARC laboratory

This folder is the evidence trail for the laboratory: what the environment
was, what each scenario did, and what the receiver delivered.

## 1. Laboratory configuration — `configuration/`

The files that define the experimental environment (see
`configuration/README.md`): `docker-compose.yml`, the `.env` file that selects
the authentication mode, the DNS zones (SPF, DKIM, DMARC), the receiver, the
sender, the relay and the capture scripts.

## 2. Scenarios — `phase2/`

Twelve folders, one per scenario. Each one contains:

| File | Content |
|---|---|
| `meta.txt` | scenario, timestamp, `AUTH_MODE` read by the container, DMARC policy, SOA serial |
| `command.txt` | the exact command that was run |
| `command-output.txt` | its output, including the `550` refusal of scenario 7c |
| `exit-status.txt` | exit status of the sender (`1` for 7c) |
| `dns.txt` | the SPF, DKIM and DMARC records at the time of the test |
| `receiver.log` | only the lines produced by this scenario |
| `inbox/`, `quarantine/`, `rejected/` | the message as delivered, with its `Authentication-Results` header |
| `README.md` | expected vs observed, verdict and interpretation |

| Scenario | Title | SPF | DKIM | DMARC | Delivered to | Folder |
|---|---|---|---|---|---|---|
{chr(10).join(rows)}

Summary: `phase2/RESULTS.md`.

## 3. Offline verification — `phase2/preflight_*.txt`

`preflight_before_fix.txt` shows what the original configuration produced
(wrong DKIM keys published: eight scenarios failing) and
`preflight_after_fix.txt` the corrected configuration.

## 4. Real-world checks — `../phase3/`

`dns_lookups.txt` holds the SPF, DKIM and DMARC records of three public
domains, produced by `../phase3/lookup_public_dns.sh`.
"""
    (EVIDENCE / "README.md").write_text(index, encoding="utf-8")


def build_zip() -> Path:
    OUT.mkdir(exist_ok=True)
    archive = OUT / ZIP_NAME
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(EVIDENCE.rglob("*")):
            if path.is_file():
                bundle.write(path, path.relative_to(ROOT))
    return archive


def main() -> int:
    print("=== Assembling evidence bundle ===")
    config = stage_configuration()
    print(f"  configuration: {config} files")
    write_index()
    print("  index: evidence/README.md")

    archive = build_zip()
    size = archive.stat().st_size / 1024

    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
    scenarios = {name.split("/")[2] for name in names
                 if name.startswith("evidence/phase2/") and "/" in name[17:]}
    print(f"\n{archive.relative_to(ROOT)} - {size:.0f} KB, {len(names)} files")
    print(f"  scenarios    : {len(scenarios)}")
    print(f"  configuration: "
          f"{sum(1 for n in names if n.startswith('evidence/configuration/'))} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
