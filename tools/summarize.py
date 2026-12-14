#!/usr/bin/env python3
"""Compare the Phase 2 captures with the expected table and write the evidence READMEs.

For every evidence/phase2/<scenario>/ it writes a README.md stating what was
expected, what was actually observed, and where the proof is.  It also writes
evidence/phase2/RESULTS.md with the whole comparison table.

    python3 tools/summarize.py
    python3 tools/summarize.py --results-only

Exit status is 1 if any scenario deviates from the expected table.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence" / "phase2"

ARTIFACTS = ("meta.txt", "dns.txt", "command.txt",
             "command-output.txt", "exit-status.txt", "receiver.log")

# scenario -> (spf, dkim, dmarc, destination, expected sender exit status)
EXPECTED: dict[str, tuple[str, str, str, str, int]] = {
    "01_no_protection":     ("none", "none", "none", "inbox", 0),
    "02_spf_fail":          ("fail", "none", "none", "inbox", 0),
    "03_spf_pass_spoofed":  ("pass", "none", "none", "inbox", 0),
    "04_valid_dkim":        ("none", "pass", "none", "inbox", 0),
    "05_dkim_tampered":     ("none", "fail", "none", "inbox", 0),
    "06_attacker_dkim":     ("none", "pass", "none", "inbox", 0),
    "07a_dmarc_none":       ("pass", "pass", "fail", "inbox", 0),
    "07b_dmarc_quarantine": ("pass", "pass", "fail", "quarantine", 0),
    "07c_dmarc_reject":     ("pass", "pass", "fail", "rejected", 1),
    "08_replay":            ("fail", "pass", "pass", "inbox", 0),
    "09_forwarding":        ("fail", "pass", "pass", "inbox", 0),
    "10_all_correct":       ("pass", "pass", "pass", "inbox", 0),
}

INFO: dict[str, dict[str, str]] = {
    "01_no_protection": {
        "title": "No protection, spoofed From",
        "objective": "Show that SMTP accepts a spoofed visible sender when no "
                     "check is enabled.",
        "config": "AUTH_MODE=none. No SPF, DKIM or DMARC check at all.",
        "note": "The message lands in the inbox with spf=none, dkim=none, "
                "dmarc=none. The displayed address is ceo@victim.test while "
                "the envelope sender is attacker@attacker.test.",
    },
    "02_spf_fail": {
        "title": "SPF failure",
        "objective": "Show that SPF identifies a sending IP that is not "
                     "authorised for the envelope sender's domain.",
        "config": "AUTH_MODE=spf. victim.test allows only ip4:172.28.0.10; "
                  "the attacker sends from 172.28.0.66.",
        "note": "spf=fail, dkim=none, dmarc=none. The message is accepted "
                "anyway: the SPF mode records the result without rejecting.",
    },
    "03_spf_pass_spoofed": {
        "title": "SPF pass with a spoofed From",
        "objective": "Show that a valid SPF result does not guarantee the "
                     "authenticity of the visible From address.",
        "config": "AUTH_MODE=spf. MAIL FROM attacker@attacker.test (allowed by "
                  "attacker.test's SPF), From ceo@victim.test.",
        "note": "spf=pass but the envelope and header domains differ. This is "
                "exactly what DMARC fixes with alignment.",
    },
    "04_valid_dkim": {
        "title": "Valid DKIM signature",
        "objective": "Show a nominal end-to-end DKIM verification.",
        "config": "AUTH_MODE=dkim. Sent from legit (172.28.0.10), signature "
                  "d=victim.test, s=selector1, key /keys/victim_private.pem, "
                  "public key published at selector1._domainkey.victim.test.",
        "note": "dkim=pass. The signature covers from, to and subject and the "
                "body hash matches: the published public key really is the "
                "public half of the signing key.",
    },
    "05_dkim_tampered": {
        "title": "Body modified after signing",
        "objective": "Show that any change to the body invalidates the "
                     "signature (the body hash).",
        "config": "AUTH_MODE=dkim. The body is signed, then replaced by "
                  "--tamper before sending.",
        "note": "dkim=fail although the signing domain is correct: only the "
                "body hash differs.",
    },
    "06_attacker_dkim": {
        "title": "Valid DKIM signed by the attacker's domain",
        "objective": "Show that a valid DKIM signature authenticates only the "
                     "signing domain, never the From address.",
        "config": "AUTH_MODE=dkim. d=attacker.test signed with "
                  "/keys/attacker_private.pem, From ceo@victim.test.",
        "note": "dkim=pass but d=attacker.test does not align with victim.test: "
                "DMARC would reject this message.",
    },
    "07a_dmarc_none": {
        "title": "DMARC p=none",
        "objective": "Observe the monitoring policy: the unaligned message is "
                     "accepted but logged.",
        "config": "AUTH_MODE=dmarc, _dmarc.victim.test = p=none. The attack "
                  "combines scenarios 3 and 6.",
        "note": "spf=pass, dkim=pass, dmarc=fail, delivered to the inbox.",
    },
    "07b_dmarc_quarantine": {
        "title": "DMARC p=quarantine",
        "objective": "Verify that the quarantine policy isolates the message.",
        "config": "AUTH_MODE=dmarc, _dmarc.victim.test = p=quarantine, "
                  "SOA serial incremented.",
        "note": "spf=pass, dkim=pass, dmarc=fail, message moved into "
                "mail/quarantine/.",
    },
    "07c_dmarc_reject": {
        "title": "DMARC p=reject",
        "objective": "Verify that the reject policy produces an SMTP refusal.",
        "config": "AUTH_MODE=dmarc, _dmarc.victim.test = p=reject, SOA serial "
                  "incremented.",
        "note": "spf=pass, dkim=pass, dmarc=fail, response "
                "550 5.7.1 DMARC policy rejection and sender exit status 1. "
                "The annotated copy stays in mail/rejected/.",
    },
    "08_replay": {
        "title": "Replay of a legitimately signed message",
        "objective": "Show that DKIM does not protect against replay: a "
                     "valid signature stays valid when the message is resent.",
        "config": "AUTH_MODE=dmarc, p=reject. The attacker resends the "
                  "original .eml of scenario 4, changing only the envelope.",
        "note": "spf=fail (attacker's IP), dkim=pass (original signature "
                "intact), dmarc=pass by DKIM alignment: the message is "
                "delivered despite the SPF failure.",
    },
    "09_forwarding": {
        "title": "Forwarding through a relay",
        "objective": "Show that forwarding breaks SPF but preserves DKIM.",
        "config": "AUTH_MODE=dmarc, p=reject. legit -> forwarder "
                  "172.28.0.20 -> receiver.",
        "note": "spf=fail because the receiver sees the forwarder's IP, "
                "dkim=pass because the signed content did not change, "
                "dmarc=pass by DKIM alignment.",
    },
    "10_all_correct": {
        "title": "Fully correct configuration",
        "objective": "Show that an authenticated and aligned message passes "
                     "despite a p=reject policy.",
        "config": "AUTH_MODE=dmarc, p=reject, SPF ip4:172.28.0.10, DKIM key "
                  "published correctly.",
        "note": "spf=pass, dkim=pass, dmarc=pass, delivered to the inbox.",
    },
}


def expected_normalised(expected: tuple) -> tuple:
    """EXPECTED stores the exit status as an int; the capture stores text."""
    return expected[:4] + (str(expected[4]),)


def find_eml(folder: Path) -> Path | None:
    hits: list[Path] = []
    for name in ("inbox", "quarantine", "rejected"):
        hits.extend(sorted((folder / name).glob("*.eml")))
    return hits[0] if hits else None


def parse_results(eml: Path) -> tuple[str, str, str]:
    text = eml.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"Authentication-Results:[^\n]*", text, re.I)
    if not match:
        return ("?", "?", "?")
    line = match.group(0)
    values = {}
    for key in ("spf", "dkim", "dmarc"):
        found = re.search(rf"\b{key}=([a-z0-9-]+)", line, re.I)
        values[key] = found.group(1).lower() if found else "?"
    return values["spf"], values["dkim"], values["dmarc"]


def header(message: str, name: str) -> str:
    found = re.search(rf"^{name}:[ \t]*(.*)$", message, re.I | re.M)
    return found.group(1).strip() if found else "-"


def observe(folder: Path) -> dict[str, str]:
    eml = find_eml(folder)
    observed = {"spf": "-", "dkim": "-", "dmarc": "-", "folder": "-",
                "exit": "?", "from": "-", "subject": "-", "d": "-", "eml": "-"}
    if eml is not None:
        text = eml.read_text(encoding="utf-8", errors="replace")
        spf, dkim, dmarc = parse_results(eml)
        observed.update(spf=spf, dkim=dkim, dmarc=dmarc)
        observed["from"] = header(text, "From")
        observed["subject"] = header(text, "Subject")
        signature = re.search(r"^DKIM-Signature:(.*)$", text, re.I | re.M | re.S)
        if signature:
            d = re.search(r"\bd=([^\s;]+)", signature.group(1))
            observed["d"] = d.group(1) if d else "-"
        for candidate in ("inbox", "quarantine", "rejected"):
            if any((folder / candidate).glob("*.eml")):
                observed["folder"] = candidate
                break
        observed["eml"] = str(eml.relative_to(folder))

    status_file = folder / "exit-status.txt"
    if status_file.exists():
        observed["exit"] = status_file.read_text().strip()
    return observed


def readme_for(name: str, folder: Path) -> tuple[str, bool]:
    info = INFO[name]
    expected = EXPECTED[name]
    observed = observe(folder)

    match = (observed["spf"], observed["dkim"], observed["dmarc"],
             observed["folder"], observed["exit"]) == expected_normalised(expected)

    command = "-"
    if (folder / "command.txt").exists():
        command = (folder / "command.txt").read_text(encoding="utf-8").strip()
    receiver = "-"
    if (folder / "receiver.log").exists():
        lines = [line for line in
                 (folder / "receiver.log").read_text(encoding="utf-8",
                                                     errors="replace").splitlines()
                 if "IP=" in line]
        if lines:
            receiver = lines[-1].strip()

    lines = [
        f"# {info['title']}",
        "",
        f"Scenario: `{name}`",
        "",
        f"**Objective**: {info['objective']}",
        "",
        f"**Configuration**: {info['config']}",
        "",
        "## Command",
        "",
        "```",
        command,
        "```",
        "",
        "## Expected",
        "",
        f"- `spf={expected[0]}` `dkim={expected[1]}` `dmarc={expected[2]}`",
        f"- delivered to: `{expected[3]}`",
        f"- sender exit status: `{expected[4]}`",
        "",
        "## Observed",
        "",
        f"- `spf={observed['spf']}` `dkim={observed['dkim']}` "
        f"`dmarc={observed['dmarc']}`",
        f"- delivered to: `{observed['folder']}` (`{observed['eml']}`)",
        f"- exit status: `{observed['exit']}`",
        f"- `From:` {observed['from']} - `Subject:` {observed['subject']}",
        f"- DKIM signing domain `d=`: {observed['d']}",
        "",
        "Receiver log line:",
        "",
        "```",
        receiver,
        "```",
        "",
        "## Verdict",
        "",
        f"**{'MATCH' if match else 'MISMATCH'}** - {info['note']}",
        "",
        "## Attachments",
        "",
    ]

    for artifact in ARTIFACTS:
        mark = "yes" if (folder / artifact).exists() else "**missing**"
        lines.append(f"- `{artifact}`: {mark}")
    for folder_name in ("inbox", "quarantine", "rejected"):
        count = len(list((folder / folder_name).glob("*.eml")))
        if count:
            lines.append(f"- `{folder_name}/`: {count} message(s)")

    return "\n".join(lines) + "\n", match


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-only", action="store_true",
                        help="only rewrite evidence/phase2/RESULTS.md")
    args = parser.parse_args()

    rows = []
    problems = []

    for name in EXPECTED:
        folder = EVIDENCE / name
        if not folder.is_dir():
            problems.append(f"{name}: evidence directory missing")
            rows.append((name, "-", "-", "-", "-", "-", "MISSING"))
            continue

        missing = [a for a in ARTIFACTS if not (folder / a).exists()]
        if missing:
            problems.append(f"{name}: artifacts missing {', '.join(missing)}")

        if not args.results_only:
            text, match = readme_for(name, folder)
            (folder / "README.md").write_text(text, encoding="utf-8")
        else:
            _, match = readme_for(name, folder)

        observed = observe(folder)
        rows.append((name, observed["spf"], observed["dkim"],
                     observed["dmarc"], observed["folder"],
                     observed["exit"], "OK" if match else "MISMATCH"))

        expected = expected_normalised(EXPECTED[name])
        if (observed["spf"], observed["dkim"], observed["dmarc"],
                observed["folder"], observed["exit"]) != expected:
            problems.append(
                f"{name}: expected {expected[:3]} in {expected[3]} "
                f"(code {expected[4]}), observed {observed['spf']}/"
                f"{observed['dkim']}/{observed['dmarc']} in "
                f"{observed['folder']} (code {observed['exit']})"
            )

    print(f"{'scenario':<26} {'spf':<6} {'dkim':<6} {'dmarc':<6} "
          f"{'destination':<12} {'exit':<5} verdict")
    print("-" * 80)
    for row in rows:
        print(f"{row[0]:<26} {row[1]:<6} {row[2]:<6} {row[3]:<6} "
              f"{row[4]:<12} {row[5]:<5} {row[6]}")

    lines = [
        "# Phase 2 — observed results",
        "",
        "Generated by `python3 tools/summarize.py`.",
        "",
        "| Scenario | SPF | DKIM | DMARC | Destination | Exit code | Verdict |",
        "|----------|-----|------|-------|-------------|-----------|---------|",
    ]
    for row in rows:
        lines.append(f"| `{row[0]}` | {row[1]} | {row[2]} | {row[3]} | "
                     f"{row[4]} | {row[5]} | {row[6]} |")

    lines += ["", "## Identity of each delivered message", ""]
    for name in EXPECTED:
        folder = EVIDENCE / name
        if not folder.is_dir():
            continue
        observed = observe(folder)
        lines.append(f"- **`{name}`** - From: `{observed['from']}` - "
                     f"Subject: `{observed['subject']}` - DKIM `d=`: "
                     f"`{observed['d']}`")

    if problems:
        lines += ["", "## Mismatches", ""]
        lines += [f"- {p}" for p in problems]

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "RESULTS.md").write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
    print(f"\nWrote {EVIDENCE / 'RESULTS.md'}")

    if problems:
        print(f"\n{len(problems)} mismatch(es) against the expected table:")
        for problem in problems:
            print(f"  - {problem}")
        return 1

    print("\nAll twelve scenarios match the expected table.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
