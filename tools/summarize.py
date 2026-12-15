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

# Allow `python3 tools/summarize.py` from anywhere.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import scenarios  # noqa: E402  (same directory)

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence" / "phase2"

ARTIFACTS = ("meta.txt", "dns.txt", "command.txt",
             "command-output.txt", "exit-status.txt", "receiver.log")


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


def readme_for(scenario: scenarios.Scenario, folder: Path) -> tuple[str, bool]:
    expected = scenario.expected
    observed = observe(folder)

    match = (observed["spf"], observed["dkim"], observed["dmarc"],
             observed["folder"], observed["exit"]) == expected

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
        f"# {scenario.title}",
        "",
        f"Scenario: `{scenario.folder}`",
        "",
        f"**Objective**: {scenario.objective}",
        "",
        f"**Configuration**: {scenario.config}",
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
        f"**{'MATCH' if match else 'MISMATCH'}** - {scenario.note}",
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

    for scenario in scenarios.SCENARIOS:
        name = scenario.folder
        folder = EVIDENCE / name
        if not folder.is_dir():
            problems.append(f"{name}: evidence directory missing")
            rows.append((name, "-", "-", "-", "-", "-", "MISSING"))
            continue

        missing = [a for a in ARTIFACTS if not (folder / a).exists()]
        if missing:
            problems.append(f"{name}: artifacts missing {', '.join(missing)}")

        if not args.results_only:
            text, match = readme_for(scenario, folder)
            (folder / "README.md").write_text(text, encoding="utf-8")
        else:
            _, match = readme_for(scenario, folder)

        observed = observe(folder)
        rows.append((name, observed["spf"], observed["dkim"],
                     observed["dmarc"], observed["folder"],
                     observed["exit"], "OK" if match else "MISMATCH"))

        expected = scenario.expected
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
    for scenario in scenarios.SCENARIOS:
        name = scenario.folder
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
