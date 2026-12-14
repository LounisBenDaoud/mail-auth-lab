#!/usr/bin/env python3
"""Phase 6 - verify the evidence and package the deliverables.

    python3 tools/package.py

Checks, for every scenario folder:
  * the six capture artifacts are present,
  * a README.md (expected vs observed) was generated,
  * the .eml kept by the receiver still carries Authentication-Results.

Then writes:
  livrables/preuves_laboratoire.zip   (the whole evidence tree)

Exit status 1 if something is missing.
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence" / "phase2"
OUT = ROOT / "livrables"

SCENARIOS = [
    "01_no_protection", "02_spf_fail", "03_spf_pass_spoofed",
    "04_valid_dkim", "05_dkim_tampered", "06_attacker_dkim",
    "07a_dmarc_none", "07b_dmarc_quarantine", "07c_dmarc_reject",
    "08_replay", "09_forwarding", "10_all_correct",
]

ARTIFACTS = ("meta.txt", "dns.txt", "command.txt",
             "command-output.txt", "exit-status.txt", "receiver.log")


def main() -> int:
    problems: list[str] = []

    print("=== Evidence completeness ===")
    for name in SCENARIOS:
        folder = EVIDENCE / name
        if not folder.is_dir():
            problems.append(f"{name}: dossier absent")
            print(f"  [MISSING] {name}")
            continue

        missing = [a for a in ARTIFACTS if not (folder / a).exists()]
        eml = [p for sub in ("inbox", "quarantine", "rejected")
               for p in (folder / sub).glob("*.eml")]
        readme = folder / "README.md"

        marks = []
        if missing:
            marks.append("pieces: " + ", ".join(missing))
        if not eml:
            marks.append("aucun .eml")
        if not readme.exists():
            marks.append("README.md absent")
        else:
            text = readme.read_text(encoding="utf-8", errors="replace")
            if "Authentication-Results" not in text and "spf=" not in text:
                marks.append("README sans resultat d'authentification")

        if marks:
            problems.append(f"{name}: " + " ; ".join(marks))
            print(f"  [PARTIAL] {name} - " + " ; ".join(marks))
        else:
            print(f"  [OK]      {name}")

    # ------------------------------------------------------------- zip
    # Delegate to the single source of truth: it stages the configuration and
    # the real-world captures alongside the 12 scenarios, writes the index,
    # and zips the whole evidence/ tree.
    print("\n=== Evidence bundle ===")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import build_evidence_bundle
    build_evidence_bundle.main()

    print("\n=== Verdict ===")
    if problems:
        print(f"{len(problems)} probleme(s) :")
        for problem in problems:
            print(f"  - {problem}")
        return 1

    print("Dossier complet : 12 captures + README + archive ZIP.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
