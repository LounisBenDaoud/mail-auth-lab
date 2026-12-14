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
        "titre": "Aucune protection, adresse From falsifiee",
        "objectif": "Montrer que SMTP accepte un expediteur visible falsifie "
                    "quand aucune verification n'est activee.",
        "config": "AUTH_MODE=none. Aucun controle SPF, DKIM ou DMARC.",
        "lecture": "Le message arrive en boite de reception avec "
                   "spf=none, dkim=none, dmarc=none. L'adresse affichee est "
                   "ceo@victim.test alors que l'expediteur d'enveloppe est "
                   "attacker@attacker.test.",
    },
    "02_spf_fail": {
        "titre": "Echec SPF",
        "objectif": "Montrer que SPF identifie une IP d'envoi non autorisee "
                    "pour le domaine de l'expediteur d'enveloppe.",
        "config": "AUTH_MODE=spf. victim.test autorise uniquement "
                  "ip4:172.28.0.10 ; l'attaquant emet depuis 172.28.0.66.",
        "lecture": "spf=fail, dkim=none, dmarc=none. Le message est tout de "
                   "meme accepte : le mode SPF enregistre le resultat sans "
                   "appliquer de rejet.",
    },
    "03_spf_pass_spoofed": {
        "titre": "SPF en succes avec un From falsifie",
        "objectif": "Montrer qu'un SPF valide ne garantit pas l'authenticite "
                    "de l'adresse From visible.",
        "config": "AUTH_MODE=spf. MAIL FROM attacker@attacker.test (autorise "
                  "par le SPF de attacker.test), From ceo@victim.test.",
        "lecture": "spf=pass mais les domaines d'enveloppe et d'en-tete "
                   "different. C'est precisement ce que DMARC corrige avec "
                   "l'alignement.",
    },
    "04_valid_dkim": {
        "titre": "Signature DKIM valide",
        "objectif": "Montrer une verification DKIM nominale de bout en bout.",
        "config": "AUTH_MODE=dkim. Envoi depuis legit (172.28.0.10), signature "
                  "d=victim.test, s=selector1, cle /keys/victim_private.pem, "
                  "cle publique publiee dans selector1._domainkey.victim.test.",
        "lecture": "dkim=pass. La signature couvre from, to et subject et le "
                   "hash du corps correspond : la cle publique publiee est "
                   "bien la moitie publique de la cle de signature.",
    },
    "05_dkim_tampered": {
        "titre": "Corps modifie apres signature",
        "objectif": "Montrer que toute modification du corps invalide la "
                    "signature (hash du corps).",
        "config": "AUTH_MODE=dkim. Le corps est signe puis remplace par "
                  "--tamper avant l'envoi.",
        "lecture": "dkim=fail alors que le domaine signataire est correct : "
                   "seul le hash du corps differe.",
    },
    "06_attacker_dkim": {
        "titre": "DKIM valide signe par le domaine de l'attaquant",
        "objectif": "Montrer qu'une signature DKIM valide n'authentifie que le "
                    "domaine signataire, pas l'adresse From.",
        "config": "AUTH_MODE=dkim. d=attacker.test signe avec "
                  "/keys/attacker_private.pem, From ceo@victim.test.",
        "lecture": "dkim=pass mais d=attacker.test ne s'aligne pas avec "
                   "victim.test : DMARC rejettera ce message.",
    },
    "07a_dmarc_none": {
        "titre": "DMARC p=none",
        "objectif": "Observer la politique de surveillance : le message non "
                    "aligne est accepte mais journalise.",
        "config": "AUTH_MODE=dmarc, _dmarc.victim.test = p=none. Attaque "
                  "identique aux scenarios 3 et 6 combinees.",
        "lecture": "spf=pass, dkim=pass, dmarc=fail, livraison en inbox.",
    },
    "07b_dmarc_quarantine": {
        "titre": "DMARC p=quarantine",
        "objectif": "Verifier que la politique quarantaine isole le message.",
        "config": "AUTH_MODE=dmarc, _dmarc.victim.test = p=quarantine, "
                  "serial SOA incremente.",
        "lecture": "spf=pass, dkim=pass, dmarc=fail, message deplace dans "
                   "mail/quarantine/.",
    },
    "07c_dmarc_reject": {
        "titre": "DMARC p=reject",
        "objectif": "Verifier que la politique rejet provoque un refus SMTP.",
        "config": "AUTH_MODE=dmarc, _dmarc.victim.test = p=reject, serial SOA "
                  "incremente.",
        "lecture": "spf=pass, dkim=pass, dmarc=fail, reponse "
                   "550 5.7.1 DMARC policy rejection et code de sortie 1 cote "
                   "expediteur. La copie annotée reste dans mail/rejected/.",
    },
    "08_replay": {
        "titre": "Rejeu d'un message signe legitime",
        "objectif": "Montrer que DKIM ne protege pas contre le rejeu : une "
                    "signature valide reste valide quand on renvoie le message.",
        "config": "AUTH_MODE=dmarc, p=reject. L'attaquant renvoie le .eml "
                  "original du scenario 4 en changeant seulement l'enveloppe.",
        "lecture": "spf=fail (IP de l'attaquant), dkim=pass (signature "
                   "d'origine intacte), dmarc=pass par alignement DKIM : le "
                   "message est delivre malgre SPF en echec.",
    },
    "09_forwarding": {
        "titre": "Transfert (forwarding)",
        "objectif": "Montrer que le transfert casse SPF mais preserve DKIM.",
        "config": "AUTH_MODE=dmarc, p=reject. legit -> forwarder "
                  "172.28.0.20 -> receiver.",
        "lecture": "spf=fail car le recepteur voit l'IP du forwarder, "
                   "dkim=pass car le contenu signe n'a pas change, "
                   "dmarc=pass par alignement DKIM.",
    },
    "10_all_correct": {
        "titre": "Configuration entièrement correcte",
        "objectif": "Montrer qu'un message authentifie et aligne passe malgre "
                    "une politique p=reject.",
        "config": "AUTH_MODE=dmarc, p=reject, SPF ip4:172.28.0.10, cle DKIM "
                  "publiee correctement.",
        "lecture": "spf=pass, dkim=pass, dmarc=pass, livraison en inbox.",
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
        f"# {name.replace('_', ' ').title()}",
        "",
        f"**Titre** : {info['titre']}",
        "",
        f"**Objectif** : {info['objectif']}",
        "",
        f"**Configuration** : {info['config']}",
        "",
        "## Commande",
        "",
        "```",
        command,
        "```",
        "",
        "## Attendu",
        "",
        f"- `spf={expected[0]}` `dkim={expected[1]}` `dmarc={expected[2]}`",
        f"- livraison : `{expected[3]}`",
        f"- code de sortie de l'expediteur : `{expected[4]}`",
        "",
        "## Observé",
        "",
        f"- `spf={observed['spf']}` `dkim={observed['dkim']}` "
        f"`dmarc={observed['dmarc']}`",
        f"- livraison : `{observed['folder']}` "
        f"(`{observed['eml']}`)",
        f"- code de sortie : `{observed['exit']}`",
        f"- `From:` {observed['from']} - `Subject:` {observed['subject']}",
        f"- domaine signataire DKIM `d=` : {observed['d']}",
        "",
        "Ligne de journal du recepteur :",
        "",
        "```",
        receiver,
        "```",
        "",
        "## Verdict",
        "",
        f"**{'CONFORME' if match else 'ECART'}** - {info['lecture']}",
        "",
        "## Pieces jointes",
        "",
    ]

    for artifact in ARTIFACTS:
        mark = "oui" if (folder / artifact).exists() else "**manquant**"
        lines.append(f"- `{artifact}` : {mark}")
    for folder_name in ("inbox", "quarantine", "rejected"):
        count = len(list((folder / folder_name).glob("*.eml")))
        if count:
            lines.append(f"- `{folder_name}/` : {count} message(s)")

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
            problems.append(f"{name}: dossier d'evidence absent")
            rows.append((name, "-", "-", "-", "-", "-", "MANQUANT"))
            continue

        missing = [a for a in ARTIFACTS if not (folder / a).exists()]
        if missing:
            problems.append(f"{name}: pieces manquantes {', '.join(missing)}")

        if not args.results_only:
            text, match = readme_for(name, folder)
            (folder / "README.md").write_text(text, encoding="utf-8")
        else:
            _, match = readme_for(name, folder)

        observed = observe(folder)
        rows.append((name, observed["spf"], observed["dkim"],
                     observed["dmarc"], observed["folder"],
                     observed["exit"], "OK" if match else "ECART"))

        expected = expected_normalised(EXPECTED[name])
        if (observed["spf"], observed["dkim"], observed["dmarc"],
                observed["folder"], observed["exit"]) != expected:
            problems.append(
                f"{name}: attendu {expected[:3]} dans {expected[3]} "
                f"(code {expected[4]}), observe {observed['spf']}/"
                f"{observed['dkim']}/{observed['dmarc']} dans "
                f"{observed['folder']} (code {observed['exit']})"
            )

    print(f"{'scenario':<26} {'spf':<6} {'dkim':<6} {'dmarc':<6} "
          f"{'dossier':<12} {'code':<5} verdict")
    print("-" * 80)
    for row in rows:
        print(f"{row[0]:<26} {row[1]:<6} {row[2]:<6} {row[3]:<6} "
              f"{row[4]:<12} {row[5]:<5} {row[6]}")

    lines = [
        "# Phase 2 - resultats observes",
        "",
        "Genere par `python3 tools/summarize.py`.",
        "",
        "| Scenario | SPF | DKIM | DMARC | Dossier | Code sortie | Verdict |",
        "|----------|-----|------|-------|---------|-------------|---------|",
    ]
    for row in rows:
        lines.append(f"| `{row[0]}` | {row[1]} | {row[2]} | {row[3]} | "
                     f"{row[4]} | {row[5]} | {row[6]} |")

    lines += ["", "## Identite de chaque message livre", ""]
    for name in EXPECTED:
        folder = EVIDENCE / name
        if not folder.is_dir():
            continue
        observed = observe(folder)
        lines.append(f"- **`{name}`** - From: `{observed['from']}` - "
                     f"Subject: `{observed['subject']}` - DKIM `d=`: "
                     f"`{observed['d']}`")

    if problems:
        lines += ["", "## Ecarts", ""]
        lines += [f"- {p}" for p in problems]

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "RESULTS.md").write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
    print(f"\nEcrit {EVIDENCE / 'RESULTS.md'}")

    if problems:
        print(f"\n{len(problems)} ecart(s) par rapport au tableau attendu :")
        for problem in problems:
            print(f"  - {problem}")
        return 1

    print("\nTous les scenarios sont conformes au tableau attendu.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
