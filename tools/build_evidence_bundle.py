#!/usr/bin/env python3
"""Assemble the complete evidence bundle required by the assignment.

The brief asks for "un dossier de preuves : configurations et captures par
scénario". A bare set of .eml files does not answer that, so this script
stages three things under evidence/ and zips the lot:

    evidence/phase2/          12 scenarios: command, DNS, output, exit status,
                              receiver log, delivered .eml, README
    evidence/phase3/          real-world captures (Gmail, Mail-tester, dmarcian)
                              plus the public DNS lookup output
    evidence/configuration/   the laboratory itself: compose file, sources,
                              DNS zones, .env, runner scripts

and writes evidence/README.md as the index a grader reads first.

    python3 tools/build_evidence_bundle.py
"""

from __future__ import annotations

import re
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"
OUT = ROOT / "livrables"
ZIP_NAME = "preuves_laboratoire.zip"

CONFIG_FILES = [
    "docker-compose.yml",
    ".env",
    "run_all.sh",
    "capture.sh",
    "app/receiver.py",
    "app/send.py",
    "app/forwarder.py",
    "app/Dockerfile",
    "app/requirements.txt",
    "dns/Corefile",
    "dns/zones/victim.test.db",
    "dns/zones/attacker.test.db",
]

SCENARIOS = [
    ("01_no_protection", "Aucune protection, From falsifie",
     "none", "none", "none", "inbox"),
    ("02_spf_fail", "Echec SPF",
     "fail", "none", "none", "inbox"),
    ("03_spf_pass_spoofed", "SPF reussi, From usurpe",
     "pass", "none", "none", "inbox"),
    ("04_valid_dkim", "Signature DKIM valide",
     "none", "pass", "none", "inbox"),
    ("05_dkim_tampered", "Corps modifie apres signature",
     "none", "fail", "none", "inbox"),
    ("06_attacker_dkim", "DKIM valide signe par l'attaquant",
     "none", "pass", "none", "inbox"),
    ("07a_dmarc_none", "DMARC p=none",
     "pass", "pass", "fail", "inbox"),
    ("07b_dmarc_quarantine", "DMARC p=quarantine",
     "pass", "pass", "fail", "quarantine"),
    ("07c_dmarc_reject", "DMARC p=reject",
     "pass", "pass", "fail", "rejected"),
    ("08_replay", "Rejeu d'un message signe",
     "fail", "pass", "pass", "inbox"),
    ("09_forwarding", "Transfert via forwarder",
     "fail", "pass", "pass", "inbox"),
    ("10_all_correct", "Configuration entierement correcte",
     "pass", "pass", "pass", "inbox"),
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

    (target / "LISEZ-MOI.md").write_text(
        "# Configuration du laboratoire\n\n"
        "Copie exacte des fichiers qui definissent l'environnement, au moment\n"
        "de l'execution des scenarios.\n\n"
        "| Fichier | Role |\n|---|---|\n"
        "| `docker-compose.yml` | cinq conteneurs, reseau 172.28.0.0/24, volumes |\n"
        "| `.env` | mode d'authentification actif (`AUTH_MODE`) |\n"
        "| `dns/zones/*.db` | enregistrements SPF, DKIM et DMARC des deux domaines |\n"
        "| `dns/Corefile` | serveur CoreDNS faisant autorite pour les deux zones |\n"
        "| `app/receiver.py` | recepteur SMTP : SPF, DKIM, alignement DMARC, politique |\n"
        "| `app/send.py` | emetteur : enveloppe, From, signature DKIM, `--tamper`, `--replay` |\n"
        "| `app/forwarder.py` | relais SMTP utilise par le scenario 9 |\n"
        "| `run_all.sh` | enchaine les douze captures, gere `.env` et le serial SOA |\n"
        "| `capture.sh` | collecte les preuves d'un scenario |\n",
        encoding="utf-8",
    )
    return copied


def stage_phase3() -> int:
    """Copy the real-world captures next to the lab evidence."""
    source = ROOT / "phase3"
    target = EVIDENCE / "phase3"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)

    count = 0
    for name in ("README.md", "dns_lookups.txt"):
        if (source / name).exists():
            shutil.copy2(source / name, target / name)
            count += 1

    captures = source / "captures"
    if captures.is_dir():
        (target / "captures").mkdir(exist_ok=True)
        for image in sorted(captures.glob("*.png")):
            if image.name.endswith("_trim.png"):
                continue
            shutil.copy2(image, target / "captures" / image.name)
            count += 1
    return count


def write_index() -> None:
    rows = []
    for name, title, spf, dkim, dmarc, folder in SCENARIOS:
        status = "OK  "
        folder_path = EVIDENCE / "phase2" / name
        if not folder_path.is_dir():
            status = "MANQUANT"
        rows.append(f"| `{name}` | {title} | `{spf}` | `{dkim}` | `{dmarc}` "
                    f"| `{folder}` | {status} |")

    index = f"""# Dossier de preuves — laboratoire SPF, DKIM et DMARC

Ce dossier accompagne le rapport `Rapport_lab_authentification.pdf`.

## 1. Configuration du laboratoire — `configuration/`

Les fichiers qui definissent l'environnement experimental (voir
`configuration/LISEZ-MOI.md`) : `docker-compose.yml`, le fichier `.env` qui
selectionne le mode d'authentification, les zones DNS (`SPF`, `DKIM`, `DMARC`),
le recepteur, l'emetteur, le relais et les scripts de capture.

## 2. Scenarios — `phase2/`

Douze dossiers, un par scenario. Chacun contient :

| Fichier | Contenu |
|---|---|
| `meta.txt` | scenario, horodatage, `AUTH_MODE` lu par le conteneur, politique DMARC, serial SOA |
| `command.txt` | la commande exacte executee |
| `command-output.txt` | sa sortie, y compris le refus `550` du scenario 7c |
| `exit-status.txt` | code de sortie de l'emetteur (`1` pour 7c) |
| `dns.txt` | les enregistrements SPF, DKIM et DMARC au moment du test |
| `receiver.log` | uniquement les lignes produites par ce scenario |
| `inbox/`, `quarantine/`, `rejected/` | le message tel que livre, avec son en-tete `Authentication-Results` |
| `README.md` | attendu vs observe, verdict et interpretation |

| Scenario | Intitule | SPF | DKIM | DMARC | Livraison | Dossier |
|---|---|---|---|---|---|---|
{chr(10).join(rows)}

Synthese : `phase2/RESULTS.md`.

## 3. Verification hors-ligne — `phase2/preflight_*.txt`

`preflight_before_fix.txt` montre ce que produisait la configuration initiale
(cles DKIM publiees erronees : huit scenarios en echec) et
`preflight_after_fix.txt` la configuration corrigee. Utile pour la section
« erreurs corrigees » du rapport.

## 4. Verifications reelles — `phase3/`

`dns_lookups.txt` (enregistrements SPF et DMARC de trois domaines publics) et
`captures/` : Gmail « Afficher l'original », rapport Mail-tester, inspecteur
DMARC de dmarcian.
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
    print(f"  configuration: {config} fichiers")
    phase3 = stage_phase3()
    print(f"  phase3: {phase3} fichiers")
    write_index()
    print("  index: evidence/README.md")

    archive = build_zip()
    size = archive.stat().st_size / 1024

    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
    scenarios = {name.split("/")[2] for name in names
                 if name.startswith("evidence/phase2/") and "/" in name[17:]}
    print(f"\n{archive.relative_to(ROOT)} — {size:.0f} Ko, {len(names)} fichiers")
    print(f"  scenarios    : {len(scenarios)}")
    print(f"  configuration: {sum(1 for n in names if n.startswith('evidence/configuration/'))} fichiers")
    print(f"  phase3       : {sum(1 for n in names if n.startswith('evidence/phase3/'))} fichiers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
