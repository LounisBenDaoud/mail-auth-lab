# Laboratoire d'authentification du courrier électronique

**SPF — DKIM — DMARC : douze scénarios d'usurpation et de défense, dans un laboratoire isolé sous Docker.**

Le laboratoire rejoue des scénarios d'usurpation d'expéditeur (usurpation, BEC,
rejeu, transfert) sur cinq conteneurs isolés et collecte pour chacun la trace
complète : commande exécutée, enregistrements DNS, sortie du récepteur, code de
retour et messages livrés.

Projet académique — filière Sécurité IT et Confiance Numérique (S3), 2026/2027.
Le rapport et les livrables remis ne font pas partie de ce dépôt.

## Contenu du dépôt

| Dossier / fichier | Rôle |
|---|---|
| `app/` | émetteur (`send.py`), récepteur SPF/DKIM/DMARC (`receiver.py`), relais (`forwarder.py`), image Docker |
| `dns/` | CoreDNS (`Corefile`) et les zones `victim.test` / `attacker.test` (SPF, DKIM, DMARC) |
| `keys/` | clés DKIM des deux domaines — **non versionnées** (voir ci-dessous) |
| `mail/` | spool de courrier : originaux signés (scénario 8) et messages livrés — **non versionné** |
| `docker-compose.yml`, `.env` | les 5 conteneurs, le réseau 172.28.0.0/24 et le mode d'authentification |
| `run_all.sh` | enchaîne les 12 scénarios (gestion de `.env`, de la politique DMARC et du serial SOA) |
| `capture.sh` | capture l'épreuve d'un seul scénario dans `evidence/phase2/` |
| `tools/` | vérification hors-ligne, synthèse des scénarios, paquet de preuves |
| `evidence/` | dossier de preuves : configuration, 12 scénarios, vérifications réelles |
| `phase3/` | vérifications en conditions réelles (Gmail, Mail-tester, dmarcian) |

## Prérequis

* Docker Desktop (ou tout moteur Compose v2)
* `bash` (Git Bash convient sous Windows)
* Python 3 pour `tools/`

## Lancer le laboratoire

```bash
docker compose up -d --build
./run_all.sh        # 12 scénarios, 5 à 10 minutes
```

Le mode d'authentification du récepteur se lit dans `.env` (`AUTH_MODE`).
`run_all.sh` l'écrit pour chaque scénario, recrée le conteneur quand le mode
change, met à jour la politique DMARC et le serial SOA, puis redémarre CoreDNS.

Pour capturer un scénario à la fois :

```bash
./capture.sh <nom_du_scénario> <commande>
```

## Clés du laboratoire

`keys/` n'est pas versionné : ce sont des clés privées, même de laboratoire. Les
enregistrements publiés dans les zones DNS figurent dans
`evidence/configuration/dns/zones/`.

Régénérer un couple de clés (et republier la valeur `p=` dans la zone
correspondante) :

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/victim_private.pem
openssl rsa -in keys/victim_private.pem -pubout -out keys/victim_public.pem
openssl rsa -in keys/victim_private.pem -pubout -outform DER | base64 -w0
```

## Vérifier et reconstruire

```bash
python tools/preflight.py               # hors-ligne : clés, zones, décision DMARC
python tools/summarize.py               # tableaux attendu/observé et README par scénario
python tools/build_evidence_bundle.py   # index et archive des preuves
python tools/package.py                 # vérifie l'ensemble et écrit livrables/
```

## Corrections apportées au laboratoire

Avant correction, les clés DKIM publiées dans les zones DNS ne correspondaient
pas aux clés de signature : huit scénarios échouaient (`dkim=fail`). Les deux
états sont conservés dans `evidence/phase2/preflight_before_fix.txt` et
`preflight_after_fix.txt`.

* clés DKIM republiées au bon format SPKI (RFC 6376), vérifiées par `tools/preflight.py`
* volume `./mail` monté sur `legit` : sans lui, le rejeu du scénario 8 était impossible
* `send.py` retourne 1 quand le récepteur refuse (scénario 7c) et sauvegarde l'original avant l'envoi
* `capture.sh` n'enregistre que les lignes de journal produites par le scénario courant
* compatibilité Git Bash (`MSYS_NO_PATHCONV=1`) et réécriture des politiques DMARC sans Python
* `tools/set_dmarc.py` : serial SOA à 10 chiffres et politique DMARC réécrite correctement
* récepteur : `get_dkim_txt()` accepte les noms `bytes` et `str`
