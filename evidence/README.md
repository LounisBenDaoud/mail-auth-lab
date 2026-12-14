# Dossier de preuves — laboratoire SPF, DKIM et DMARC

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
| `01_no_protection` | Aucune protection, From falsifie | `none` | `none` | `none` | `inbox` | OK   |
| `02_spf_fail` | Echec SPF | `fail` | `none` | `none` | `inbox` | OK   |
| `03_spf_pass_spoofed` | SPF reussi, From usurpe | `pass` | `none` | `none` | `inbox` | OK   |
| `04_valid_dkim` | Signature DKIM valide | `none` | `pass` | `none` | `inbox` | OK   |
| `05_dkim_tampered` | Corps modifie apres signature | `none` | `fail` | `none` | `inbox` | OK   |
| `06_attacker_dkim` | DKIM valide signe par l'attaquant | `none` | `pass` | `none` | `inbox` | OK   |
| `07a_dmarc_none` | DMARC p=none | `pass` | `pass` | `fail` | `inbox` | OK   |
| `07b_dmarc_quarantine` | DMARC p=quarantine | `pass` | `pass` | `fail` | `quarantine` | OK   |
| `07c_dmarc_reject` | DMARC p=reject | `pass` | `pass` | `fail` | `rejected` | OK   |
| `08_replay` | Rejeu d'un message signe | `fail` | `pass` | `pass` | `inbox` | OK   |
| `09_forwarding` | Transfert via forwarder | `fail` | `pass` | `pass` | `inbox` | OK   |
| `10_all_correct` | Configuration entierement correcte | `pass` | `pass` | `pass` | `inbox` | OK   |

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
