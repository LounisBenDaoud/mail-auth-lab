# Mail authentication laboratory — SPF, DKIM and DMARC

[![preflight](https://github.com/LounisBenDaoud/mail-auth-lab/actions/workflows/preflight.yml/badge.svg)](https://github.com/LounisBenDaoud/mail-auth-lab/actions/workflows/preflight.yml)

Twelve attack and defence scenarios on a five-container Docker lab: what SPF,
DKIM and DMARC each prove on their own, where each one fails, and what a
published policy actually changes.

Everything is local — the lab runs its own authoritative DNS server for two
domains (`victim.test`, `attacker.test`), a legitimate sender, an attacker, a
forwarding relay and a receiver that applies the checks. Every scenario is
captured with its command, the DNS records at the time, the receiver log, the
exit status and the delivered `.eml`; see [evidence/](evidence/).

## Architecture

```mermaid
flowchart LR
    subgraph lab["Isolated Docker network — 172.28.0.0/24"]
        attacker["attacker<br/>172.28.0.66<br/>spoofs the From header"]
        legit["legit<br/>172.28.0.10<br/>legitimate sender"]
        relay["forwarder<br/>172.28.0.20"]
        resolver["dns — CoreDNS<br/>172.28.0.2<br/>victim.test, attacker.test"]
        receiver["receiver<br/>172.28.0.30<br/>SPF / DKIM / DMARC"]
    end

    legit -->|"SMTP :2525"| receiver
    attacker -->|"SMTP :2525"| receiver
    legit --> relay
    relay --> receiver
    legit -.-> resolver
    attacker -.-> resolver
    receiver -.-> resolver
    receiver --> store["mail/inbox, quarantine or rejected"]
```

`legit` and `attacker` run the same image and the same `send.py`; only the
source IP, the envelope sender and the signing key differ. `receiver` resolves
every name through the lab's own CoreDNS, so the DNS answers are part of the
experiment rather than the internet.

## The twelve scenarios

| Scenario | What it shows | SPF | DKIM | DMARC | Delivered to |
|---|---|---|---|---|---|
| `01_no_protection` | SMTP accepts a spoofed `From` when nothing is checked | none | none | none | inbox |
| `02_spf_fail` | SPF spots an unauthorised sending IP | fail | none | none | inbox |
| `03_spf_pass_spoofed` | a valid SPF result says nothing about the visible `From` | pass | none | none | inbox |
| `04_valid_dkim` | a nominal end-to-end DKIM verification | none | pass | none | inbox |
| `05_dkim_tampered` | any change to the body breaks the signature | none | fail | none | inbox |
| `06_attacker_dkim` | a valid signature authenticates only the signing domain | none | pass | none | inbox |
| `07a_dmarc_none` | `p=none` monitors and still delivers | pass | pass | fail | inbox |
| `07b_dmarc_quarantine` | `p=quarantine` isolates the message | pass | pass | fail | quarantine |
| `07c_dmarc_reject` | `p=reject` refuses the message at SMTP time | pass | pass | fail | rejected |
| `08_replay` | DKIM does not stop a replay of a signed message | fail | pass | pass | inbox |
| `09_forwarding` | forwarding breaks SPF and preserves DKIM | fail | pass | pass | inbox |
| `10_all_correct` | an authenticated, aligned message passes a `reject` policy | pass | pass | pass | inbox |

`07c` is the only scenario where the sender exits non-zero: the receiver
answers `550 5.7.1 DMARC policy rejection`. The full comparison table is
generated into [evidence/phase2/RESULTS.md](evidence/phase2/RESULTS.md), and
each scenario folder explains expected vs observed.

## Quick start

Requirements: Docker Desktop (Compose v2), `bash` (Git Bash on Windows),
Python 3 and `openssl` on `PATH`.

```bash
git clone https://github.com/<you>/mail-auth-lab.git
cd mail-auth-lab

python3 tools/gen_keys.py      # keys/ is gitignored; this creates them and
                               # publishes p= in both DNS zones
docker compose up -d --build
./run_all.sh                   # the twelve captures, 5 to 10 minutes
```

What each step does:

| Command | Effect |
|---|---|
| `python3 tools/gen_keys.py` | generates the two RSA keypairs, rewrites `selector1._domainkey` in both zones and bumps the SOA serial |
| `docker compose up -d --build` | builds the app image and starts `dns`, `legit`, `forwarder`, `receiver` and `attacker` |
| `./run_all.sh` | writes `AUTH_MODE` into `.env`, recreates the receiver when it changes, rewrites the DMARC policy and serial, restarts CoreDNS, then captures every scenario |
| `./capture.sh <name> <command>` | captures one scenario on its own |
| `./reset.sh` | stops the containers, restores the committed `evidence/` and clears the mail spool |
| `python3 tools/preflight.py` | offline check of the zones, the keys and the decision logic — no Docker needed |

`run_all.sh` also accepts `--from 7` to resume from a scenario, `--only 7` to
run a single one, and `--dry` to print the plan without running anything.

### The 30-second version

If you do not want to sit through all twelve captures, two commands tell the
whole story — the same spoofed `From`, accepted while nothing checks it, then
stopped once DMARC says what to do:

```bash
./run_all.sh --only 1     # spoofed mail delivered: spf=none, dmarc=none
./run_all.sh --only 7     # same spoof: monitored (p=none), quarantined, then rejected with 550
```

`--only 7` runs 7a, 7b and 7c because they are one experiment under three
policies. Each run rewrites that scenario's folder under `evidence/`; run
`git checkout -- evidence/` to get the committed captures back.

## Receiver modes

`AUTH_MODE` decides what the receiver does with each message:

| Mode | Checks run | Rejects? |
|---|---|---|
| `none` | nothing | no |
| `spf` | SPF | no — the result is recorded |
| `dkim` | DKIM | no — the result is recorded |
| `dmarc` | SPF and DKIM, plus alignment with `From` | yes, according to the published policy |

Only `dmarc` applies the policy, which is what separates 7a, 7b and 7c from
each other. Alignment means the envelope domain (SPF) or the DKIM `d=` domain
must equal the visible `From` domain.

## Project layout

| Path | Role |
|---|---|
| `app/` | `send.py` (sender), `receiver.py` (SMTP wiring and checks), `auth.py` (header parsing and the DMARC decision, pure and tested), `forwarder.py` (relay), Dockerfile, pinned requirements |
| `tests/` | unit tests for `app/auth.py` — standard library only, no Docker, no packages |
| `dns/` | CoreDNS `Corefile` and the `victim.test` / `attacker.test` zones |
| `keys/` | DKIM keys — **not committed**, generated by `tools/gen_keys.py` |
| `mail/` | runtime spool: signed originals and delivered messages — **not committed** |
| `docker-compose.yml`, `.env` | the five containers, the 172.28.0.0/24 network, the active `AUTH_MODE` |
| `run_all.sh`, `capture.sh`, `reset.sh` | run the twelve scenarios / capture one / clean up after a run |
| `tools/` | `scenarios.py` (single source of truth for the twelve scenarios), key generation, offline preflight, summary, evidence packaging |
| `evidence/` | configuration snapshot, twelve scenario folders, offline preflight logs |
| `phase3/` | real-world DNS lookups of public domains |

## Offline checks and packaging

```bash
python3 -m unittest discover -s tests -v   # the receiver's logic, milliseconds
python3 tools/preflight.py              # records, keys, decision logic, expected table
python3 tools/summarize.py              # regenerates RESULTS.md and each scenario README
python3 tools/build_evidence_bundle.py  # refreshes the configuration snapshot and zips evidence/
python3 tools/package.py                # verifies everything and writes deliverables/evidence_bundle.zip
```

`tests/test_auth.py` covers the alignment rule, the `From` and DKIM header
parsing and the `none` / `quarantine` / `reject` decision. It needs nothing but
Python, so it runs anywhere — that is also what CI runs on every push.

`preflight.py` is the one to run after any change: it parses the zones,
checks that each published `p=` really is the public half of the key the
scenario signs with (by making and verifying a signature), and replays the
receiver's decision logic for all twelve scenarios.

## Corrections made while building the lab

The first full run failed in eight scenarios with `dkim=fail`: the `p=` values
in the zones were the wrong keys. Both states are kept for comparison in
`evidence/phase2/preflight_before_fix.txt` and `preflight_after_fix.txt`.

- DKIM keys republished in the SPKI format RFC 6376 expects, and checked by `tools/preflight.py`
- the `./mail` volume mounted on `legit`: without it the signed originals never reached the host, so the replay of scenario 8 was impossible
- `send.py` exits with status 1 when the receiver refuses (scenario 7c) and saves the original before sending
- `capture.sh` keeps only the receiver log lines produced by the current scenario
- Git Bash compatibility (`MSYS_NO_PATHCONV=1`) and DMARC rewriting without Python
- `tools/set_dmarc.py`: a 10-digit SOA serial and correct policy rewriting
- `get_dkim_txt()` accepts both `bytes` and `str` names from dkimpy

The report and the artefacts that were handed in are not part of this
repository.

## License

MIT — see [LICENSE](LICENSE).
