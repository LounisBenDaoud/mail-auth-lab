# Evidence bundle — SPF, DKIM and DMARC laboratory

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
| `01_no_protection` | No protection, spoofed From | `none` | `none` | `none` | `inbox` | OK   |
| `02_spf_fail` | SPF failure | `fail` | `none` | `none` | `inbox` | OK   |
| `03_spf_pass_spoofed` | SPF pass with a spoofed From | `pass` | `none` | `none` | `inbox` | OK   |
| `04_valid_dkim` | Valid DKIM signature | `none` | `pass` | `none` | `inbox` | OK   |
| `05_dkim_tampered` | Body modified after signing | `none` | `fail` | `none` | `inbox` | OK   |
| `06_attacker_dkim` | Valid DKIM signed by the attacker's domain | `none` | `pass` | `none` | `inbox` | OK   |
| `07a_dmarc_none` | DMARC p=none | `pass` | `pass` | `fail` | `inbox` | OK   |
| `07b_dmarc_quarantine` | DMARC p=quarantine | `pass` | `pass` | `fail` | `quarantine` | OK   |
| `07c_dmarc_reject` | DMARC p=reject | `pass` | `pass` | `fail` | `rejected` | OK   |
| `08_replay` | Replay of a legitimately signed message | `fail` | `pass` | `pass` | `inbox` | OK   |
| `09_forwarding` | Forwarding through a relay | `fail` | `pass` | `pass` | `inbox` | OK   |
| `10_all_correct` | Fully correct configuration | `pass` | `pass` | `pass` | `inbox` | OK   |

Summary: `phase2/RESULTS.md`.

## 3. Offline verification — `phase2/preflight_*.txt`

`preflight_before_fix.txt` shows what the original configuration produced
(wrong DKIM keys published: eight scenarios failing) and
`preflight_after_fix.txt` the corrected configuration.

## 4. Real-world checks — `../phase3/`

`dns_lookups.txt` holds the SPF, DKIM and DMARC records of three public
domains, produced by `../phase3/lookup_public_dns.sh`.
