# Phase 2 - resultats observes

Genere par `python3 tools/summarize.py`.

| Scenario | SPF | DKIM | DMARC | Dossier | Code sortie | Verdict |
|----------|-----|------|-------|---------|-------------|---------|
| `01_no_protection` | none | none | none | inbox | 0 | OK |
| `02_spf_fail` | fail | none | none | inbox | 0 | OK |
| `03_spf_pass_spoofed` | pass | none | none | inbox | 0 | OK |
| `04_valid_dkim` | none | pass | none | inbox | 0 | OK |
| `05_dkim_tampered` | none | fail | none | inbox | 0 | OK |
| `06_attacker_dkim` | none | pass | none | inbox | 0 | OK |
| `07a_dmarc_none` | pass | pass | fail | inbox | 0 | OK |
| `07b_dmarc_quarantine` | pass | pass | fail | quarantine | 0 | OK |
| `07c_dmarc_reject` | pass | pass | fail | rejected | 1 | OK |
| `08_replay` | fail | pass | pass | inbox | 0 | OK |
| `09_forwarding` | fail | pass | pass | inbox | 0 | OK |
| `10_all_correct` | pass | pass | pass | inbox | 0 | OK |

## Identite de chaque message livre

- **`01_no_protection`** - From: `ceo@victim.test` - Subject: `Urgent payment request` - DKIM `d=`: `-`
- **`02_spf_fail`** - From: `ceo@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `-`
- **`03_spf_pass_spoofed`** - From: `ceo@victim.test` - Subject: `Invoice approval` - DKIM `d=`: `-`
- **`04_valid_dkim`** - From: `alice@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `victim.test`
- **`05_dkim_tampered`** - From: `alice@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `victim.test`
- **`06_attacker_dkim`** - From: `ceo@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `attacker.test`
- **`07a_dmarc_none`** - From: `ceo@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `attacker.test`
- **`07b_dmarc_quarantine`** - From: `ceo@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `attacker.test`
- **`07c_dmarc_reject`** - From: `ceo@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `attacker.test`
- **`08_replay`** - From: `alice@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `victim.test`
- **`09_forwarding`** - From: `alice@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `victim.test`
- **`10_all_correct`** - From: `alice@victim.test` - Subject: `Mail authentication laboratory` - DKIM `d=`: `victim.test`
