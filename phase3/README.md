# Phase 3 — checks against the real world

The laboratory proves the mechanisms in isolation. This folder checks that the
same records exist in the wild, and that a published policy is what actually
protects a domain.

`dns_lookups.txt` is real output, produced by:

```bash
chmod +x phase3/lookup_public_dns.sh
./phase3/lookup_public_dns.sh | tee phase3/dns_lookups.txt
```

## What was observed

| Domain | SPF | DMARC | DKIM | Meaning |
|---|---|---|---|---|
| `gmail.com` | `v=spf1 redirect=_spf.google.com` | `p=none; sp=quarantine` | dynamic selectors | a properly authenticated message passes, but a spoofed one is only monitored — scenario 7a in real life |
| `paypal.com` | long `include:` chain, `~all` | `p=reject` | dynamic selectors | a spoofed message is refused outright — scenario 7c |
| `example.com` | `-all` | `p=reject; sp=reject; adkim=s; aspf=s` | several published selectors | strict alignment, so any unaligned message fails |

`example.com` publishes `adkim=s` and `aspf=s` — strict alignment. The
receiver in `app/receiver.py` compares domain names for exact equality, which
is already the strict behaviour for the domains this lab handles.

## Reading a public policy

| What you see | Interpretation | Equivalent in the laboratory |
|---|---|---|
| `p=none` | monitoring only, a spoofed message is delivered | scenario 7a |
| `p=quarantine` | the suspicious message is isolated | scenario 7b |
| `p=reject` | SMTP refusal | scenario 7c |
| `pct=50` | the policy applies to only half of the mail | a real limitation of DMARC |
| `sp=` differs from `p=` | separate policy for subdomains | a subdomain attack surface |
| no `_dmarc` record | SPF and DKIM are only advisory | scenarios 1 to 3 |
| no DKIM at all | alignment can only come from SPF, so forwarding breaks it | scenarios 8 and 9 |

## Web checks used while writing the report

- MXToolbox SuperTool → `SPF`, then `DMARC`
- dmarcian DMARC Inspector
- Google Admin Toolbox CheckMX

The screenshots taken during those checks are not part of the repository; the
DNS records above are the reproducible half.
