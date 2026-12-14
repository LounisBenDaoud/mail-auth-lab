# No protection, spoofed From

Scenario: `01_no_protection`

**Objective**: Show that SMTP accepts a spoofed visible sender when no check is enabled.

**Configuration**: AUTH_MODE=none. No SPF, DKIM or DMARC check at all.

## Command

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --subject Urgent\ payment\ request --body Please\ process\ this\ payment\ immediately.
```

## Expected

- `spf=none` `dkim=none` `dmarc=none`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=none` `dkim=none` `dmarc=none`
- delivered to: `inbox` (`inbox\cc0490eb5ada49a6906bad942fc42505.eml`)
- exit status: `0`
- `From:` ceo@victim.test - `Subject:` Urgent payment request
- DKIM signing domain `d=`: -

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=none DKIM=none DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - The message lands in the inbox with spf=none, dkim=none, dmarc=none. The displayed address is ceo@victim.test while the envelope sender is attacker@attacker.test.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
