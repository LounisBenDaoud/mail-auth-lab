# Valid DKIM signed by the attacker's domain

Scenario: `06_attacker_dkim`

**Objective**: Show that a valid DKIM signature authenticates only the signing domain, never the From address.

**Configuration**: AUTH_MODE=dkim. d=attacker.test signed with /keys/attacker_private.pem, From ceo@victim.test.

## Command

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Expected

- `spf=none` `dkim=pass` `dmarc=none`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=none` `dkim=pass` `dmarc=none`
- delivered to: `inbox` (`inbox\24efd6f90c004086bbb1e5d550731e26.eml`)
- exit status: `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: attacker.test

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=none DKIM=pass DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - dkim=pass but d=attacker.test does not align with victim.test: DMARC would reject this message.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
