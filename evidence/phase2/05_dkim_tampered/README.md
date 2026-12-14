# Body modified after signing

Scenario: `05_dkim_tampered`

**Objective**: Show that any change to the body invalidates the signature (the body hash).

**Configuration**: AUTH_MODE=dkim. The body is signed, then replaced by --tamper before sending.

## Command

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem --tamper
```

## Expected

- `spf=none` `dkim=fail` `dmarc=none`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=none` `dkim=fail` `dmarc=none`
- delivered to: `inbox` (`inbox\c65076f0c5384c1ebfedba174d640c36.eml`)
- exit status: `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: victim.test

Receiver log line:

```
receiver  | IP=172.28.0.10 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=none DKIM=fail DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - dkim=fail although the signing domain is correct: only the body hash differs.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
