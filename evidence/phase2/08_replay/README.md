# Replay of a legitimately signed message

Scenario: `08_replay`

**Objective**: Show that DKIM does not protect against replay: a valid signature stays valid when the message is resent.

**Configuration**: AUTH_MODE=dmarc, p=reject. The attacker resends the original .eml of scenario 4, changing only the envelope.

## Command

```
$ docker compose exec attacker python send.py --replay /mail/outgoing/scenario04_valid_dkim.eml --envelope-from alice@victim.test --to replay@receiver.test
```

## Expected

- `spf=fail` `dkim=pass` `dmarc=pass`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=fail` `dkim=pass` `dmarc=pass`
- delivered to: `inbox` (`inbox\28f448c892d44d56aed18ac835dc7d01.eml`)
- exit status: `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: victim.test

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=fail DKIM=pass DMARC=pass POLICY=reject DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - spf=fail (attacker's IP), dkim=pass (original signature intact), dmarc=pass by DKIM alignment: the message is delivered despite the SPF failure.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
