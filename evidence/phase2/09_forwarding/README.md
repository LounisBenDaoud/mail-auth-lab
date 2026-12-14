# Forwarding through a relay

Scenario: `09_forwarding`

**Objective**: Show that forwarding breaks SPF but preserves DKIM.

**Configuration**: AUTH_MODE=dmarc, p=reject. legit -> forwarder 172.28.0.20 -> receiver.

## Command

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem --via 172.28.0.20
```

## Expected

- `spf=fail` `dkim=pass` `dmarc=pass`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=fail` `dkim=pass` `dmarc=pass`
- delivered to: `inbox` (`inbox\24b454c3b4ed41359e399c1abca84e40.eml`)
- exit status: `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: victim.test

Receiver log line:

```
receiver  | IP=172.28.0.20 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=fail DKIM=pass DMARC=pass POLICY=reject DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - spf=fail because the receiver sees the forwarder's IP, dkim=pass because the signed content did not change, dmarc=pass by DKIM alignment.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
