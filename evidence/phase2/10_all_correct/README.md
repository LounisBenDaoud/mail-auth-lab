# Fully correct configuration

Scenario: `10_all_correct`

**Objective**: Show that an authenticated and aligned message passes despite a p=reject policy.

**Configuration**: AUTH_MODE=dmarc, p=reject, SPF ip4:172.28.0.10, DKIM key published correctly.

## Command

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem
```

## Expected

- `spf=pass` `dkim=pass` `dmarc=pass`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=pass` `dkim=pass` `dmarc=pass`
- delivered to: `inbox` (`inbox\0248c789cd2141188d55b2c8ce432d05.eml`)
- exit status: `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: victim.test

Receiver log line:

```
receiver  | IP=172.28.0.10 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=pass POLICY=reject DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - spf=pass, dkim=pass, dmarc=pass, delivered to the inbox.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
