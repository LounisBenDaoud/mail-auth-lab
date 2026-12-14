# DMARC p=quarantine

Scenario: `07b_dmarc_quarantine`

**Objective**: Verify that the quarantine policy isolates the message.

**Configuration**: AUTH_MODE=dmarc, _dmarc.victim.test = p=quarantine, SOA serial incremented.

## Command

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Expected

- `spf=pass` `dkim=pass` `dmarc=fail`
- delivered to: `quarantine`
- sender exit status: `0`

## Observed

- `spf=pass` `dkim=pass` `dmarc=fail`
- delivered to: `quarantine` (`quarantine\d14c20d121de46d9930c8445f1fd7b0c.eml`)
- exit status: `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: attacker.test

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=fail POLICY=quarantine DESTINATION=/mail/quarantine
```

## Verdict

**MATCH** - spf=pass, dkim=pass, dmarc=fail, message moved into mail/quarantine/.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `quarantine/`: 1 message(s)
