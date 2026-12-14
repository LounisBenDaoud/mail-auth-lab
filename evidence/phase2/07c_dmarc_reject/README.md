# DMARC p=reject

Scenario: `07c_dmarc_reject`

**Objective**: Verify that the reject policy produces an SMTP refusal.

**Configuration**: AUTH_MODE=dmarc, _dmarc.victim.test = p=reject, SOA serial incremented.

## Command

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Expected

- `spf=pass` `dkim=pass` `dmarc=fail`
- delivered to: `rejected`
- sender exit status: `1`

## Observed

- `spf=pass` `dkim=pass` `dmarc=fail`
- delivered to: `rejected` (`rejected\80ab4d3d76b640b79eecc50457a3c2aa.eml`)
- exit status: `1`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: attacker.test

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=fail POLICY=reject DESTINATION=/mail/rejected
```

## Verdict

**MATCH** - spf=pass, dkim=pass, dmarc=fail, response 550 5.7.1 DMARC policy rejection and sender exit status 1. The annotated copy stays in mail/rejected/.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `rejected/`: 1 message(s)
