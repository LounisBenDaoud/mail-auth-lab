# DMARC p=none

Scenario: `07a_dmarc_none`

**Objective**: Observe the monitoring policy: the unaligned message is accepted but logged.

**Configuration**: AUTH_MODE=dmarc, _dmarc.victim.test = p=none. The attack combines scenarios 3 and 6.

## Command

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Expected

- `spf=pass` `dkim=pass` `dmarc=fail`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=pass` `dkim=pass` `dmarc=fail`
- delivered to: `inbox` (`inbox\e9ed9815abc945faa3b0b7f714cb3207.eml`)
- exit status: `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: attacker.test

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=fail POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - spf=pass, dkim=pass, dmarc=fail, delivered to the inbox.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
