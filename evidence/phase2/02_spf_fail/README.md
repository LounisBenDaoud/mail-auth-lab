# SPF failure

Scenario: `02_spf_fail`

**Objective**: Show that SPF identifies a sending IP that is not authorised for the envelope sender's domain.

**Configuration**: AUTH_MODE=spf. victim.test allows only ip4:172.28.0.10; the attacker sends from 172.28.0.66.

## Command

```
$ docker compose exec attacker python send.py --envelope-from alice@victim.test --header-from ceo@victim.test
```

## Expected

- `spf=fail` `dkim=none` `dmarc=none`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=fail` `dkim=none` `dmarc=none`
- delivered to: `inbox` (`inbox\ab7e995987864ab3ac3498b235e4279c.eml`)
- exit status: `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: -

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=fail DKIM=none DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - spf=fail, dkim=none, dmarc=none. The message is accepted anyway: the SPF mode records the result without rejecting.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
