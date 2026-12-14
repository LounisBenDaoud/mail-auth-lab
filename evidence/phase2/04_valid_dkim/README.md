# Valid DKIM signature

Scenario: `04_valid_dkim`

**Objective**: Show a nominal end-to-end DKIM verification.

**Configuration**: AUTH_MODE=dkim. Sent from legit (172.28.0.10), signature d=victim.test, s=selector1, key /keys/victim_private.pem, public key published at selector1._domainkey.victim.test.

## Command

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem
```

## Expected

- `spf=none` `dkim=pass` `dmarc=none`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=none` `dkim=pass` `dmarc=none`
- delivered to: `inbox` (`inbox\de7ab9259ff44ad68fa277587210564f.eml`)
- exit status: `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- DKIM signing domain `d=`: victim.test

Receiver log line:

```
receiver  | IP=172.28.0.10 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=none DKIM=pass DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - dkim=pass. The signature covers from, to and subject and the body hash matches: the published public key really is the public half of the signing key.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
