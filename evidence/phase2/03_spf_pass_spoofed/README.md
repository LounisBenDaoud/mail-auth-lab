# SPF pass with a spoofed From

Scenario: `03_spf_pass_spoofed`

**Objective**: Show that a valid SPF result does not guarantee the authenticity of the visible From address.

**Configuration**: AUTH_MODE=spf. MAIL FROM attacker@attacker.test (allowed by attacker.test's SPF), From ceo@victim.test.

## Command

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --subject Invoice\ approval
```

## Expected

- `spf=pass` `dkim=none` `dmarc=none`
- delivered to: `inbox`
- sender exit status: `0`

## Observed

- `spf=pass` `dkim=none` `dmarc=none`
- delivered to: `inbox` (`inbox\3c328aa1f71a47ac96a775985c2471f4.eml`)
- exit status: `0`
- `From:` ceo@victim.test - `Subject:` Invoice approval
- DKIM signing domain `d=`: -

Receiver log line:

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=none DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**MATCH** - spf=pass but the envelope and header domains differ. This is exactly what DMARC fixes with alignment.

## Attachments

- `meta.txt`: yes
- `dns.txt`: yes
- `command.txt`: yes
- `command-output.txt`: yes
- `exit-status.txt`: yes
- `receiver.log`: yes
- `inbox/`: 1 message(s)
