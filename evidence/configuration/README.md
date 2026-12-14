# Laboratory configuration

Exact copy of the files that define the experimental environment,
as they were when the scenarios ran.

| File | Role |
|---|---|
| `docker-compose.yml` | five containers, 172.28.0.0/24 network, volumes |
| `.env` | active authentication mode (`AUTH_MODE`) |
| `dns/zones/*.db` | SPF, DKIM and DMARC records for both domains |
| `dns/Corefile` | CoreDNS authoritative for both zones |
| `app/receiver.py` | SMTP receiver: SPF, DKIM, DMARC alignment, policy |
| `app/send.py` | sender: envelope, From, DKIM signature, `--tamper`, `--replay` |
| `app/forwarder.py` | SMTP relay used by scenario 9 |
| `run_all.sh` | runs the twelve captures, manages `.env` and the SOA serial |
| `capture.sh` | collects the evidence of one scenario |
