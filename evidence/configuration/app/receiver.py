
import os
import re
import uuid
import email.utils
from pathlib import Path
from email import policy
from email.parser import BytesParser

import dkim
import spf
import dns.resolver

from aiosmtpd.controller import Controller


MODE = os.getenv("AUTH_MODE", "none").lower()

INBOX = Path("/mail/inbox")
QUARANTINE = Path("/mail/quarantine")
REJECTED = Path("/mail/rejected")

for folder in (INBOX, QUARANTINE, REJECTED):
    folder.mkdir(parents=True, exist_ok=True)


def get_dns_txt(name):
    try:
        answers = dns.resolver.resolve(name, "TXT")
        return [b"".join(r.strings) for r in answers]
    except Exception:
        return []


def get_dkim_txt(name, timeout=5):
    # dkimpy passes the query name as bytes; be tolerant of both.
    if isinstance(name, bytes):
        name = name.decode()
    records = get_dns_txt(name.rstrip("."))
    return records[0] if records else None


def get_dmarc_policy(domain):
    records = get_dns_txt(f"_dmarc.{domain}")

    for record in records:
        text = record.decode(errors="ignore")

        if text.startswith("v=DMARC1"):
            match = re.search(
                r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)",
                text,
                re.I
            )

            if match:
                return match.group(1).lower()

    return "none"


def get_from_domain(message):
    address = email.utils.parseaddr(
        message.get("From", "")
    )[1]

    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def aligned(domain1, domain2):
    if not domain1 or not domain2:
        return False

    return domain1.lower().rstrip(".") == domain2.lower().rstrip(".")


def get_dkim_domain(message):
    signature = message.get("DKIM-Signature", "")

    match = re.search(
        r"(?:^|;)\s*d=([^;\s]+)",
        signature,
        re.I
    )

    return match.group(1).lower() if match else ""


def check_spf(peer_ip, envelope_sender, helo):
    sender = envelope_sender or f"postmaster@{helo}"

    try:
        result, explanation = spf.check2(
            i=peer_ip,
            s=sender,
            h=helo
        )

        return result.lower()

    except Exception:
        return "error"


def check_dkim(raw):
    try:
        result = dkim.DKIM(raw).verify(
            dnsfunc=get_dkim_txt
        )

        return "pass" if result else "fail"

    except Exception as error:
        print(f"DKIM verification error: {error}")
        return "fail"


class MailHandler:

    async def handle_DATA(self, server, session, envelope):

        raw = envelope.original_content

        message = BytesParser(
            policy=policy.default
        ).parsebytes(raw)

        peer_ip = session.peer[0]
        helo = session.host_name or "unknown"

        envelope_sender = envelope.mail_from or ""

        envelope_domain = (
            envelope_sender.rsplit("@", 1)[-1].lower()
            if "@" in envelope_sender else ""
        )

        from_domain = get_from_domain(message)
        dkim_domain = get_dkim_domain(message)

        spf_result = "none"
        dkim_result = "none"
        dmarc_result = "none"

        spf_alignment = False
        dkim_alignment = False

        if MODE in ("spf", "dmarc"):

            spf_result = check_spf(
                peer_ip,
                envelope_sender,
                helo
            )

            spf_alignment = (
                spf_result == "pass"
                and aligned(envelope_domain, from_domain)
            )

        if MODE in ("dkim", "dmarc"):

            dkim_result = check_dkim(raw)

            dkim_alignment = (
                dkim_result == "pass"
                and aligned(dkim_domain, from_domain)
            )

        dmarc_policy = "none"

        if MODE == "dmarc":

            dmarc_policy = get_dmarc_policy(from_domain)

            dmarc_result = (
                "pass"
                if spf_alignment or dkim_alignment
                else "fail"
            )

        # Remove untrusted incoming Authentication-Results headers.
        while "Authentication-Results" in message:
            del message["Authentication-Results"]

        results = (
            f"spf={spf_result}; "
            f"dkim={dkim_result}; "
            f"dmarc={dmarc_result}"
        )

        message["Authentication-Results"] = (
            f"mail-auth-lab; {results}"
        )

        output = message.as_bytes(policy=policy.SMTP)

        destination = INBOX
        smtp_response = "250 2.0.0 Message accepted"

        if MODE == "dmarc" and dmarc_result == "fail":

            if dmarc_policy == "quarantine":
                destination = QUARANTINE

            elif dmarc_policy == "reject":
                destination = REJECTED
                smtp_response = "550 5.7.1 DMARC policy rejection"

        filename = destination / f"{uuid.uuid4().hex}.eml"
        filename.write_bytes(output)

        print(
            f"IP={peer_ip} "
            f"MAIL_FROM={envelope_sender} "
            f"HEADER_FROM={from_domain} "
            f"SPF={spf_result} "
            f"DKIM={dkim_result} "
            f"DMARC={dmarc_result} "
            f"POLICY={dmarc_policy} "
            f"DESTINATION={destination}",
            flush=True
        )

        return smtp_response


controller = Controller(
    MailHandler(),
    hostname="0.0.0.0",
    port=2525
)

controller.start()

print(f"Receiver started. AUTH_MODE={MODE}", flush=True)

try:
    import asyncio
    asyncio.get_event_loop().run_forever()
except KeyboardInterrupt:
    controller.stop()
