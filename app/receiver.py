import asyncio
import os
import uuid

from pathlib import Path
from email import policy
from email.parser import BytesParser

import dkim
import spf
import dns.resolver

from aiosmtpd.controller import Controller

from auth import (
    aligned,
    decide,
    dmarc_policy_from,
    get_dkim_domain,
    get_from_domain,
)


MODE = os.getenv("AUTH_MODE", "none").lower()

MAIL = Path("/mail")
DESTINATIONS = {
    "inbox": MAIL / "inbox",
    "quarantine": MAIL / "quarantine",
    "rejected": MAIL / "rejected",
}


def get_dns_txt(name, timeout=5):
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=timeout)
        return [b"".join(r.strings) for r in answers]
    except Exception:
        return []


def get_dkim_txt(name, timeout=5):
    # dkimpy passes the query name as bytes; be tolerant of both.
    if isinstance(name, bytes):
        name = name.decode()
    records = get_dns_txt(name.rstrip("."), timeout=timeout)
    return records[0] if records else None


def get_dmarc_policy(domain):
    return dmarc_policy_from(get_dns_txt(f"_dmarc.{domain}"))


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

        dmarc_policy = (
            get_dmarc_policy(from_domain) if MODE == "dmarc" else "none"
        )

        dmarc_result, destination_name, smtp_response = decide(
            MODE,
            spf_alignment,
            dkim_alignment,
            dmarc_policy,
        )

        destination = DESTINATIONS[destination_name]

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


async def _wait_forever() -> None:
    """Keep the process alive while aiosmtpd serves in its own thread."""
    await asyncio.Event().wait()


def main() -> None:
    for folder in DESTINATIONS.values():
        folder.mkdir(parents=True, exist_ok=True)

    controller = Controller(
        MailHandler(),
        hostname="0.0.0.0",
        port=2525
    )

    controller.start()

    print(f"Receiver started. AUTH_MODE={MODE}", flush=True)

    try:
        asyncio.run(_wait_forever())
    except KeyboardInterrupt:
        pass
    finally:
        controller.stop()


if __name__ == "__main__":
    main()
