
import argparse
import smtplib
import sys
import uuid
import dkim

from email.message import EmailMessage
from email import policy
from pathlib import Path


parser = argparse.ArgumentParser()

parser.add_argument(
    "--envelope-from",
    default="alice@victim.test"
)

parser.add_argument(
    "--header-from",
    default="alice@victim.test"
)

parser.add_argument(
    "--to",
    default="user@receiver.test"
)

parser.add_argument(
    "--subject",
    default="Mail authentication laboratory"
)

parser.add_argument(
    "--body",
    default="Testing SPF DKIM and DMARC."
)

parser.add_argument("--dkim-domain")
parser.add_argument("--selector", default="selector1")
parser.add_argument("--key")
parser.add_argument("--tamper", action="store_true")
parser.add_argument("--replay")
parser.add_argument("--via", default="172.28.0.30")

args = parser.parse_args()


if args.replay:

    with open(args.replay, "rb") as file:
        raw = file.read()

else:

    message = EmailMessage()

    message["From"] = args.header_from
    message["To"] = args.to
    message["Subject"] = args.subject

    message.set_content(args.body)

    raw = message.as_bytes(policy=policy.SMTP)

    if args.dkim_domain and args.key:

        with open(args.key, "rb") as file:
            private_key = file.read().replace(b"\r\n", b"\n")

        signature = dkim.sign(
            raw,
            args.selector.encode(),
            args.dkim_domain.encode(),
            private_key,
            include_headers=[
                b"from",
                b"to",
                b"subject"
            ]
        )

        raw = signature + raw

    if args.tamper:

        raw = raw.replace(
            b"Testing SPF DKIM and DMARC.",
            b"Modified message after signing."
        )


if not args.replay:

    outgoing = Path("/mail/outgoing")
    outgoing.mkdir(parents=True, exist_ok=True)

    saved_file = outgoing / f"{uuid.uuid4().hex}.eml"
    saved_file.write_bytes(raw)

    print(f"Original message saved: {saved_file}")


try:

    with smtplib.SMTP(args.via, 2525) as smtp:

        smtp.sendmail(
            args.envelope_from,
            args.to,
            raw
        )

    print("Message submitted successfully")

except Exception as error:

    print(f"Sending failed: {error}")
    sys.exit(1)
