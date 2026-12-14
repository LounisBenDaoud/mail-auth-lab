"""Pure helpers for the receiver: header parsing and the DMARC decision.

Nothing here touches the network, the filesystem or aiosmtpd, so it can be
tested without Docker, DNS or the mail spool: see tests/test_auth.py.
"""

from __future__ import annotations

import email.utils
import re

DMARC_POLICY = re.compile(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", re.I)
DKIM_DOMAIN = re.compile(r"(?:^|;)\s*d=([^;\s]+)", re.I)

ACCEPTED = "250 2.0.0 Message accepted"
REJECTED_BY_POLICY = "550 5.7.1 DMARC policy rejection"


def get_from_domain(message) -> str:
    """Domain of the visible From header, lowercased, "" when unparsable."""
    address = email.utils.parseaddr(message.get("From", ""))[1]
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def aligned(domain1: str, domain2: str) -> bool:
    """DMARC alignment: the two domains are the same, ignoring case and dot."""
    if not domain1 or not domain2:
        return False
    return domain1.lower().rstrip(".") == domain2.lower().rstrip(".")


def get_dkim_domain(message) -> str:
    """Value of d= in the DKIM-Signature header, "" when absent."""
    signature = message.get("DKIM-Signature", "")
    match = DKIM_DOMAIN.search(signature)
    return match.group(1).lower() if match else ""


def dmarc_policy_from(records) -> str:
    """p= of the first v=DMARC1 record, "none" when absent or unparsable."""
    for record in records:
        text = record.decode(errors="ignore") if isinstance(record, bytes) else record
        if not text.startswith("v=DMARC1"):
            continue
        match = DMARC_POLICY.search(text)
        if match:
            return match.group(1).lower()
    return "none"


def decide(mode: str, spf_alignment: bool, dkim_alignment: bool,
           policy: str) -> tuple[str, str, str]:
    """Apply the DMARC policy to one message.

    Returns (dmarc result, destination folder, SMTP response). Only the
    `dmarc` mode applies the policy; the other modes record what they saw
    and always deliver.
    """
    if mode != "dmarc":
        return "none", "inbox", ACCEPTED
    if spf_alignment or dkim_alignment:
        return "pass", "inbox", ACCEPTED
    if policy == "quarantine":
        return "fail", "quarantine", ACCEPTED
    if policy == "reject":
        return "fail", "rejected", REJECTED_BY_POLICY
    return "fail", "inbox", ACCEPTED
