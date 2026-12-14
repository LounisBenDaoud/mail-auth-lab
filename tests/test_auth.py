"""Tests for the receiver's pure logic — no Docker, DNS or packages needed.

    python -m unittest discover -s tests -v
    pytest tests              # also works, pytest collects unittest classes
"""

import email.message
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

import auth  # noqa: E402


def message(**headers) -> email.message.EmailMessage:
    """Build a message from keyword headers (DKIM_Signature -> DKIM-Signature)."""
    msg = email.message.EmailMessage()
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    return msg


class AlignedTest(unittest.TestCase):

    def test_same_domain(self):
        self.assertTrue(auth.aligned("victim.test", "victim.test"))

    def test_case_and_trailing_dot(self):
        self.assertTrue(auth.aligned("Victim.Test.", "victim.test"))

    def test_different_domains(self):
        self.assertFalse(auth.aligned("attacker.test", "victim.test"))

    def test_subdomain_is_not_aligned(self):
        self.assertFalse(auth.aligned("mail.victim.test", "victim.test"))

    def test_empty(self):
        self.assertFalse(auth.aligned("", "victim.test"))
        self.assertFalse(auth.aligned("victim.test", ""))


class FromDomainTest(unittest.TestCase):

    def test_display_name(self):
        msg = message(From="Alice <alice@victim.test>")
        self.assertEqual(auth.get_from_domain(msg), "victim.test")

    def test_bare_address(self):
        msg = message(From="alice@Victim.Test")
        self.assertEqual(auth.get_from_domain(msg), "victim.test")

    def test_unparsable(self):
        self.assertEqual(auth.get_from_domain(message(From="nonsense")), "")

    def test_missing_header(self):
        self.assertEqual(auth.get_from_domain(email.message.EmailMessage()), "")


class DkimDomainTest(unittest.TestCase):

    def test_signing_domain(self):
        msg = message(
            DKIM_Signature="v=1; a=rsa-sha256; d=attacker.test; s=selector1; b=abc")
        self.assertEqual(auth.get_dkim_domain(msg), "attacker.test")

    def test_no_signature(self):
        self.assertEqual(auth.get_dkim_domain(email.message.EmailMessage()), "")

    def test_signature_without_d(self):
        msg = message(DKIM_Signature="v=1; s=selector1; b=abc")
        self.assertEqual(auth.get_dkim_domain(msg), "")


class DmarcPolicyTest(unittest.TestCase):

    def test_reject(self):
        records = [b"v=DMARC1; p=reject; rua=mailto:dmarc@victim.test"]
        self.assertEqual(auth.dmarc_policy_from(records), "reject")

    def test_none(self):
        self.assertEqual(auth.dmarc_policy_from([b"v=DMARC1; p=none"]), "none")

    def test_quarantine_with_spacing(self):
        self.assertEqual(
            auth.dmarc_policy_from([b"v=DMARC1;  p = quarantine ;"]),
            "quarantine",
        )

    def test_skips_non_dmarc_records(self):
        records = [b"v=spf1 ip4:172.28.0.10 -all", b"v=DMARC1; p=reject"]
        self.assertEqual(auth.dmarc_policy_from(records), "reject")

    def test_record_without_policy(self):
        self.assertEqual(
            auth.dmarc_policy_from([b"v=DMARC1; rua=mailto:x@y"]), "none")

    def test_no_records(self):
        self.assertEqual(auth.dmarc_policy_from([]), "none")


class DecideTest(unittest.TestCase):

    def test_other_modes_always_deliver(self):
        for mode in ("none", "spf", "dkim"):
            self.assertEqual(
                auth.decide(mode, False, False, "reject"),
                ("none", "inbox", auth.ACCEPTED),
            )

    def test_spf_alignment_passes_reject(self):
        self.assertEqual(
            auth.decide("dmarc", True, False, "reject"),
            ("pass", "inbox", auth.ACCEPTED),
        )

    def test_dkim_alignment_alone_passes(self):
        self.assertEqual(
            auth.decide("dmarc", False, True, "reject"),
            ("pass", "inbox", auth.ACCEPTED),
        )

    def test_none_policy_delivers(self):
        self.assertEqual(
            auth.decide("dmarc", False, False, "none"),
            ("fail", "inbox", auth.ACCEPTED),
        )

    def test_quarantine(self):
        self.assertEqual(
            auth.decide("dmarc", False, False, "quarantine"),
            ("fail", "quarantine", auth.ACCEPTED),
        )

    def test_reject(self):
        self.assertEqual(
            auth.decide("dmarc", False, False, "reject"),
            ("fail", "rejected", auth.REJECTED_BY_POLICY),
        )


if __name__ == "__main__":
    unittest.main()
