"""Single source of truth for the twelve Phase 2 scenarios.

Everything that *describes* a scenario lives here: how the receiver is
configured, what it must decide, the SOA serial the runner publishes, and the
narrative the evidence READMEs print. preflight, summarize and
build_evidence_bundle all read this table, so the expected results can never
disagree with themselves — which is the failure mode a duplicated table has.

What stays outside is the *how*: the exact `docker compose exec ... send.py`
commands live in run_all.sh, because they are shell. preflight asserts that
run_all.sh covers exactly the folders listed here, and publishes exactly the
policy/serial pairs listed here, so the two halves cannot drift apart.

    from scenarios import SCENARIOS
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SPF_VALUES = frozenset({"none", "pass", "fail", "softfail", "neutral", "error"})
DKIM_VALUES = frozenset({"none", "pass", "fail"})
DMARC_VALUES = frozenset({"none", "pass", "fail"})
DESTINATIONS = frozenset({"inbox", "quarantine", "rejected"})
POLICIES = frozenset({"none", "quarantine", "reject"})

CAPTURE_CALL = re.compile(r"\./capture\.sh\s+([A-Za-z0-9_]+)")
POLICY_CALL = re.compile(r"set_dmarc(?:\.py)?\s+(\w+)\s+(\d{10})")


@dataclass(frozen=True)
class Scenario:
    """One row of the evidence table: configuration, expectation, narrative."""

    folder: str            # evidence/phase2/<folder>
    mode: str              # AUTH_MODE the receiver runs with
    policy: str | None     # DMARC policy for this step, None when irrelevant
    serial: str | None     # SOA serial the runner publishes with that policy
    peer: str              # source IP of the sender
    envelope: str          # MAIL FROM
    visible_from: str      # From header
    key: str | None        # signing key, under keys/
    dkim_domain: str | None
    tamper: bool           # body rewritten after signing
    spf: str
    dkim: str
    dmarc: str
    destination: str       # inbox | quarantine | rejected
    exit_status: int       # exit status of the sender
    title: str
    objective: str
    config: str
    note: str

    @property
    def expected(self) -> tuple[str, str, str, str, str]:
        """(spf, dkim, dmarc, destination, exit status), as the capture stores it."""
        return (self.spf, self.dkim, self.dmarc, self.destination,
                str(self.exit_status))

    @property
    def result(self) -> tuple[str, str, str, str]:
        """(spf, dkim, dmarc, destination) — what the receiver must decide."""
        return (self.spf, self.dkim, self.dmarc, self.destination)


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        folder="01_no_protection",
        mode="none", policy=None, serial=None,
        peer="172.28.0.66",
        envelope="attacker@attacker.test",
        visible_from="ceo@victim.test",
        key=None, dkim_domain=None, tamper=False,
        spf="none", dkim="none", dmarc="none",
        destination="inbox", exit_status=0,
        title="No protection, spoofed From",
        objective="Show that SMTP accepts a spoofed visible sender when no check "
                  "is enabled.",
        config="AUTH_MODE=none. No SPF, DKIM or DMARC check at all.",
        note="The message lands in the inbox with spf=none, dkim=none, dmarc=none. "
             "The displayed address is ceo@victim.test while the envelope sender "
             "is attacker@attacker.test.",
    ),
    Scenario(
        folder="02_spf_fail",
        mode="spf", policy=None, serial=None,
        peer="172.28.0.66",
        envelope="alice@victim.test",
        visible_from="ceo@victim.test",
        key=None, dkim_domain=None, tamper=False,
        spf="fail", dkim="none", dmarc="none",
        destination="inbox", exit_status=0,
        title="SPF failure",
        objective="Show that SPF identifies a sending IP that is not authorised "
                  "for the envelope sender's domain.",
        config="AUTH_MODE=spf. victim.test allows only ip4:172.28.0.10; the "
               "attacker sends from 172.28.0.66.",
        note="spf=fail, dkim=none, dmarc=none. The message is accepted anyway: "
             "the SPF mode records the result without rejecting.",
    ),
    Scenario(
        folder="03_spf_pass_spoofed",
        mode="spf", policy=None, serial=None,
        peer="172.28.0.66",
        envelope="attacker@attacker.test",
        visible_from="ceo@victim.test",
        key=None, dkim_domain=None, tamper=False,
        spf="pass", dkim="none", dmarc="none",
        destination="inbox", exit_status=0,
        title="SPF pass with a spoofed From",
        objective="Show that a valid SPF result does not guarantee the "
                  "authenticity of the visible From address.",
        config="AUTH_MODE=spf. MAIL FROM attacker@attacker.test (allowed by "
               "attacker.test's SPF), From ceo@victim.test.",
        note="spf=pass but the envelope and header domains differ. This is "
             "exactly what DMARC fixes with alignment.",
    ),
    Scenario(
        folder="04_valid_dkim",
        mode="dkim", policy=None, serial=None,
        peer="172.28.0.10",
        envelope="alice@victim.test",
        visible_from="alice@victim.test",
        key="victim_private.pem", dkim_domain="victim.test", tamper=False,
        spf="none", dkim="pass", dmarc="none",
        destination="inbox", exit_status=0,
        title="Valid DKIM signature",
        objective="Show a nominal end-to-end DKIM verification.",
        config="AUTH_MODE=dkim. Sent from legit (172.28.0.10), signature "
               "d=victim.test, s=selector1, key /keys/victim_private.pem, "
               "public key published at selector1._domainkey.victim.test.",
        note="dkim=pass. The signature covers from, to and subject and the body "
             "hash matches: the published public key really is the public half "
             "of the signing key.",
    ),
    Scenario(
        folder="05_dkim_tampered",
        mode="dkim", policy=None, serial=None,
        peer="172.28.0.10",
        envelope="alice@victim.test",
        visible_from="alice@victim.test",
        key="victim_private.pem", dkim_domain="victim.test", tamper=True,
        spf="none", dkim="fail", dmarc="none",
        destination="inbox", exit_status=0,
        title="Body modified after signing",
        objective="Show that any change to the body invalidates the signature "
                  "(the body hash).",
        config="AUTH_MODE=dkim. The body is signed, then replaced by --tamper "
               "before sending.",
        note="dkim=fail although the signing domain is correct: only the body "
             "hash differs.",
    ),
    Scenario(
        folder="06_attacker_dkim",
        mode="dkim", policy=None, serial=None,
        peer="172.28.0.66",
        envelope="attacker@attacker.test",
        visible_from="ceo@victim.test",
        key="attacker_private.pem", dkim_domain="attacker.test", tamper=False,
        spf="none", dkim="pass", dmarc="none",
        destination="inbox", exit_status=0,
        title="Valid DKIM signed by the attacker's domain",
        objective="Show that a valid DKIM signature authenticates only the "
                  "signing domain, never the From address.",
        config="AUTH_MODE=dkim. d=attacker.test signed with "
               "/keys/attacker_private.pem, From ceo@victim.test.",
        note="dkim=pass but d=attacker.test does not align with victim.test: "
             "DMARC would reject this message.",
    ),
    Scenario(
        folder="07a_dmarc_none",
        mode="dmarc", policy="none", serial="2026121402",
        peer="172.28.0.66",
        envelope="attacker@attacker.test",
        visible_from="ceo@victim.test",
        key="attacker_private.pem", dkim_domain="attacker.test", tamper=False,
        spf="pass", dkim="pass", dmarc="fail",
        destination="inbox", exit_status=0,
        title="DMARC p=none",
        objective="Observe the monitoring policy: the unaligned message is "
                  "accepted but logged.",
        config="AUTH_MODE=dmarc, _dmarc.victim.test = p=none. The attack "
               "combines scenarios 3 and 6.",
        note="spf=pass, dkim=pass, dmarc=fail, delivered to the inbox.",
    ),
    Scenario(
        folder="07b_dmarc_quarantine",
        mode="dmarc", policy="quarantine", serial="2026121403",
        peer="172.28.0.66",
        envelope="attacker@attacker.test",
        visible_from="ceo@victim.test",
        key="attacker_private.pem", dkim_domain="attacker.test", tamper=False,
        spf="pass", dkim="pass", dmarc="fail",
        destination="quarantine", exit_status=0,
        title="DMARC p=quarantine",
        objective="Verify that the quarantine policy isolates the message.",
        config="AUTH_MODE=dmarc, _dmarc.victim.test = p=quarantine, SOA serial "
               "incremented.",
        note="spf=pass, dkim=pass, dmarc=fail, message moved into "
             "mail/quarantine/.",
    ),
    Scenario(
        folder="07c_dmarc_reject",
        mode="dmarc", policy="reject", serial="2026121404",
        peer="172.28.0.66",
        envelope="attacker@attacker.test",
        visible_from="ceo@victim.test",
        key="attacker_private.pem", dkim_domain="attacker.test", tamper=False,
        spf="pass", dkim="pass", dmarc="fail",
        destination="rejected", exit_status=1,
        title="DMARC p=reject",
        objective="Verify that the reject policy produces an SMTP refusal.",
        config="AUTH_MODE=dmarc, _dmarc.victim.test = p=reject, SOA serial "
               "incremented.",
        note="spf=pass, dkim=pass, dmarc=fail, response "
             "550 5.7.1 DMARC policy rejection and sender exit status 1. The "
             "annotated copy stays in mail/rejected/.",
    ),
    Scenario(
        folder="08_replay",
        mode="dmarc", policy="reject", serial=None,
        peer="172.28.0.66",
        envelope="alice@victim.test",
        visible_from="alice@victim.test",
        key="victim_private.pem", dkim_domain="victim.test", tamper=False,
        spf="fail", dkim="pass", dmarc="pass",
        destination="inbox", exit_status=0,
        title="Replay of a legitimately signed message",
        objective="Show that DKIM does not protect against replay: a valid "
                  "signature stays valid when the message is resent.",
        config="AUTH_MODE=dmarc, p=reject. The attacker resends the original "
               ".eml of scenario 4, changing only the envelope.",
        note="spf=fail (attacker's IP), dkim=pass (original signature intact), "
             "dmarc=pass by DKIM alignment: the message is delivered despite "
             "the SPF failure.",
    ),
    Scenario(
        folder="09_forwarding",
        mode="dmarc", policy="reject", serial=None,
        peer="172.28.0.20",
        envelope="alice@victim.test",
        visible_from="alice@victim.test",
        key="victim_private.pem", dkim_domain="victim.test", tamper=False,
        spf="fail", dkim="pass", dmarc="pass",
        destination="inbox", exit_status=0,
        title="Forwarding through a relay",
        objective="Show that forwarding breaks SPF but preserves DKIM.",
        config="AUTH_MODE=dmarc, p=reject. legit -> forwarder 172.28.0.20 -> "
               "receiver.",
        note="spf=fail because the receiver sees the forwarder's IP, dkim=pass "
             "because the signed content did not change, dmarc=pass by DKIM "
             "alignment.",
    ),
    Scenario(
        folder="10_all_correct",
        mode="dmarc", policy="reject", serial=None,
        peer="172.28.0.10",
        envelope="alice@victim.test",
        visible_from="alice@victim.test",
        key="victim_private.pem", dkim_domain="victim.test", tamper=False,
        spf="pass", dkim="pass", dmarc="pass",
        destination="inbox", exit_status=0,
        title="Fully correct configuration",
        objective="Show that an authenticated and aligned message passes "
                  "despite a p=reject policy.",
        config="AUTH_MODE=dmarc, p=reject, SPF ip4:172.28.0.10, DKIM key "
               "published correctly.",
        note="spf=pass, dkim=pass, dmarc=pass, delivered to the inbox.",
    ),
)

BY_FOLDER: dict[str, Scenario] = {s.folder: s for s in SCENARIOS}
FOLDERS: frozenset[str] = frozenset(BY_FOLDER)


def folders_in_runner(text: str) -> set[str]:
    """Scenario folders a run_all.sh-style script captures."""
    return set(CAPTURE_CALL.findall(text))


def policies_in_runner(text: str) -> dict[str, str]:
    """DMARC policy -> SOA serial as the runner publishes them."""
    return dict(POLICY_CALL.findall(text))


def published_policies() -> dict[str, str]:
    """The policy/serial pairs the table says the runner must publish."""
    return {s.policy: s.serial for s in SCENARIOS
            if s.policy and s.serial}
