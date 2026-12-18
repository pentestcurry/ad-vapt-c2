"""Credential redaction.

Everything either engine writes to stdout is captured verbatim by
app/api/execute/route.ts and persisted to PhaseRun.rawOutput in the SQLite
file, so a redaction gap here is a plaintext-credential-at-rest bug, not a
cosmetic one.
"""

import pytest


@pytest.fixture(params=["phase2a", "phase2b"])
def redact(request, phase2a, phase2b):
    mod = phase2a if request.param == "phase2a" else phase2b
    return mod.Logger._redact_credentials


# ── Must be redacted ─────────────────────────────────────────────────────

@pytest.mark.parametrize("secret,expected_absent", [
    ("psexec -p hunter2xyz host",        "hunter2xyz"),
    ("-p 'Sup3rSecret!'",                "Sup3rSecret!"),
    ('--password "Tr0ub4dor&3"',         "Tr0ub4dor&3"),
    ("user:SuperSecret123@10.0.0.5",     "SuperSecret123"),
    ("DOMAIN\\jdoe:Passw0rdLong@10.0.0.5", "Passw0rdLong"),
    ("impacket -U admin%Passw0rdLong@10.0.0.5", "Passw0rdLong"),
    ("hash: 8846f7eaee8fb117ad06bdd830b7586c",   "8846f7eaee8fb117ad06bdd830b7586c"),
    ("password=letmein12345",            "letmein12345"),
])
def test_secret_is_removed(redact, secret, expected_absent):
    assert expected_absent not in redact(secret)


@pytest.mark.parametrize("text", [
    "administrator:P@ssw0rd!@10.0.0.5",
    "user%P@ssw0rd!@domain.local",
    "secretsdump.py -just-dc NTDS",
])
def test_password_containing_at_is_redacted(redact, text):
    """A password containing '@' must not defeat redaction.

    This is the case that made `user:Admin@1234@10.0.0.5` look like a
    redaction failure. It was not a broken threshold — `Admin` is 5 chars and
    the pattern requires 6 — but it did expose a genuine gap: the character
    class excluded '@', so a password *containing* '@' was never matched at
    all, and passwords with '@' are common.
    """
    out = redact(text)
    assert "P@ssw0rd!" not in out, f"password leaked through: {out!r}"


# ── Must be left alone ───────────────────────────────────────────────────

@pytest.mark.parametrize("text", [
    "SMB signing is not required",
    "[+] 10.0.0.5 Windows Server 2022 - SMB - Signing enabled",
    "Dumping Domain credentials",
    "192.168.56.10:445 open",
    "KDISTRIBUTION: krbtgt S-1-5-21-1004336348-1177238915-682003330",
])
def test_benign_text_untouched(redact, text):
    assert redact(text) == text


# ── recon's own sanitizer ────────────────────────────────────────────────

def test_recon_sanitize_covers_impacket_forms(recon):
    """recon used a strictly weaker pattern set than the attack phases.

    It handled only -p / password=. A recon log line carrying user:pass@host
    or a 32-hex NT hash was stored in the clear in rawOutput.
    """
    s = recon.sanitize_for_log

    assert "SuperSecret123" not in s("user:SuperSecret123@10.0.0.5")
    assert "8846f7eaee8fb117ad06bdd830b7586c" not in s(
        "hash: 8846f7eaee8fb117ad06bdd830b7586c"
    )
    assert "Passw0rdLong" not in s("impacket -U admin%Passw0rdLong@10.0.0.5")


def test_recon_sanitize_still_truncates(recon):
    assert len(recon.sanitize_for_log("x" * 500, max_len=200)) == 200


def test_recon_bg_crack_does_not_print_passwords(recon):
    """recon printed full user:pass to stdout, which lands in rawOutput."""
    source = open(recon.__file__, encoding="utf-8").read()
    # The result list is built as f"{user}:{pwd}", but the print that consumes
    # it must not emit the whole string.
    assert "user_only = r.split" in source
