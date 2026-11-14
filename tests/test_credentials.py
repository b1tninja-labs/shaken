"""Chain validation to an STI trust anchor through pkix (RFC 8226 sec. 4, RFC 5280 sec. 6).

Provenance: every certificate is minted here with ``cryptography`` and carries a genuine ECDSA
P-256 signature by its issuer (root -> intermediate -> signer), so the signature check is real, not
bypassed. Names, validity and the cA bit are varied one at a time. ``TNAuthList`` is not needed
here and is not set.
"""

from __future__ import annotations

import datetime

import pkix.result
import pkix.revocation
import pytest
from asn1core.cert import parse_certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from shaken.credentials import CredentialError
from shaken.credentials import validate_chain as _validate_chain

NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)


def _good(request):
    """A revocation checker that answers "good": a test double, so these tests are about the walk."""
    return pkix.revocation.RevocationAnswer("good", "test double")


CHECKED = pkix.result.PathInputs(revocation=_good)
WAIVED = pkix.result.PathInputs(allow_unchecked_revocation=True)


def validate_chain(signer, intermediates, anchors, at, inputs=CHECKED):
    """``validate_chain`` with a checker by default; the tests of the default call the real one."""
    return _validate_chain(signer, intermediates, anchors, at, inputs)


def key():
    return ec.generate_private_key(ec.SECP256R1())


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def mint(
    subject,
    issuer,
    subject_key,
    issuer_key,
    *,
    ca,
    days=(-30, 365),
    key_for_sig=None,
    path_length=None,
    extensions=(),
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW + datetime.timedelta(days=days[0]))
        .not_valid_after(NOW + datetime.timedelta(days=days[1]))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    der = builder.sign(key_for_sig or issuer_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.DER
    )
    return parse_certificate(der)


ROOT_KEY, MID_KEY, SIGNER_KEY = key(), key(), key()
ROOT = mint("STI Root", "STI Root", ROOT_KEY, ROOT_KEY, ca=True)
MID = mint("STI Intermediate", "STI Root", MID_KEY, ROOT_KEY, ca=True)
SIGNER = mint("Signer", "STI Intermediate", SIGNER_KEY, MID_KEY, ca=False)


def test_chain_to_anchor():
    result = validate_chain(SIGNER, (MID,), (ROOT,), NOW)
    assert result.path == (SIGNER, MID)
    assert result.anchor is ROOT
    assert any("signature" in item for item in result.checked)
    # the signer issued directly by the anchor
    direct = mint("Direct", "STI Root", SIGNER_KEY, ROOT_KEY, ca=False)
    assert validate_chain(direct, (), (ROOT,), NOW).path == (direct,)
    # the pool order and unrelated certificates do not matter
    other = mint("Other", "Other Root", key(), key(), ca=True)
    assert validate_chain(SIGNER, (other, MID), (ROOT,), NOW).path == (SIGNER, MID)


def test_chain_refusals():
    with pytest.raises(CredentialError, match="no certification path"):
        validate_chain(SIGNER, (), (ROOT,), NOW)  # intermediate not supplied
    stranger = mint("Stranger Root", "Stranger Root", key(), key(), ca=True)
    with pytest.raises(CredentialError, match="no certification path"):
        validate_chain(SIGNER, (MID,), (stranger,), NOW)  # not pinned
    # right names, wrong key: the signature check must bite
    forged = mint("STI Intermediate", "STI Root", MID_KEY, ROOT_KEY, ca=True, key_for_sig=key())
    with pytest.raises(CredentialError, match="signature"):
        validate_chain(SIGNER, (forged,), (ROOT,), NOW)
    # a certificate that is not a CA cannot issue
    plain = mint("STI Intermediate", "STI Root", MID_KEY, ROOT_KEY, ca=False)
    with pytest.raises(CredentialError):
        validate_chain(SIGNER, (plain,), (ROOT,), NOW)
    # validity is judged at ``at``, on every certificate and the anchor
    later = NOW + datetime.timedelta(days=400)
    with pytest.raises(CredentialError, match="validity"):
        validate_chain(SIGNER, (MID,), (ROOT,), later)
    earlier = NOW - datetime.timedelta(days=60)
    with pytest.raises(CredentialError, match="validity"):
        validate_chain(SIGNER, (MID,), (ROOT,), earlier)
    short = mint("Signer", "STI Intermediate", SIGNER_KEY, MID_KEY, ca=False, days=(-30, 10))
    with pytest.raises(CredentialError, match="validity"):
        validate_chain(short, (MID,), (ROOT,), NOW + datetime.timedelta(days=11))


# --- RFC 5280 sec. 6.1 in full, not a subset (round 11 review C, finding 2) ------------------------
#
# ``validate_chain`` once checked names, validity, signatures and the cA bit and nothing more, so a
# chain RFC 5280 rejects was accepted. Each case below breaks exactly one rule.

UNKNOWN_CRITICAL = x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00")


def test_path_length_constraint_is_enforced():
    """root -> CA1 (pathLenConstraint 0) -> CA2 -> signer: CA1 may only issue end entities."""
    ca1_key, ca2_key = key(), key()
    ca1 = mint("CA1", "STI Root", ca1_key, ROOT_KEY, ca=True, path_length=0)
    ca2 = mint("CA2", "CA1", ca2_key, ca1_key, ca=True)
    leaf = mint("Leaf", "CA2", SIGNER_KEY, ca2_key, ca=False)
    with pytest.raises(CredentialError, match="path"):
        validate_chain(leaf, (ca2, ca1), (ROOT,), NOW)
    # the same chain with the constraint lifted is fine, so the constraint is what refused it
    free = mint("CA1", "STI Root", ca1_key, ROOT_KEY, ca=True, path_length=1)
    free_ca2 = mint("CA2", "CA1", ca2_key, ca1_key, ca=True)
    assert validate_chain(leaf, (free_ca2, free), (ROOT,), NOW).path == (leaf, free_ca2, free)


def test_an_unknown_critical_extension_is_refused_on_the_signer():
    leaf = mint(
        "Leaf",
        "STI Intermediate",
        SIGNER_KEY,
        MID_KEY,
        ca=False,
        extensions=[(UNKNOWN_CRITICAL, True)],
    )
    with pytest.raises(CredentialError, match="critical"):
        validate_chain(leaf, (MID,), (ROOT,), NOW)
    harmless = mint(
        "Leaf",
        "STI Intermediate",
        SIGNER_KEY,
        MID_KEY,
        ca=False,
        extensions=[(UNKNOWN_CRITICAL, False)],
    )
    assert validate_chain(harmless, (MID,), (ROOT,), NOW).path == (harmless, MID)


def test_name_constraints_are_enforced():
    ca_key = key()
    constrained = mint(
        "Constrained CA",
        "STI Root",
        ca_key,
        ROOT_KEY,
        ca=True,
        extensions=[
            (
                x509.NameConstraints(
                    permitted_subtrees=[x509.DNSName("example.com")], excluded_subtrees=None
                ),
                True,
            )
        ],
    )

    def leaf_for(host):
        return mint(
            "Leaf",
            "Constrained CA",
            SIGNER_KEY,
            ca_key,
            ca=False,
            extensions=[(x509.SubjectAlternativeName([x509.DNSName(host)]), False)],
        )

    assert validate_chain(leaf_for("sti.example.com"), (constrained,), (ROOT,), NOW).path
    with pytest.raises(CredentialError, match=r"name constraints"):
        validate_chain(leaf_for("sti.example.org"), (constrained,), (ROOT,), NOW)


def test_checked_names_the_steps_pkix_ran_and_says_revocation_was_not_one():
    result = validate_chain(SIGNER, (MID,), (ROOT,), NOW, WAIVED)
    text = " ".join(result.checked).lower()
    for word in ("signature", "validity", "path length", "name constraints", "critical", "policy"):
        assert word in text, word
    assert result.revocation_checked is False
    assert any("revocation" in item.lower() for item in result.not_checked)


def test_the_default_refuses_a_chain_whose_revocation_is_not_checked():
    with pytest.raises(CredentialError, match=r"revocation was not checked.*allow_unchecked"):
        _validate_chain(SIGNER, (MID,), (ROOT,), NOW)


def test_the_waiver_accepts_it_and_reports_revocation_unchecked():
    result = _validate_chain(SIGNER, (MID,), (ROOT,), NOW, WAIVED)
    assert result.path == (SIGNER, MID)
    assert result.revocation_checked is False


def test_a_checker_makes_the_chain_checked():
    result = validate_chain(SIGNER, (MID,), (ROOT,), NOW)
    assert result.revocation_checked is True


# --- round 14 C1 finding 7: the search bounds the caller set are the ones used to find the path ----


def _pool_of_same_named_issuers(count):
    """``count`` intermediates sharing one subject name; only the last is the signer's real issuer."""
    decoys = [
        mint("STI Intermediate", "STI Root", key(), ROOT_KEY, ca=True) for _ in range(count - 1)
    ]
    return (*decoys, MID)


def test_search_limits_of_the_caller_reach_the_path_lookup():
    """``pkix.validate`` honoured ``PathInputs.search_limits`` and ``_locate`` did not: more than
    100 candidate paths, a raised ``max_paths`` and a valid path, and ``PathSearchLimit`` escaped."""
    pool = _pool_of_same_named_issuers(150)
    raised = pkix.result.PathInputs(
        revocation=_good, search_limits=pkix.chain.Limits(max_paths=1000, max_nodes=100_000)
    )
    result = _validate_chain(SIGNER, pool, (ROOT,), NOW, raised)
    assert result.path == (SIGNER, MID)


def test_a_search_limit_is_the_librarys_own_refusal():
    """Under a tight bound pkix says it could not decide; the caller sees ``CredentialError``."""
    pool = _pool_of_same_named_issuers(150)
    tight = pkix.result.PathInputs(revocation=_good, search_limits=pkix.chain.Limits(max_paths=2))
    with pytest.raises(CredentialError):
        _validate_chain(SIGNER, pool, (ROOT,), NOW, tight)


def test_the_path_lookup_turns_a_search_limit_into_a_credential_error(monkeypatch):
    """The lookup after a validated chain must not let pkix's own error type through."""
    from shaken import credentials

    def exhausted(*args, **kwargs):
        raise pkix.errors.PathSearchLimit("max_paths", 1)

    monkeypatch.setattr(credentials.pkix.chain, "iter_candidates", exhausted)
    with pytest.raises(CredentialError):
        _validate_chain(SIGNER, (MID,), (ROOT,), NOW, CHECKED)
