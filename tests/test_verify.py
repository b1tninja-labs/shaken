"""Verification: claim constraints once the chain is accepted, and RFC 8946 sec. 4.2 chains.

Provenance: every certificate is minted here with ``cryptography`` (root, then signers under it) and
every token is signed by the matching private key, so each signature and each chain link is real.
The TNAuthList and claim-constraint extension values are written with a four-line TLV helper that
shares no code with asn1core, from the ASN.1 of RFC 8226 sec. 9 and sec. 8 and RFC 9118 sec. 3. The
claims of the diverted-call tokens follow RFC 8946 sec. 3 and sec. 4.2 (the RFC's own printed tokens
carry a typo, see ``test_div.py``). No vendor capture and no carrier trace.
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
from cryptography.x509.oid import NameOID

from shaken import passport
from shaken.claimconstraints import ID_PE_EJWT_CLAIM_CONSTRAINTS, ID_PE_JWT_CLAIM_CONSTRAINTS
from shaken.claims import shaken_claims, shaken_header
from shaken.credentials import CredentialError
from shaken.div import ChainError, div_claims, div_header, div_o_claims
from shaken.jws import Es256Signer, b64url_encode
from shaken.tnauth import ID_PE_TNAUTHLIST
from shaken.verify import (
    DateCheck,
    Policy,
    VerificationError,
    check_date_freshness,
    check_originator,
    check_tn_authority,
)
from shaken.verify import (
    verify_div_chains as _verify_div_chains,
)
from shaken.verify import (
    verify_div_o as _verify_div_o,
)
from shaken.verify import (
    verify_passport as _verify_passport,
)

AT = datetime.datetime(2026, 6, 1, 12, 0, tzinfo=datetime.UTC)
NOW = int(AT.timestamp())
ORIG = "12155551212"
FIRST = "12155551213"  # the called number the first retargeting entity diverts from
SECOND = "12155551214"  # where the call goes next
THIRD = "12155551215"
ORIGID = "123e4567-e89b-12d3-a456-426655440000"


def _good(request):
    """A revocation checker that answers "good": a test double, so these tests are about the token."""
    return pkix.revocation.RevocationAnswer("good", "test double")


CHECKED = pkix.result.PathInputs(revocation=_good)
WAIVED = pkix.result.PathInputs(allow_unchecked_revocation=True)


def verify_passport(*args, **kwargs):
    kwargs.setdefault("inputs", CHECKED)
    return _verify_passport(*args, **kwargs)


def verify_div_chains(*args, **kwargs):
    kwargs.setdefault("inputs", CHECKED)
    kwargs.setdefault("originator", ("tn", ORIG))
    return _verify_div_chains(*args, **kwargs)


def verify_div_o(*args, **kwargs):
    kwargs.setdefault("inputs", CHECKED)
    kwargs.setdefault("originator", ("tn", ORIG))
    return _verify_div_o(*args, **kwargs)


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag, len(content)]) + content


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def ia5(text: str) -> bytes:
    return tlv(0x16, text.encode())


def tn_list(*numbers: str) -> bytes:
    """TNAuthorizationList of ``one`` entries: [2] EXPLICIT TelephoneNumber (RFC 8226 sec. 9)."""
    return seq(*(tlv(0xA2, ia5(number)) for number in numbers))


def names(*claims: str) -> bytes:
    return seq(*(ia5(c) for c in claims))


def constraints(*, include=None, permitted=None, exclude=None) -> bytes:
    parts = []
    if include is not None:
        parts.append(tlv(0xA0, names(*include)))
    if permitted is not None:
        claim, *values = permitted
        listed = seq(*(tlv(0x0C, v.encode()) for v in values))
        parts.append(tlv(0xA1, seq(seq(ia5(claim), listed))))
    if exclude is not None:
        parts.append(tlv(0xA2, names(*exclude)))
    return seq(*parts)


def mint(subject, issuer, key, issuer_key, *, ca, extensions=(), days=(-30, 365)):
    def name(common):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])

    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(AT + datetime.timedelta(days=days[0]))
        .not_valid_after(AT + datetime.timedelta(days=days[1]))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    for oid, der in extensions:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), der), critical=False
        )
    der = builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    return parse_certificate(der)


ROOT_KEY = ec.generate_private_key(ec.SECP256R1())
ROOT = mint("sti root", "sti root", ROOT_KEY, ROOT_KEY, ca=True)
OTHER_ROOT_KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_ROOT = mint("other root", "other root", OTHER_ROOT_KEY, OTHER_ROOT_KEY, ca=True)


class Party:
    """A signing service provider: a key, a certificate for it and the x5u its tokens name."""

    def __init__(
        self, label, numbers, *, extra=(), issuer=("sti root", ROOT_KEY), tn_authority=True
    ):
        self.signer = Es256Signer.generate()
        self.x5u = f"https://{label}.example/cert.pem"
        key = self.signer._key
        extensions = [(ID_PE_TNAUTHLIST, tn_list(*numbers))] if tn_authority else []
        self.cert = mint(label, issuer[0], key, issuer[1], ca=False,
                         extensions=[*extensions, *extra])  # fmt: skip


def resolver(*parties, intermediates=()):
    table = {p.x5u: p.cert for p in parties}

    def credentials(parsed):
        cert = table.get(parsed.header["x5u"])
        if cert is None:
            raise CredentialError("no credential for " + parsed.header["x5u"])
        return cert, intermediates

    return credentials


def shaken_token(party, *, iat=NOW, attest="A", dest=FIRST):
    claims = shaken_claims(ORIG, [dest], iat=iat, attest=attest, origid=ORIGID)
    return passport.create(claims, shaken_header(party.x5u), party.signer)


def test_the_default_refuses_a_chain_whose_revocation_is_not_checked():
    origin = Party("origin", [ORIG])
    with pytest.raises(VerificationError, match=r"revocation was not checked"):
        _verify_passport(shaken_token(origin), resolver(origin), (ROOT,), AT, skip_authority=True)


def test_the_waiver_accepts_it_and_names_the_unchecked_revocation():
    origin = Party("origin", [ORIG])
    token, credentials = shaken_token(origin), resolver(origin)
    waived = _verify_passport(token, credentials, (ROOT,), AT, skip_authority=True, inputs=WAIVED)
    assert waived.chain.revocation_checked is False
    assert any("revocation" in item for item in waived.checks_skipped)
    checked = verify_passport(token, credentials, (ROOT,), AT, skip_authority=True)
    assert checked.chain.revocation_checked is True
    assert not any("revocation" in item for item in checked.checks_skipped)


def test_a_valid_token_verifies_and_reports_what_stood_behind_it():
    origin = Party("origin", [ORIG])
    verified = verify_passport(
        shaken_token(origin), resolver(origin), (ROOT,), AT, max_age=60, skip_authority=True
    )
    assert verified.token.payload["attest"] == "A"
    assert verified.constraints_applied == 0
    assert verified.chain.anchor.subject == ROOT.subject
    assert verified.signer is verified.chain.path[0]


def test_claim_constraints_enforced():
    """RFC 8226 sec. 8 and RFC 9118 sec. 3, applied after the chain, both extensions together."""
    # RFC 8226: attest must be "B" or "C" (a permitted value), and origid must not appear
    only_bc = (ID_PE_JWT_CLAIM_CONSTRAINTS, constraints(permitted=("attest", "B", "C")))
    no_origid = (ID_PE_EJWT_CLAIM_CONSTRAINTS, constraints(exclude=["origid"]))
    limited = Party("limited", [ORIG], extra=[only_bc])
    with pytest.raises(VerificationError, match="constraints") as caught:
        verify_passport(
            shaken_token(limited, attest="A"), resolver(limited), (ROOT,), AT, skip_authority=True
        )
    assert any("attest must be one of" in why for why in caught.value.reasons)
    passed = verify_passport(
        shaken_token(limited, attest="B"), resolver(limited), (ROOT,), AT, skip_authority=True
    )
    assert passed.constraints_applied == 1
    # RFC 9118 mustExclude: the shaken claim set carries origid, so this signer cannot sign it
    excluding = Party("excluding", [ORIG], extra=[no_origid])
    with pytest.raises(VerificationError) as caught:
        verify_passport(
            shaken_token(excluding), resolver(excluding), (ROOT,), AT, skip_authority=True
        )
    assert caught.value.reasons == ("origid must not appear (mustExclude)",)
    # a certificate with both extensions is held to both: here only the second is broken
    both = Party("both", [ORIG], extra=[only_bc, no_origid])
    with pytest.raises(VerificationError) as caught:
        verify_passport(
            shaken_token(both, attest="B"), resolver(both), (ROOT,), AT, skip_authority=True
        )
    assert caught.value.reasons == ("origid must not appear (mustExclude)",)
    # a mustInclude of a claim the token lacks
    needs_more = Party(
        "needs", [ORIG], extra=[(ID_PE_JWT_CLAIM_CONSTRAINTS, constraints(include=["confidence"]))]
    )
    with pytest.raises(VerificationError) as caught:
        verify_passport(
            shaken_token(needs_more), resolver(needs_more), (ROOT,), AT, skip_authority=True
        )
    assert caught.value.reasons == ("confidence must appear (mustInclude)",)


def test_constraints_are_not_consulted_until_the_chain_is_accepted():
    """A violating token under an untrusted root is refused for the chain, not for the claims."""
    excluding = (ID_PE_EJWT_CLAIM_CONSTRAINTS, constraints(exclude=["origid"]))
    stranger = Party("stranger", [ORIG], extra=[excluding], issuer=("other root", OTHER_ROOT_KEY))
    with pytest.raises(VerificationError) as caught:
        verify_passport(
            shaken_token(stranger), resolver(stranger), (ROOT,), AT, skip_authority=True
        )
    assert "constraints" not in str(caught.value)
    assert caught.value.reasons == ()


def test_malformed_claim_constraints_fail_closed():
    broken = Party("broken", [ORIG], extra=[(ID_PE_JWT_CLAIM_CONSTRAINTS, b"\x04\x00")])
    with pytest.raises(VerificationError, match="malformed"):
        verify_passport(shaken_token(broken), resolver(broken), (ROOT,), AT, skip_authority=True)


def test_other_failures_are_refusals_not_passes():
    origin = Party("origin", [ORIG])
    credentials = resolver(origin)
    token = shaken_token(origin)
    forged = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(VerificationError):
        verify_passport(forged, credentials, (ROOT,), AT, skip_authority=True)
    with pytest.raises(VerificationError):  # no anchors, no trust
        verify_passport(token, credentials, (), AT, skip_authority=True)
    with pytest.raises(VerificationError):  # the credential resolver found nothing
        verify_passport(token, resolver(), (ROOT,), AT, skip_authority=True)
    with pytest.raises(VerificationError, match=r"not valid JSON|3 dot-separated"):
        verify_passport("not.a.token.at.all", credentials, (ROOT,), AT, skip_authority=True)
    with pytest.raises(VerificationError, match="window"):  # stale by two minutes
        verify_passport(
            shaken_token(origin, iat=NOW - 120),
            credentials,
            (ROOT,),
            AT,
            max_age=60,
            skip_authority=True,
        )
    with pytest.raises(VerificationError, match="window"):  # from the future
        verify_passport(
            shaken_token(origin, iat=NOW + 120),
            credentials,
            (ROOT,),
            AT,
            max_age=60,
            skip_authority=True,
        )
    ppt_only_shaken = Policy(supported_ppt=frozenset({"shaken"}))
    div_party = Party("div", [FIRST])
    div_token = passport.create(
        div_claims(
            {"dest": {"tn": [FIRST]}, "iat": NOW, "orig": {"tn": ORIG}},
            diverted_from=("tn", FIRST),
            new_dest={"tn": [SECOND]},
        ),
        div_header(div_party.x5u),
        div_party.signer,
    )
    with pytest.raises(VerificationError, match="unsupported"):
        verify_passport(
            div_token, resolver(div_party), (ROOT,), AT, policy=ppt_only_shaken, skip_authority=True
        )


def test_tn_authority():
    holder = Party("holder", [FIRST])
    check_tn_authority(holder.cert, ("tn", FIRST))
    with pytest.raises(VerificationError, match="does not cover"):
        check_tn_authority(holder.cert, ("tn", SECOND))
    with pytest.raises(VerificationError, match="'uri'"):
        check_tn_authority(holder.cert, ("uri", "sip:a@example.net"))
    bare = Party("bare", [], tn_authority=False)
    with pytest.raises(VerificationError, match="no TNAuthList"):
        check_tn_authority(bare.cert, ("tn", FIRST))
    spc = Party("spc", [])
    spc_cert = mint(
        "spc", "sti root", ec.generate_private_key(ec.SECP256R1()), ROOT_KEY, ca=False,
        extensions=[(ID_PE_TNAUTHLIST, seq(tlv(0xA0, ia5("1234"))))],
    )  # fmt: skip
    assert spc.cert is not None
    with pytest.raises(VerificationError, match="Service Provider Code"):
        check_tn_authority(spc_cert, ("tn", FIRST))


def test_originator_authority_is_held_to_the_number_from_the_signalling():
    """RFC 8224 sec. 6.2.4 and RFC 8226 sec. 9: the originating identity comes from the request."""
    origin = Party("origin", [ORIG])
    token = shaken_token(origin)
    credentials = resolver(origin)
    verified = verify_passport(token, credentials, (ROOT,), AT, originator=("tn", ORIG))
    assert verified.token.payload["orig"] == {"tn": ORIG}
    check_originator(verified, ("tn", ORIG))
    # a call whose signalling names another number is not this token's call, whoever signed it
    with pytest.raises(VerificationError, match="not the originating identity"):
        verify_passport(token, credentials, (ROOT,), AT, originator=("tn", SECOND))
    # a signer with a list that does not cover the number is not entitled to sign for it
    impostor = Party("impostor", [FIRST])
    with pytest.raises(VerificationError, match="does not cover"):
        verify_passport(
            shaken_token(impostor), resolver(impostor), (ROOT,), AT, originator=("tn", ORIG)
        )
    # no list at all, a URI, and a token that is not a shaken one are refused, never passed
    bare = Party("bare", [], tn_authority=False)
    with pytest.raises(VerificationError, match="no TNAuthList"):
        verify_passport(shaken_token(bare), resolver(bare), (ROOT,), AT, originator=("tn", ORIG))
    with pytest.raises(VerificationError, match="'uri'"):
        verify_passport(token, credentials, (ROOT,), AT, originator=("uri", "sip:a@example.net"))
    diverting = Party("diverting", [FIRST])
    with pytest.raises(VerificationError, match="applies to a shaken PASSporT"):
        verify_passport(
            div_token(diverting, SECOND, FIRST), resolver(diverting), (ROOT,), AT,
            originator=("tn", ORIG),
        )  # fmt: skip
    # the authority is only consulted after the chain was accepted: an untrusted root fails first
    with pytest.raises(VerificationError) as untrusted:
        verify_passport(token, credentials, (OTHER_ROOT,), AT, originator=("tn", ORIG))
    assert "originat" not in str(untrusted.value)
    # without an originator nothing changes
    assert verify_passport(
        shaken_token(impostor), resolver(impostor), (ROOT,), AT, skip_authority=True
    ).token.ppt


def test_freshness_and_authority_are_on_by_default_and_skipping_is_recorded():
    """Round 11 review C, finding 3: a verifier that checks nothing unless asked is a trap.

    ``verify_passport`` once accepted a token of any age and any signer for any number unless the
    caller passed ``max_age`` and ``originator``, and ``Verified`` did not say so.
    """
    origin = Party("origin", [ORIG])
    credentials = resolver(origin)
    stale = shaken_token(origin, iat=NOW - 3600)
    # freshness: the Policy window (60 s) applies without ``max_age``
    with pytest.raises(VerificationError, match="window"):
        verify_passport(stale, credentials, (ROOT,), AT, originator=("tn", ORIG))
    with pytest.raises(VerificationError, match="window"):
        verify_passport(
            shaken_token(origin, iat=NOW - 30), credentials, (ROOT,), AT,
            policy=Policy(freshness=10), originator=("tn", ORIG),
        )  # fmt: skip
    assert verify_passport(  # an explicit max_age beats the policy
        shaken_token(origin, iat=NOW - 30), credentials, (ROOT,), AT,
        policy=Policy(freshness=10), max_age=60, originator=("tn", ORIG),
    ).checks_skipped == ()  # fmt: skip
    # authority: no originator and no opt-out is a refusal, not a pass
    with pytest.raises(VerificationError, match="originator"):
        verify_passport(shaken_token(origin), credentials, (ROOT,), AT)
    impostor = Party("impostor", [FIRST])
    with pytest.raises(VerificationError, match="originator"):
        verify_passport(shaken_token(impostor), resolver(impostor), (ROOT,), AT)
    # the opt-outs are explicit, and ``Verified`` records exactly what was skipped
    skipped = verify_passport(
        stale, credentials, (ROOT,), AT, skip_freshness=True, skip_authority=True
    )
    assert len(skipped.checks_skipped) == 2
    assert any("freshness" in item for item in skipped.checks_skipped)
    assert any("authority" in item for item in skipped.checks_skipped)
    only_freshness = verify_passport(
        stale, credentials, (ROOT,), AT, skip_freshness=True, originator=("tn", ORIG)
    )
    assert len(only_freshness.checks_skipped) == 1
    assert "freshness" in only_freshness.checks_skipped[0]
    only_authority = verify_passport(
        shaken_token(origin), credentials, (ROOT,), AT, skip_authority=True
    )
    assert len(only_authority.checks_skipped) == 1
    assert "authority" in only_authority.checks_skipped[0]


# --- diverted calls ----------------------------------------------------------------------------


def original_token(origin):
    """The innermost PASSporT: ORIG called FIRST."""
    return shaken_token(origin, dest=FIRST)


def div_token(party, claims_dest, diverted_from, *, iat=NOW):
    original = {"dest": {"tn": [diverted_from]}, "iat": iat, "orig": {"tn": ORIG}}
    claims = div_claims(
        original, diverted_from=("tn", diverted_from), new_dest={"tn": [claims_dest]}, iat=iat
    )
    return passport.create(claims, div_header(party.x5u), party.signer)


def chain_world():
    origin = Party("origin", [ORIG])
    first = Party("first", [FIRST])
    second = Party("second", [SECOND])
    return origin, first, second


def test_div_chain_verification():
    origin, first, second = chain_world()
    tokens = [
        original_token(origin),  # ORIG -> FIRST
        div_token(first, SECOND, FIRST),  # diverted from FIRST to SECOND
        div_token(second, THIRD, SECOND),  # diverted from SECOND to THIRD
    ]
    credentials = resolver(origin, first, second)
    target = ("tn", THIRD)
    (verdict,) = verify_div_chains(tokens, credentials, (ROOT,), AT, target)
    assert verdict.ok, verdict.reasons
    assert [c["dest"]["tn"] for c in verdict.claims] == [[THIRD], [SECOND], [FIRST]]
    # the order of the Identity header fields is not significant (RFC 8946 sec. 3 para 15)
    (shuffled,) = verify_div_chains(tokens[::-1], credentials, (ROOT,), AT, target)
    assert shuffled.ok

    # step 1: the outermost dest must hold the call target
    (wrong_target,) = verify_div_chains(tokens, credentials, (ROOT,), AT, ("tn", "19995550000"))
    assert not wrong_target.ok
    assert any(why.startswith("step 1") for why in wrong_target.reasons)


def test_div_chain_step_2_the_signer_needs_authority_over_the_div_identity():
    origin, first, _second = chain_world()
    impostor = Party("impostor", ["19995550000"])  # signs a div for a number it does not hold
    tokens = [original_token(origin), div_token(impostor, SECOND, FIRST)]
    (verdict,) = verify_div_chains(
        tokens, resolver(origin, first, impostor), (ROOT,), AT, ("tn", SECOND)
    )
    assert not verdict.ok
    assert any(why.startswith("step 2") and "does not cover" in why for why in verdict.reasons)


def test_div_chain_step_3_orig_must_not_change():
    origin, first, _second = chain_world()
    # the retargeting entity alters orig: link_chains will not take it for a parent at all
    altered = {"dest": {"tn": [FIRST]}, "iat": NOW, "orig": {"tn": "12155559999"}}
    claims = div_claims(altered, diverted_from=("tn", FIRST), new_dest={"tn": [SECOND]})
    bad = passport.create(claims, div_header(first.x5u), first.signer)
    with pytest.raises(ChainError):
        verify_div_chains(
            [original_token(origin), bad], resolver(origin, first), (ROOT,), AT, ("tn", SECOND)
        )


def test_div_chain_step_4_freshness_of_the_outermost_and_the_innermost():
    origin, first, _second = chain_world()
    credentials = resolver(origin, first)
    target = ("tn", SECOND)
    old = NOW - 3600
    # a stale innermost token replayed under a fresh div (sec. 4.2 step 4)
    replay = [shaken_token(origin, iat=old), div_token(first, SECOND, FIRST, iat=NOW)]
    (verdict,) = verify_div_chains(replay, credentials, (ROOT,), AT, target)
    assert not verdict.ok
    assert any("innermost iat" in why for why in verdict.reasons)
    # a longer innermost window for a transferred call (three hours is the RFC's upper bound)
    (longer,) = verify_div_chains(
        replay, credentials, (ROOT,), AT, target, policy=Policy(innermost_freshness=3 * 3600)
    )
    assert longer.ok, longer.reasons
    # the innermost check is RECOMMENDED, so a policy may switch it off
    (off,) = verify_div_chains(
        replay, credentials, (ROOT,), AT, target, policy=Policy(check_innermost=False)
    )
    assert off.ok
    # the outermost is a MUST and no policy switch removes it
    stale_outer = [shaken_token(origin, iat=old), div_token(first, SECOND, FIRST, iat=old)]
    (outer,) = verify_div_chains(
        stale_outer, credentials, (ROOT,), AT, target, policy=Policy(check_innermost=False)
    )
    assert not outer.ok
    assert any("outermost iat" in why for why in outer.reasons)


def test_div_chain_step_5_every_signature_in_the_chain():
    origin, first, second = chain_world()
    credentials = resolver(origin, first, second)
    tokens = [
        original_token(origin),
        div_token(first, SECOND, FIRST),
        div_token(second, THIRD, SECOND),
    ]
    # spoil the signature of the middle one: it is neither the outermost nor the innermost
    middle = tokens[1]
    tokens[1] = middle[:-4] + ("AAAA" if not middle.endswith("AAAA") else "BBBB")
    # a token that does not verify is pruned before linking (round 12 review C1 finding 3), so
    # the chain it belonged to cannot complete, and the refusal names the token
    with pytest.raises(ChainError, match=r"did not verify.*token 1"):
        verify_div_chains(tokens, credentials, (ROOT,), AT, ("tn", THIRD))
    # and the innermost signed by a key under another root
    stranger = Party("stranger", [ORIG], issuer=("other root", OTHER_ROOT_KEY))
    inner = shaken_token(stranger)
    with pytest.raises(ChainError, match=r"did not verify.*token 0"):
        verify_div_chains(
            [inner, div_token(first, SECOND, FIRST)],
            resolver(stranger, first),
            (ROOT,),
            AT,
            ("tn", SECOND),
        )


def test_div_chain_without_a_complete_chain_cannot_be_validated():
    origin, first, _second = chain_world()
    credentials = resolver(origin, first)
    with pytest.raises(ChainError):  # the div has no earlier PASSporT whose dest holds its div
        verify_div_chains(
            [div_token(first, SECOND, FIRST)], credentials, (ROOT,), AT, ("tn", SECOND)
        )
    with pytest.raises(ChainError):
        verify_div_chains([original_token(origin)], credentials, (ROOT,), AT, ("tn", FIRST))
    # an innermost token with an unsupported ppt is dropped, so the div cannot complete a chain
    only_div = Policy(supported_ppt=frozenset({"div", "div-o"}))
    with pytest.raises(ChainError):
        verify_div_chains(
            [original_token(origin), div_token(first, SECOND, FIRST)],
            credentials, (ROOT,), AT, ("tn", SECOND), policy=only_div,
        )  # fmt: skip


def test_div_o_nested_opt_is_verified_as_a_chain():
    origin, first, second = chain_world()
    credentials = resolver(origin, first, second)
    original = {"dest": {"tn": [FIRST]}, "iat": NOW, "orig": {"tn": ORIG}}
    inner_token = original_token(origin)
    first_claims = div_o_claims(
        original, inner_token, diverted_from=("tn", FIRST), new_dest={"tn": [SECOND]}
    )
    first_token = passport.create(first_claims, div_header(first.x5u, original=True), first.signer)
    second_claims = div_o_claims(
        {"dest": {"tn": [SECOND]}, "iat": NOW, "orig": {"tn": ORIG}},
        first_token,
        diverted_from=("tn", SECOND),
        new_dest={"tn": [THIRD]},
    )
    outer = passport.create(second_claims, div_header(second.x5u, original=True), second.signer)
    verdict = verify_div_o(outer, credentials, (ROOT,), AT, ("tn", THIRD))
    assert verdict.ok, verdict.reasons
    assert [c["dest"]["tn"] for c in verdict.claims] == [[THIRD], [SECOND], [FIRST]]
    # step 1 and step 2 apply to the outermost
    wrong = verify_div_o(outer, credentials, (ROOT,), AT, ("tn", FIRST))
    assert not wrong.ok
    assert any(why.startswith("step 1") for why in wrong.reasons)
    # an old nested original is caught by the innermost freshness check
    stale_inner = shaken_token(origin, iat=NOW - 7200)
    stale_first = passport.create(
        div_o_claims(original, stale_inner, diverted_from=("tn", FIRST), new_dest={"tn": [SECOND]}),
        div_header(first.x5u, original=True),
        first.signer,
    )
    stale = verify_div_o(stale_first, credentials, (ROOT,), AT, ("tn", SECOND))
    assert not stale.ok
    assert any("innermost iat" in why for why in stale.reasons)
    # a nested token that does not verify is reported, not skipped
    stranger = Party("stranger", [ORIG], issuer=("other root", OTHER_ROOT_KEY))
    bad_first = passport.create(
        div_o_claims(
            original, shaken_token(stranger), diverted_from=("tn", FIRST), new_dest={"tn": [SECOND]}
        ),
        div_header(first.x5u, original=True),
        first.signer,
    )
    untrusted = verify_div_o(
        bad_first, resolver(origin, first, stranger), (ROOT,), AT, ("tn", SECOND)
    )
    assert not untrusted.ok
    assert any("nested at depth" in why for why in untrusted.reasons)
    # the outer token must be a div-o
    with pytest.raises(VerificationError, match="div-o"):
        verify_div_o(inner_token, credentials, (ROOT,), AT, ("tn", FIRST))


def at(seconds):
    return AT + datetime.timedelta(seconds=seconds)


def test_date_freshness_step_4():
    """RFC 8224 sec. 6.2 Step 4: the Date within the window and inside the credential's validity."""
    signer = Party("alice", [ORIG]).cert  # valid from 30 days before AT to 365 days after
    # sixty seconds is RECOMMENDED: the boundary is inside, one second more is stale
    assert check_date_freshness(at(-60), AT, signer=signer) == DateCheck(None, False)
    assert check_date_freshness(at(60), AT) == DateCheck(None, False)
    with pytest.raises(VerificationError, match="60 second"):
        check_date_freshness(at(-61), AT, signer=signer)
    with pytest.raises(VerificationError, match="60 second"):
        check_date_freshness(at(61), AT)  # from the future is refused too, a convention
    # the window is local policy
    assert check_date_freshness(at(-300), AT, window=300).iat_differs is None
    with pytest.raises(VerificationError):
        check_date_freshness(at(-301), AT, window=300)
    # the Date must also be inside the validity period of the credential that signed
    with pytest.raises(VerificationError, match="not_yet_valid"):
        check_date_freshness(
            AT - datetime.timedelta(days=31), AT - datetime.timedelta(days=31), signer=signer
        )
    late = AT + datetime.timedelta(days=366)
    with pytest.raises(VerificationError, match="expired"):
        check_date_freshness(late, late, signer=signer)
    # a naive instant has no meaning and a negative window is a mistake
    with pytest.raises(ValueError, match="timezone-aware"):
        check_date_freshness(datetime.datetime(2026, 6, 1, 12, 0), AT)
    with pytest.raises(ValueError, match="negative"):
        check_date_freshness(AT, AT, window=-1)


def test_date_freshness_compares_the_iat_of_the_full_form():
    """Step 4: if iat differs from the Date but is within policy, Step 5 should use the iat."""
    date = at(-10)
    same = check_date_freshness(date, AT, iat=int(date.timestamp()))
    assert same == DateCheck(False, False)
    near = check_date_freshness(date, AT, iat=NOW - 3)
    assert near == DateCheck(True, True)
    # an iat that differs and is itself stale is not used, and does not fail the request
    stale = check_date_freshness(date, AT, iat=NOW - 3600)
    assert stale == DateCheck(True, False)
    # the Date's whole second is what is compared
    assert check_date_freshness(date + datetime.timedelta(milliseconds=500), AT, iat=NOW - 10) == (
        DateCheck(False, False)
    )


# --- round 12 review C1 (second pass): findings 1, 3, 4, 5, 9 -----------------------------------

VICTIM = "12025550100"


def retargeted(inner_party, div_party, *, original=False):
    """A spoof: ``inner_party`` signs a token for VICTIM's number, ``div_party`` retargets it.

    ``div_party`` holds FIRST only, so the step 2 check over the ``div`` identity passes; whether
    ``inner_party`` may speak for VICTIM is what the verifier has to ask.
    """
    claims = shaken_claims(VICTIM, [FIRST], iat=NOW, attest="A", origid=ORIGID)
    inner = passport.create(claims, shaken_header(inner_party.x5u), inner_party.signer)
    original_claims = {"dest": {"tn": [FIRST]}, "iat": NOW, "orig": {"tn": VICTIM}}
    if original:
        outer_claims = div_o_claims(
            original_claims, inner, diverted_from=("tn", FIRST), new_dest={"tn": [SECOND]}
        )
    else:
        outer_claims = div_claims(
            original_claims, diverted_from=("tn", FIRST), new_dest={"tn": [SECOND]}
        )
    outer = passport.create(
        outer_claims, div_header(div_party.x5u, original=original), div_party.signer
    )
    return inner, outer


def test_div_chain_the_innermost_signer_must_speak_for_its_orig():
    """Round 12 review C1 finding 1: an inner token's signer was never held to its ``orig``.

    RFC 8946 sec. 4.2 step 3 ends: "the verification service validates the relationship of the
    "orig" field to the SIP-level call signaling per the guidance in [RFC8224], Section 6.2, Step
    2", and RFC 8226 sec. 9 gives the signer authority over the numbers its list covers.
    """
    liar = Party("liar", [FIRST])  # a valid STI credential, for another number
    inner, outer = retargeted(liar, liar)
    credentials = resolver(liar)
    target = ("tn", SECOND)
    # the PoC call: nobody says who the originator is, so nothing may be accepted
    (bare,) = _verify_div_chains([inner, outer], credentials, (ROOT,), AT, target, inputs=CHECKED)
    assert not bare.ok
    assert any("originating identity" in why for why in bare.reasons)
    # told the originator, the verifier asks whether the innermost signer may speak for it
    (spoof,) = verify_div_chains(
        [inner, outer], credentials, (ROOT,), AT, target, originator=("tn", VICTIM)
    )
    assert not spoof.ok
    assert any(why.startswith("step 3") and "does not cover" in why for why in spoof.reasons)
    # skipping the comparison with the SIP request never skips the signer's authority
    (skipped,) = verify_div_chains(
        [inner, outer], credentials, (ROOT,), AT, target, originator=None, skip_originator=True
    )
    assert not skipped.ok
    assert any("does not cover" in why for why in skipped.reasons)
    # control: the number's holder signed the inner token
    holder = Party("holder", [VICTIM])
    inner, outer = retargeted(holder, liar)
    credentials = resolver(holder, liar)
    (good,) = verify_div_chains(
        [inner, outer], credentials, (ROOT,), AT, target, originator=("tn", VICTIM)
    )
    assert good.ok, good.reasons
    assert good.checks_skipped == ()
    # and a call whose signalling names another originator is not this chain's call
    (other,) = verify_div_chains(
        [inner, outer], credentials, (ROOT,), AT, target, originator=("tn", ORIG)
    )
    assert not other.ok
    assert any("not the originating identity" in why for why in other.reasons)
    (waived,) = verify_div_chains(
        [inner, outer], credentials, (ROOT,), AT, target, originator=None, skip_originator=True
    )
    assert waived.ok
    assert len(waived.checks_skipped) == 1
    assert "originating" in waived.checks_skipped[0]


def test_div_o_the_innermost_nested_signer_must_speak_for_its_orig():
    liar = Party("liar", [FIRST])
    _inner, outer = retargeted(liar, liar, original=True)
    target = ("tn", SECOND)
    spoof = verify_div_o(outer, resolver(liar), (ROOT,), AT, target, originator=("tn", VICTIM))
    assert not spoof.ok
    assert any(why.startswith("step 3") and "does not cover" in why for why in spoof.reasons)
    bare = _verify_div_o(outer, resolver(liar), (ROOT,), AT, target, inputs=CHECKED)
    assert not bare.ok
    holder = Party("holder", [VICTIM])
    _inner, outer = retargeted(holder, liar, original=True)
    good = verify_div_o(
        outer, resolver(holder, liar), (ROOT,), AT, target, originator=("tn", VICTIM)
    )
    assert good.ok, good.reasons


def corrupt(token):
    return token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")


def test_div_chains_prune_unverified_tokens_before_linking_and_bound_their_number():
    """Round 12 review C1 finding 3: signatures are checked before the chains are enumerated."""
    party = Party("mutual", [FIRST])
    credentials_asked = []
    table = resolver(party)

    def counting(parsed):
        credentials_asked.append(parsed.header["x5u"])
        return table(parsed)

    orig = {"tn": ORIG}
    tokens = []
    for i in range(8):
        claims = {"dest": {"tn": [FIRST]}, "div": {"tn": FIRST}, "iat": NOW + i, "orig": orig}
        tokens.append(passport.create(claims, div_header(party.x5u), party.signer))
    outermost = {"dest": {"tn": [SECOND]}, "div": {"tn": FIRST}, "iat": NOW, "orig": orig}
    tokens.append(passport.create(outermost, div_header(party.x5u), party.signer))
    tokens.append(original_token(party))
    garbage = [corrupt(t) for t in tokens]
    started = datetime.datetime.now(datetime.UTC)
    with pytest.raises(ChainError, match="did not verify"):
        verify_div_chains(garbage, counting, (ROOT,), AT, ("tn", SECOND))
    assert (datetime.datetime.now(datetime.UTC) - started).total_seconds() < 5
    assert len(credentials_asked) == len(garbage)  # every token looked at once, none enumerated
    # the genuine tokens are mutually referring too: the budget refuses them loudly
    with pytest.raises(ChainError, match="budget"):
        verify_div_chains(tokens, counting, (ROOT,), AT, ("tn", SECOND))
    # a request with more tokens than the bound never reaches the credential function
    credentials_asked.clear()
    with pytest.raises(ChainError, match="tokens"):
        verify_div_chains([tokens[0]] * 40, counting, (ROOT,), AT, ("tn", SECOND))
    assert credentials_asked == []


def forge(party, header, payload_text):
    """A token with a chosen payload text and a real signature by ``party``."""
    head = b64url_encode(passport.canonical_json(header))
    message = f"{head}.{b64url_encode(payload_text.encode())}"
    return message + "." + b64url_encode(party.signer.sign(message.encode()))


def test_malformed_claims_leave_only_the_librarys_own_errors():
    """Round 12 review C1 finding 4: TypeError, KeyError, OverflowError and ValueError escaped."""
    origin, first, _second = chain_world()
    credentials = resolver(origin, first)
    target = ("tn", SECOND)
    header = div_header(first.x5u)
    base = '{"dest":{"tn":["%s"]},"div":%s,"iat":%d,"orig":{"tn":"%s"}}'
    for bad in ('"abc"', "{}", "5", '["tn"]', '{"tn":["x"]}'):
        token = forge(first, header, base % (SECOND, bad, NOW, ORIG))
        with pytest.raises(VerificationError):
            verify_div_chains([original_token(origin), token], credentials, (ROOT,), AT, target)
    shaken = shaken_header(origin.x5u)
    payload = '{"attest":"A","dest":{"tn":["%s"]},"iat":%s,"orig":{"tn":"%s"},"origid":"%s"}'
    for iat in ("1" + "0" * 400, "9" * 5000):
        token = forge(origin, shaken, payload % (FIRST, iat, ORIG, ORIGID))
        for skip in (False, True):
            with pytest.raises(VerificationError):
                verify_passport(
                    token, resolver(origin), (ROOT,), AT, originator=("tn", ORIG),
                    skip_freshness=skip,
                )  # fmt: skip
        with pytest.raises(VerificationError):
            verify_div_chains(
                [token, div_token(first, SECOND, FIRST)], credentials, (ROOT,), AT, target
            )


def ca_party_world(ca_numbers, *, ca_extension=True):
    """A sub-CA under ROOT with an optional TNAuthList, and a signer under it holding ORIG."""
    key = ec.generate_private_key(ec.SECP256R1())
    extensions = [(ID_PE_TNAUTHLIST, ca_numbers)] if ca_extension else []
    sub = mint("sub ca", "sti root", key, ROOT_KEY, ca=True, extensions=extensions)
    party = Party("origin", [ORIG], issuer=("sub ca", key))
    return sub, party


def test_the_tn_authlist_of_a_ca_in_the_path_limits_the_signer():
    """Round 12 review C1 finding 5, from RFC 8226 sec. 9 para 2 (a CA's list limits the paths)."""
    sub, party = ca_party_world(tn_list(SECOND))  # the CA may delegate SECOND only
    token = shaken_token(party)
    credentials = resolver(party, intermediates=(sub,))
    with pytest.raises(VerificationError, match=r"CA certificate.*does not cover"):
        verify_passport(token, credentials, (ROOT,), AT, originator=("tn", ORIG))
    # the same check on the bare function, given the certificates of the path
    with pytest.raises(VerificationError, match="CA certificate"):
        check_tn_authority(party.cert, ("tn", ORIG), ca_certificates=(sub,))
    check_tn_authority(party.cert, ("tn", ORIG))  # without the path the old answer stands
    # controls: a CA that covers the number, and a CA with no list (unrestricted)
    covering, party = ca_party_world(tn_list(ORIG, SECOND))
    verified = verify_passport(
        shaken_token(party), resolver(party, intermediates=(covering,)), (ROOT,), AT,
        originator=("tn", ORIG),
    )  # fmt: skip
    assert verified.checks_skipped == ()
    unrestricted, party = ca_party_world(b"", ca_extension=False)
    assert verify_passport(
        shaken_token(party), resolver(party, intermediates=(unrestricted,)), (ROOT,), AT,
        originator=("tn", ORIG),
    )  # fmt: skip
    # a CA whose list names a Service Provider Code cannot be resolved here: refused
    spc_list = seq(tlv(0xA0, ia5("1234")))
    spc_ca, party = ca_party_world(spc_list)
    with pytest.raises(VerificationError, match="Service Provider Code"):
        verify_passport(
            shaken_token(party), resolver(party, intermediates=(spc_ca,)), (ROOT,), AT,
            originator=("tn", ORIG),
        )  # fmt: skip
    # a malformed list on a CA fails closed
    broken, party = ca_party_world(b"\x04\x00")
    with pytest.raises(VerificationError, match="malformed"):
        verify_passport(
            shaken_token(party), resolver(party, intermediates=(broken,)), (ROOT,), AT,
            originator=("tn", ORIG),
        )  # fmt: skip


def test_the_tn_authlist_of_the_trust_anchor_limits_the_signer():
    key = ec.generate_private_key(ec.SECP256R1())
    limited_root = mint(
        "limited root", "limited root", key, key, ca=True,
        extensions=[(ID_PE_TNAUTHLIST, tn_list(SECOND))],
    )  # fmt: skip
    party = Party("origin", [ORIG], issuer=("limited root", key))
    with pytest.raises(VerificationError, match=r"CA certificate.*does not cover"):
        verify_passport(
            shaken_token(party), resolver(party), (limited_root,), AT, originator=("tn", ORIG)
        )


def test_the_div_signers_are_held_to_the_cas_in_their_paths_too():
    sub, party = ca_party_world(tn_list(SECOND))
    inner = shaken_token(party)
    div = div_token(party, SECOND, FIRST)
    # the CA allows SECOND, and the party's own list allows ORIG only: step 2 (the div identity
    # FIRST) fails on the party's list, and the innermost check (ORIG) fails on the CA's
    (verdict,) = verify_div_chains(
        [inner, div], resolver(party, intermediates=(sub,)), (ROOT,), AT, ("tn", SECOND)
    )
    assert not verdict.ok
    assert any("CA certificate" in why for why in verdict.reasons)


def test_the_absent_permitted_claim_parameter_reaches_verify_passport():
    """Finding 9: ROADMAP `finding.rfc8226-absent-permitted-claim`; the default is RFC 9118's rule."""
    permitted = (ID_PE_JWT_CLAIM_CONSTRAINTS, constraints(permitted=("confidence", "high")))
    party = Party("confident", [ORIG], extra=[permitted])
    token = shaken_token(party)  # carries no "confidence" claim
    assert verify_passport(token, resolver(party), (ROOT,), AT, skip_authority=True)
    strict = Policy(absent_permitted_claim_invalid=True)
    with pytest.raises(VerificationError) as caught:
        verify_passport(token, resolver(party), (ROOT,), AT, skip_authority=True, policy=strict)
    assert caught.value.reasons == ("confidence must appear (permittedValues, RFC 8226 sec. 8)",)
