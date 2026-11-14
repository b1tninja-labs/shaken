"""Verifying PASSporTs: one token, and the chains of diverted calls (RFC 8224 sec. 6.2, RFC 8946 sec. 4.2).

``verify_passport`` runs, in this order, what a verification service owes one full-form token once
the caller has found the credential: parse (an unsupported ``ppt`` is refused), validate the signer
certificate's chain to the caller's pinned anchors (``credentials.validate_chain``, the whole of
RFC 5280 sec. 6.1), check the ES256 signature under that certificate's key, hold the claims to the
certificate's JWT Claim Constraints (RFC 8226 sec. 8 and RFC 9118 sec. 3, both extensions when both
are present), check the freshness of ``iat`` against ``Policy.freshness`` and hold the signer to the
originating number (``originator``). Everything fails closed: any step that cannot be completed is
a ``VerificationError``, never a pass. The last two checks are on by default; ``skip_freshness``
and ``skip_authority`` turn each off, and ``Verified.checks_skipped`` records what was skipped.

``verify_div_chains`` and ``verify_div_o`` apply RFC 8946 sec. 4.2 steps 1 to 5 (and sec. 5.1 for
the nested ``opt`` of "div-o") on top of that. The credential for each token comes from a caller
supplied function, because fetching ``x5u`` is the network's and the trust anchors are the owner's
decision (ROADMAP.md); nothing here reads a store or opens a socket. The div verifiers verify every
token before linking any (a bounded number of them), and hold the innermost signer to its own
``orig`` as well as the outermost to the ``div`` identity.

What is not done here: the comparison of ``orig`` and ``dest`` with the SIP ``From`` and ``To``
(``verify.binding``), the compact form, and the ``attest`` policy. ``verify_request``, which would
take SIP headers, is still a stub.

Freshness windows are conventions of the caller's ``Policy``: sixty seconds is the RECOMMENDED
default (RFC 8224 sec. 6.2 Step 4), and RFC 8946 sec. 4.2 step 4 says a longer window for the
innermost PASSporT of a transferred call "on the order of three hours" might suffice. A token
dated in the future by more than the window is refused too: the RFCs do not say, and a token from
the future cannot be fresh.
"""

from __future__ import annotations

import dataclasses
import datetime
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pkix.result
import pkix.validity

from . import claimconstraints, passport, tnauth
from .credentials import ChainResult, CredentialError, signer_verifier, validate_chain
from .div import MAX_PASSPORTS, PPT_DIV, PPT_DIV_O, ChainError, DivChain, link_chains
from .jws import JwsError, b64url_decode

if TYPE_CHECKING:
    from asn1core.cert import Certificate

    Headers = Any  # placeholder: give it a real type in the milestone that needs it
    TrustStore = Any  # placeholder: give it a real type in the milestone that needs it
    Verification = Any  # placeholder: give it a real type in the milestone that needs it

__all__ = [
    "Credentials",
    "DateCheck",
    "DivVerdict",
    "Policy",
    "VerificationError",
    "Verified",
    "check_date_freshness",
    "check_originator",
    "check_tn_authority",
    "verify_div_chains",
    "verify_div_o",
    "verify_passport",
    "verify_request",
]

_MAX_OPT_DEPTH = 16  # a bound on the nested "opt" walk, not a protocol limit

Credentials = Callable[[passport.ParsedToken], tuple["Certificate", tuple["Certificate", ...]]]
"""Given a parsed token, return its signer certificate and the intermediates to try.

The caller reads the ``x5u`` header (or whatever its policy allows), fetches under its own bounds
and returns what it got. Raise ``credentials.CredentialError`` when there is none.
"""


class VerificationError(ValueError):
    """A token or chain that does not verify. ``reasons`` lists every rule it broke when known."""

    def __init__(self, message: str, reasons: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.reasons = tuple(reasons)


@dataclass(frozen=True, slots=True)
class Policy:
    """Local policy for a verification (RFC 8224 sec. 6.2.1 leaves it to the verifier).

    ``freshness`` is the window in seconds around the verification time (sixty is RECOMMENDED).
    ``innermost_freshness`` is the window for the innermost PASSporT of a diverted call, and
    defaults to ``freshness``. ``check_innermost`` turns off the RECOMMENDED innermost check.
    ``supported_ppt`` is every ``ppt`` this verifier understands; a token carrying another is not
    verified (RFC 8224 sec. 6.2 Step 1).
    """

    freshness: int = 60
    innermost_freshness: int | None = None
    check_innermost: bool = True
    supported_ppt: frozenset[str] = frozenset({"shaken", "div", "div-o"})
    absent_permitted_claim_invalid: bool = False
    """The owner's choice on RFC 8226 sec. 8's two readings (``claimconstraints.check_claims``)."""

    def __post_init__(self) -> None:
        for window in (self.freshness, self.innermost_freshness):
            if window is not None and window < 0:
                raise ValueError("a freshness window cannot be negative")


@dataclass(frozen=True, slots=True)
class Verified:
    """A token that passed ``verify_passport``: what was parsed and the chain that vouched for it.

    ``constraints_applied`` is the number of JWT Claim Constraints extensions the claims were held
    to (0, 1 or 2). ``chain.checked`` says exactly which RFC 5280 checks stand behind the chain.
    ``checks_skipped`` lists, in words, each check the caller turned off (``skip_freshness``,
    ``skip_authority``); empty means the freshness and the originator authority were both checked.
    """

    token: passport.ParsedToken
    chain: ChainResult
    constraints_applied: int
    checks_skipped: tuple[str, ...] = ()

    @property
    def signer(self) -> Certificate:
        return self.chain.path[0]


def _check_fresh(iat: int, at: datetime.datetime, window: int, what: str) -> None:
    if abs(at.timestamp() - iat) > window:
        raise VerificationError(f"the {what} iat {iat} is outside the {window} second window")


@dataclass(frozen=True, slots=True)
class DateCheck:
    """The outcome of a passing ``check_date_freshness``.

    ``iat_differs`` is ``None`` when no ``iat`` was given, else whether it names another second
    than the Date. ``use_iat`` is true when RFC 8224 sec. 6.2 Step 4 says the signature check
    (Step 5) should be computed with the ``iat`` in place of the Date.
    """

    iat_differs: bool | None
    use_iat: bool


def check_date_freshness(
    date: datetime.datetime,
    at: datetime.datetime,
    *,
    window: int = 60,
    signer: Certificate | None = None,
    iat: int | None = None,
) -> DateCheck:
    """RFC 8224 sec. 6.2 Step 4: is the request's Date fresh, and inside the signing credential's validity.

    ``date`` is the SIP ``Date`` header already parsed to a timezone-aware instant and ``at`` the
    verification time; no SIP request is modelled. Step 4: the Date must meet local policy for
    freshness ("sixty seconds is RECOMMENDED", ``window``) and "fall within the validity period
    of the credential used to sign" (``signer``, checked at the Date by ``pkix.validity``; pass
    ``None`` to skip that half). A Date from the future by more than ``window`` is refused as
    well, a convention this package applies everywhere (``Policy``): the RFC names only stale
    values. The Date has one-second resolution, so the comparison is in whole seconds.

    With ``iat`` (the full form of PASSporT): "the verifier SHOULD compare the iat value ... to
    the Date". When they differ and the ``iat`` is itself within ``window`` of ``at``, the result
    says ``use_iat`` so Step 5 is computed with the ``iat`` instead of the Date. An ``iat`` that
    differs and is not fresh is not used, and does not fail this check: the RFC attaches no
    refusal to it, and the Date is then what the signature must cover.

    Raises:
        VerificationError: the Date is stale or from the future, or outside the credential's
            validity. RFC 8224 sec. 6.2.2 maps a stale Date to a 403 "Forbidden" response.
        ValueError: ``date`` or ``at`` is naive, or ``window`` is negative.
    """
    for name, value in (("date", date), ("at", at)):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{name} must be timezone-aware")
    if window < 0:
        raise ValueError("a freshness window cannot be negative")
    date_seconds = int(date.timestamp())
    if abs(int(at.timestamp()) - date_seconds) > window:
        raise VerificationError(f"the Date header is outside the {window} second window")
    if signer is not None:
        result = pkix.validity.check_validity(signer, date)
        if not result.ok:
            raise VerificationError(
                f"the Date header is outside the signing credential's validity ({result.reason})"
            )
    if iat is None:
        return DateCheck(None, False)
    differs = iat != date_seconds
    return DateCheck(differs, differs and abs(int(at.timestamp()) - iat) <= window)


def verify_passport(
    token: str,
    credentials: Credentials,
    anchors: tuple[Certificate, ...],
    at: datetime.datetime,
    *,
    policy: Policy | None = None,
    max_age: int | None = None,
    originator: tuple[str, str] | None = None,
    skip_freshness: bool = False,
    skip_authority: bool = False,
    inputs: pkix.result.PathInputs | None = None,
) -> Verified:
    """Verify one full-form PASSporT as of ``at`` (RFC 8224 sec. 6.2 Steps 1, 3, 4, 5; RFC 8226 sec. 8).

    ``inputs`` is the RFC 5280 sec. 6.1.1 input of the chain walk. Its default refuses every chain,
    because revocation is neither checked nor waived: pass ``PathInputs(revocation=<checker>)``, or
    ``PathInputs(allow_unchecked_revocation=True)`` to accept an unchecked chain, which is then
    named in ``Verified.checks_skipped``.

    Order: parse, resolve the credential, validate its chain to ``anchors``, check the signature
    under the signer certificate's key, hold the claims to the certificate's claim constraints,
    then check freshness. The constraints are applied only after the chain was accepted, so a
    certificate nobody trusts never decides anything. A certificate carrying both RFC 8226 and
    RFC 9118 constraints is held to both (PORTFOLIO.md sec. 9 item 15).

    Freshness (RFC 8224 sec. 6.2 Step 4) is checked by default: ``iat`` must be within ``max_age``
    seconds of ``at``, or within ``policy.freshness`` (sixty) when ``max_age`` is not given.
    ``skip_freshness=True`` turns it off, for a caller that checks the SIP ``Date`` itself
    (``check_date_freshness``) or is replaying old traffic.

    ``originator`` is the originating identity the caller derived from the SIP signalling, as
    ``("tn", canonical number)`` (RFC 8224 sec. 6.2 Step 2, never the token's own ``orig``).
    :func:`check_originator` runs after the chain and the signature were accepted: the token must
    name that identity and its signer must hold authority over it (RFC 8226 sec. 9). It applies to
    a "shaken" token only. Without ``originator`` there is nothing to hold the signer to, so the
    call is refused unless ``skip_authority=True`` says the caller decides authority elsewhere
    (the ``div`` verifiers do, for the diversion identity). Every skipped check is named in
    ``Verified.checks_skipped``.

    Raises:
        VerificationError: any step failed; ``reasons`` lists constraint violations.
    """
    policy = policy or Policy()
    try:
        parsed = passport.parse(token, supported_ppt=policy.supported_ppt)
        signer, intermediates = credentials(parsed)
        chain = validate_chain(signer, intermediates, anchors, at, inputs)
        passport.verify(token, signer_verifier(chain.path[0]), supported_ppt=policy.supported_ppt)
    except (passport.PassportError, CredentialError) as error:
        raise VerificationError(str(error)) from error
    try:
        constraints = claimconstraints.from_certificate(chain.path[0])
    except claimconstraints.ClaimConstraintsError as error:
        raise VerificationError(f"the signer's claim constraints are malformed: {error}") from error
    problems = claimconstraints.check_claims(
        constraints,
        parsed.payload,
        absent_permitted_claim_invalid=policy.absent_permitted_claim_invalid,
    )
    if problems:
        raise VerificationError("the claims break the certificate's constraints", problems)
    skipped: list[str] = []
    if not chain.revocation_checked:
        skipped.append("revocation of the chain (RFC 5280 sec. 6.1.3(a)(3)) was not checked")
    if skip_freshness:
        skipped.append("freshness of iat (RFC 8224 sec. 6.2 Step 4) was not checked")
    else:
        _check_fresh(
            parsed.payload["iat"], at, policy.freshness if max_age is None else max_age, "token"
        )
    if originator is None and not skip_authority:
        raise VerificationError(
            "the signer's authority over the originating number is not checked: pass "
            "originator=('tn', number) from the SIP request, or skip_authority=True to decide it "
            "elsewhere (RFC 8224 sec. 6.2 Step 2, RFC 8226 sec. 9)"
        )
    verified = Verified(parsed, chain, len(constraints))
    if originator is not None:
        check_originator(verified, originator)
    else:
        skipped.append("TN authority of the signer (RFC 8226 sec. 9) was not checked")
    return dataclasses.replace(verified, checks_skipped=tuple(skipped))


def check_originator(verified: Verified, originator: tuple[str, str]) -> None:
    """Hold a verified "shaken" token to the originating identity of the call (RFC 8224 sec. 6.2.4, RFC 8226 sec. 9).

    ``originator`` is ``("tn", number)``: the number the caller took from the SIP request and
    canonicalised (``numbers.canonicalize_tn``). RFC 8224 sec. 6.2.4 says a verifier "MUST NOT treat
    the value in the "orig" of a full-form PASSporT as the originating identity of the call", so two
    things are checked, in this order, and the first failure ends the call:

    * the token's ``orig`` is that identity (a token about another number is a cut-and-paste of
      someone else's signature, which the signature check alone would not catch for a full form
      whose caller recomputes nothing); and
    * the signer certificate's TNAuthList covers it (``check_tn_authority``), so the service
      provider that signed was entitled to speak for the number.

    This is the part of the originator check that needs no SIP model; the extraction of the number
    from ``From`` or ``P-Asserted-Identity`` is the caller's (``verify_request``, still pending).
    Only a telephone number has an authority a TNAuthList can show, so a URI originator is refused,
    and so is any token that is not a "shaken" PASSporT (the "div" identity has its own check in
    ``verify_div_chains``).

    Raises:
        VerificationError: the token is not "shaken", the originator is not a telephone number, the
            token names another originator, or the signer lacks authority over it.
    """
    kind, value = originator
    if verified.token.ppt != "shaken":
        raise VerificationError(
            f"the originator check applies to a shaken PASSporT, this one is {verified.token.ppt!r}"
        )
    if kind != "tn":
        raise VerificationError(
            f"authority over a {kind!r} originator cannot be shown by a TNAuthList"
        )
    claimed = verified.token.payload["orig"]
    if claimed.get("tn") != value:
        raise VerificationError(
            "the token's orig is not the originating identity of the call (RFC 8224 sec. 6.2.4)"
        )
    check_tn_authority(verified.signer, originator, ca_certificates=_ca_certificates(verified))


def _ca_certificates(verified: Verified) -> tuple[Certificate, ...]:
    """The certificates above the signer in its accepted path, and the trust anchor itself."""
    return (*verified.chain.path[1:], verified.chain.anchor)


def check_tn_authority(
    signer: Certificate,
    identifier: tuple[str, str],
    *,
    ca_certificates: Sequence[Certificate] = (),
) -> None:
    """Refuse unless ``signer``'s TN Authorization List authorises ``identifier`` (RFC 8226 sec. 9).

    ``identifier`` is ``("tn", digits)`` or ``("uri", text)``. Only a telephone number can be
    covered by a TNAuthList, so a URI is refused (nothing here can show authority over it), as is a
    certificate with no list, a number the list does not cover, and a number whose answer depends
    on a Service Provider Code registry this package does not have (``tnauth.covers`` returns
    ``None``). Call it after chain validation.

    ``ca_certificates`` are the other certificates of the accepted path, the intermediates and the
    trust anchor (``Verified.chain.path[1:]`` and ``.anchor``; ``verify_passport`` and the div
    verifiers pass them). RFC 8226 sec. 9: "In a CA certificate, the TN Authorization List limits
    the set of TNs for certification paths that include this certificate." So each of them that
    carries a list must cover the number too; one without a list is unrestricted, and one whose
    answer needs a Service Provider Code registry, or whose list is malformed, refuses. Called
    without them the check covers the signer's own list only, which is not the whole rule.
    """
    kind, value = identifier
    if kind != "tn":
        raise VerificationError(
            f"authority over a {kind!r} identifier cannot be shown by a TNAuthList"
        )
    for ca in ca_certificates:
        try:
            ca_entries = tnauth.from_certificate(ca)
        except tnauth.TNAuthListError as error:
            raise VerificationError(
                f"the TNAuthList of a CA certificate in the path is malformed: {error}"
            ) from error
        if ca_entries is None:
            continue
        ca_answer = tnauth.covers(ca_entries, value)
        if ca_answer is None:
            raise VerificationError(
                "the TNAuthList of a CA certificate in the path holds a Service Provider Code, "
                "which needs a registry"
            )
        if not ca_answer:
            raise VerificationError(
                f"the TNAuthList of a CA certificate in the path does not cover {value} "
                "(RFC 8226 sec. 9)"
            )
    try:
        entries = tnauth.from_certificate(signer)
    except tnauth.TNAuthListError as error:
        raise VerificationError(f"the signer's TNAuthList is malformed: {error}") from error
    if entries is None:
        raise VerificationError("the signer certificate has no TNAuthList")
    answer = tnauth.covers(entries, value)
    if answer is None:
        raise VerificationError(
            "the signer's TNAuthList holds a Service Provider Code, which needs a registry"
        )
    if not answer:
        raise VerificationError(f"the signer's TNAuthList does not cover {value}")


@dataclass(frozen=True, slots=True)
class DivVerdict:
    """The outcome for one chain: its claims sets (outermost first), whether it verified and why not.

    ``ok`` is true only when every check of RFC 8946 sec. 4.2 steps 1 to 5 passed; ``reasons`` is
    then empty. A failed chain lists every reason found, not only the first. ``checks_skipped``
    names a check the caller turned off (``skip_originator``) on a chain that is ``ok`` without it.
    """

    claims: tuple[Mapping[str, Any], ...]
    ok: bool
    reasons: tuple[str, ...]
    checks_skipped: tuple[str, ...] = ()


def _div_identity(claims: Mapping[str, Any]) -> tuple[str, str]:
    div = claims["div"]
    kind = "tn" if "tn" in div else "uri"
    return kind, div[kind]


def _dest_holds(dest: Mapping[str, Any], identifier: tuple[str, str]) -> bool:
    kind, value = identifier
    return value in dest.get(kind, ())


def _ppt_of(token: str) -> str | None:
    """The ``ppt`` of a token's header, read without trusting anything else about it."""
    try:
        header = json.loads(b64url_decode(token.split(".", 1)[0]))
    except (JwsError, ValueError):
        return None
    ppt = header.get("ppt") if isinstance(header, dict) else None
    return ppt if isinstance(ppt, str) else None


def _judge(
    claims: tuple[Mapping[str, Any], ...],
    verified: Sequence[Verified | VerificationError],
    call_target: tuple[str, str],
    at: datetime.datetime,
    policy: Policy,
    originator: tuple[str, str] | None,
    skip_originator: bool,
) -> DivVerdict:
    """Steps 1 to 5 of RFC 8946 sec. 4.2 over a chain whose members are already verified or failed."""
    reasons: list[str] = []
    skipped: list[str] = []
    outermost, innermost = claims[0], claims[-1]
    # step 1: the outermost dest against the target of the call
    if not _dest_holds(outermost["dest"], call_target):
        reasons.append("step 1: the outermost dest does not hold the call target")
    # steps 2 and 5: every signature; the outermost signer's authority over the div identity
    for position, outcome in enumerate(verified):
        if isinstance(outcome, VerificationError):
            reasons.append(f"step 5: member {position} does not verify: {outcome}")
            reasons.extend(f"  {why}" for why in outcome.reasons)
    first = verified[0]
    if isinstance(first, Verified):
        try:
            check_tn_authority(
                first.signer, _div_identity(outermost), ca_certificates=_ca_certificates(first)
            )
        except VerificationError as error:
            reasons.append(f"step 2: {error}")
    # step 3: one orig through the whole chain
    if any(member["orig"] != innermost["orig"] for member in claims):
        reasons.append("step 3: the orig differs between members of the chain")
    # step 3, last sentence: the relationship of orig to the SIP-level signalling, RFC 8224 sec.
    # 6.2 Step 2 (the originator) and Step 3 (the signer's authority over it), as for one token
    _judge_originator(innermost, verified[-1], originator, skip_originator, reasons, skipped)
    # step 4: freshness of the outermost (MUST) and the innermost (RECOMMENDED)
    try:
        _check_fresh(outermost["iat"], at, policy.freshness, "outermost")
    except VerificationError as error:
        reasons.append(f"step 4: {error}")
    if policy.check_innermost:
        window = (
            policy.freshness if policy.innermost_freshness is None else policy.innermost_freshness
        )
        try:
            _check_fresh(innermost["iat"], at, window, "innermost")
        except VerificationError as error:
            reasons.append(f"step 4: {error}")
    return DivVerdict(claims, not reasons, tuple(reasons), tuple(skipped))


def _judge_originator(
    innermost: Mapping[str, Any],
    outcome: Verified | VerificationError,
    originator: tuple[str, str] | None,
    skip_originator: bool,
    reasons: list[str],
    skipped: list[str],
) -> None:
    """The innermost token: is its ``orig`` the call's originator, and may its signer speak for it.

    Round 12 review C1 finding 1: the verdicts used to check the authority of the outermost signer
    over the ``div`` identity and nothing about the innermost one, so a provider with any valid STI
    credential could carry a victim's number in an inner token. The signer's authority over the
    ``orig`` it signed is always checked; ``skip_originator`` skips only the comparison with the
    identity the caller derived from the SIP request.
    """
    if "div" in innermost:
        reasons.append(
            "step 3: the chain does not end in a PASSporT without a div claim (sec. 4.2 para 2)"
        )
        return
    kind, value = next(iter(innermost["orig"].items()))
    if originator is not None:
        if originator != (kind, value):
            reasons.append(
                "step 3: the innermost orig is not the originating identity of the call "
                "(RFC 8224 sec. 6.2.4)"
            )
    elif skip_originator:
        skipped.append(
            "the innermost orig was not compared with the originating identity of the call "
            "(RFC 8946 sec. 4.2 step 3, RFC 8224 sec. 6.2 Step 2)"
        )
    else:
        reasons.append(
            "step 3: the originating identity of the call was not given: pass originator=('tn', "
            "number) from the SIP request, or skip_originator=True to decide it elsewhere"
        )
    if isinstance(outcome, Verified):
        try:
            check_tn_authority(
                outcome.signer, (kind, value), ca_certificates=_ca_certificates(outcome)
            )
        except VerificationError as error:
            reasons.append(f"step 3: the innermost signer has no authority over its orig: {error}")


def verify_div_chains(
    tokens: Sequence[str],
    credentials: Credentials,
    anchors: tuple[Certificate, ...],
    at: datetime.datetime,
    call_target: tuple[str, str],
    *,
    policy: Policy | None = None,
    inputs: pkix.result.PathInputs | None = None,
    originator: tuple[str, str] | None = None,
    skip_originator: bool = False,
    max_tokens: int = MAX_PASSPORTS,
) -> tuple[DivVerdict, ...]:
    """Verify the "div" PASSporTs among ``tokens`` (every Identity header of a request), RFC 8946 sec. 4.2.

    Every token is verified first (signature, chain, claim constraints), and only the tokens that
    verified are linked into chains (``div.link_chains``), so tokens with garbage signatures cannot
    make the enumeration large (round 12 review C1 finding 3). At most ``max_tokens`` are taken, and
    the linking has its own budget; both refuse loudly with ``ChainError``. Each chain gets one
    ``DivVerdict``: the outermost ``dest`` must hold ``call_target`` (step 1), the outermost signer
    must have authority over the ``div`` identity (step 2, by TNAuthList, the CA certificates of
    its path included), every member must share the ``orig`` (step 3), the outermost ``iat`` must
    be fresh and the innermost one too unless the policy turns that RECOMMENDED check off
    (step 4), and every member's signature must have verified (step 5). Tokens with a ``ppt`` the
    policy does not support are left out before linking, so a "div" that referred to one cannot
    complete a chain.

    ``originator`` is the originating identity the caller derived from the SIP request, as
    ``("tn", number)``: the last sentence of step 3 asks that the innermost ``orig`` be validated
    against the signalling "per the guidance in [RFC8224], Section 6.2, Step 2". The innermost
    ``orig`` must equal it, and the innermost signer's TNAuthList (and its CA certificates') must
    cover that ``orig`` (RFC 8224 sec. 6.2 Step 3, RFC 8226 sec. 9), always. Without ``originator``
    a chain is not ``ok`` unless ``skip_originator=True`` says the caller compares it elsewhere,
    which skips the comparison only and is named in ``DivVerdict.checks_skipped``.

    Raises:
        div.ChainError: no complete chain can be built (sec. 4.2 para 2: "div" validation cannot
            complete; the caller may still ``verify_passport`` the non-"div" tokens), or a budget
            ran out. When tokens were left out because they did not verify, the message names them.
        VerificationError: a token is not a PASSporT at all.
    """
    policy = policy or Policy()
    if len(tokens) > max_tokens:
        raise ChainError(f"{len(tokens)} tokens is over the budget of {max_tokens} tokens")
    kept = [t for t in tokens if (_ppt_of(t) is None or _ppt_of(t) in policy.supported_ppt)]
    try:
        parsed = [passport.parse(t, supported_ppt=policy.supported_ppt) for t in kept]
    except passport.PassportError as error:
        raise VerificationError(str(error)) from error
    outcomes: list[Verified | VerificationError] = []
    for token in kept:
        try:
            outcomes.append(
                verify_passport(
                    token,
                    credentials,
                    anchors,
                    at,
                    policy=policy,
                    skip_freshness=True,  # step 4 is _judge's, with the innermost window
                    skip_authority=True,  # steps 2 and 3 are _judge's, over the div identity and orig
                    inputs=inputs,
                )
            )
        except VerificationError as error:
            outcomes.append(error)
    good = [i for i, outcome in enumerate(outcomes) if isinstance(outcome, Verified)]
    try:
        chains: tuple[DivChain, ...] = link_chains(
            [parsed[i].payload for i in good], max_passports=max_tokens
        )
    except ChainError as error:
        failed = [
            f"token {i}: {outcome}"
            for i, outcome in enumerate(outcomes)
            if isinstance(outcome, VerificationError)
        ]
        if failed:
            raise ChainError(
                f"{error}; {len(failed)} token(s) did not verify and were left out ("
                + "; ".join(failed)
                + ")"
            ) from error
        raise
    position = {id(parsed[i].payload): i for i in good}
    return tuple(
        _judge(
            chain.claims,
            [outcomes[position[id(member)]] for member in chain.claims],
            call_target,
            at,
            policy,
            originator,
            skip_originator,
        )
        for chain in chains
    )


def verify_div_o(
    token: str,
    credentials: Credentials,
    anchors: tuple[Certificate, ...],
    at: datetime.datetime,
    call_target: tuple[str, str],
    *,
    policy: Policy | None = None,
    inputs: pkix.result.PathInputs | None = None,
    originator: tuple[str, str] | None = None,
    skip_originator: bool = False,
) -> DivVerdict:
    """Verify a "div-o" PASSporT and the PASSporTs nested in its ``opt`` claim (RFC 8946 sec. 5.1).

    No linking is needed: the chain is the nesting. The same checks as ``verify_div_chains`` run
    (sec. 5.1 para 3), and for each nested token its ``dest`` must hold the ``div`` identity of the
    token that encloses it and its ``orig`` must equal the enclosing one. Nested "div-o" tokens
    are followed through their own ``opt``, down to a token without one. The outermost signer's
    authority over its ``div`` identity is checked as in step 2; the other nested signers' is not,
    since sec. 4.2 asks for the outermost only, except the innermost's authority over its ``orig``
    and its comparison with ``originator``, exactly as in ``verify_div_chains``.

    Raises:
        VerificationError: the outer token is not a "div-o" PASSporT, or is malformed.
    """
    policy = policy or Policy()
    outcomes: list[Verified | VerificationError] = []
    claims: list[Mapping[str, Any]] = []
    structure: list[str] = []
    current = token
    for depth in range(_MAX_OPT_DEPTH):
        try:
            verified = verify_passport(
                current,
                credentials,
                anchors,
                at,
                policy=policy,
                skip_freshness=True,  # step 4 is _judge's, with the innermost window
                skip_authority=True,  # step 2 is _judge's, over the div identity
                inputs=inputs,
            )
        except VerificationError as error:
            if depth == 0 and not claims:
                try:
                    passport.parse(current, supported_ppt=policy.supported_ppt)
                except passport.PassportError as parse_error:
                    raise VerificationError(str(parse_error)) from parse_error
            outcomes.append(error)
            break
        payload = verified.token.payload
        if depth == 0 and (verified.token.ppt != PPT_DIV_O or "div" not in payload):
            raise VerificationError('the outer token is not a "div-o" PASSporT (RFC 8946 sec. 5)')
        if "div" in payload and verified.token.ppt not in {PPT_DIV, PPT_DIV_O}:
            # a "shaken" token with a div claim has no div shape to read: stop, and say so
            structure.append(f"sec. 5.1: nested token {depth} carries a div claim but is not div")
            outcomes.append(verified)
            break
        if claims:
            enclosing = claims[-1]
            if payload["orig"] != enclosing["orig"]:
                structure.append(f"sec. 5.1: nested token {depth} has another orig")
            if not _dest_holds(payload["dest"], _div_identity(enclosing)):
                structure.append(f"sec. 5.1: nested token {depth} dest does not hold the div")
        outcomes.append(verified)
        claims.append(payload)
        nested = payload.get("opt")
        if "div" not in payload or not isinstance(nested, str):
            break
        current = nested
    else:
        structure.append("sec. 5.1: the opt nesting is deeper than the bound")
    if not claims:
        return DivVerdict((), False, tuple(f"step 5: {outcome}" for outcome in outcomes))
    verdict = _judge(
        tuple(claims),
        outcomes[: len(claims)],
        call_target,
        at,
        policy,
        originator,
        skip_originator,
    )
    extra = [
        f"step 5: the token nested at depth {len(claims)} does not verify: {outcome}"
        for outcome in outcomes[len(claims) :]
        if isinstance(outcome, VerificationError)
    ]
    reasons = (*verdict.reasons, *structure, *extra)
    return DivVerdict(verdict.claims, not reasons, tuple(reasons), verdict.checks_skipped)


def verify_request(headers: Headers, store: TrustStore) -> Verification:
    """Pending behaviour defined by RFC 8224 sec. 6.2.

    Not implemented yet. See the ``verify.verify_request()`` row in ROADMAP.md; this stub
    raises on purpose so nothing downstream mistakes it for working code.
    """
    raise NotImplementedError("verify_request() is not implemented: RFC 8224 sec. 6.2")
