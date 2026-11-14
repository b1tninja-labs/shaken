"""Reading the credential a PASSporT points at: certificates, signer keys, TN authority.

``load_certificates`` and ``signer_verifier`` are the parts that need no network and no trust
decision: parse what was fetched (certificate parsing is ``asn1core``'s, strict DER) and turn a
certificate's public key into the verifier ``passport.verify`` takes. ``resolve``, which fetches
from ``x5u`` under bounds, is not written: it needs the network rules of ROADMAP.md section 5.
``validate_chain`` validates a chain to a pinned STI trust anchor with ``pkix.validate``, the whole
of RFC 5280 section 6.1.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pkix
import pkix.chain
import pkix.errors
import pkix.result
import pkix.validity
from asn1core import names_equal, pem
from asn1core.cert import Certificate, parse_certificate
from asn1core.errors import Asn1Error

from .jws import Es256Verifier, JwsError

if TYPE_CHECKING:
    from typing import Any

    TrustStore = Any  # placeholder: give it a real type in the milestone that needs it

__all__ = [
    "MAX_CHAIN",
    "ChainResult",
    "CredentialError",
    "load_certificates",
    "resolve",
    "signer_verifier",
    "validate_chain",
]

MAX_CHAIN = 8
"""Most certificates ``load_certificates`` returns. A convention of this library, not an RFC limit."""


class CredentialError(ValueError):
    """What was fetched is not a usable certificate or chain."""


def load_certificates(data: bytes) -> tuple[Certificate, ...]:
    """Parse a PEM bundle of ``CERTIFICATE`` blocks, or one bare DER certificate, with asn1core.

    Order is preserved: by convention the signer's certificate comes first. More than
    ``MAX_CHAIN`` certificates, or none, is refused.
    """
    try:
        if b"-----BEGIN" in data:
            blocks = pem.certificates(data)
            if not blocks:
                raise CredentialError("no CERTIFICATE block in the PEM data")
            if len(blocks) > MAX_CHAIN:
                raise CredentialError(f"more than {MAX_CHAIN} certificates")
            return tuple(parse_certificate(block.der) for block in blocks)
        return (parse_certificate(data),)
    except Asn1Error as error:
        raise CredentialError(f"not a certificate: {error}") from error


def signer_verifier(certificate: Certificate) -> Es256Verifier:
    """The ES256 verifier for the key in ``certificate``. Refuses any key that is not P-256."""
    try:
        return Es256Verifier.from_spki_der(certificate.subject_public_key_info)
    except JwsError as error:
        raise CredentialError(str(error)) from error


def resolve(x5u: str | None, x5c: list | None, store: TrustStore) -> Certificate:
    """Pending behaviour defined by RFC 8225 sec. 4.3.

    Not implemented yet. See the ``credentials.resolve()`` row in ROADMAP.md; this stub
    raises on purpose so nothing downstream mistakes it for working code.
    """
    raise NotImplementedError("resolve() is not implemented: RFC 8225 sec. 4.3")


@dataclass(frozen=True, slots=True)
class ChainResult:
    """A chain that validated: the path (signer first), the anchor that closed it, and what was proved.

    ``checked`` names every step ``pkix.validate`` ran and passed, in RFC 5280 sec. 6.1 terms (taken
    from its own step record, so it cannot claim more than ran): signatures, validity, issuer
    names, name constraints, CA, path length, key usage, critical extensions and policies.
    ``not_checked`` names every step it skipped, with its reason. Revocation (sec. 6.1.3(a)(3)) is
    one of them when the caller waived it with ``allow_unchecked_revocation=True`` instead of
    passing a checker, and ``revocation_checked`` says so in one bool; no revocation answer is ever
    implied.
    """

    path: tuple[Certificate, ...]
    anchor: Certificate
    checked: tuple[str, ...]
    not_checked: tuple[str, ...] = ()
    revocation_checked: bool = False


def _steps(result: pkix.result.PathResult) -> tuple[tuple[str, ...], tuple[str, ...]]:
    ran: list[str] = []
    skipped: list[str] = []
    for step in result.steps:
        if step.outcome == "ok" and step.step not in ran:
            ran.append(step.step)
        elif step.outcome == "skipped":
            text = f"{step.step}: {step.detail}" if step.detail else step.step
            if text not in skipped:
                skipped.append(text)
    return tuple(ran), tuple(skipped)


def validate_chain(
    signer: Certificate,
    intermediates: tuple[Certificate, ...],
    anchors: tuple[Certificate, ...],
    at: datetime.datetime,
    inputs: pkix.result.PathInputs | None = None,
) -> ChainResult:
    """Validate ``signer`` to one of the STI trust ``anchors`` with ``pkix.validate``, as of ``at``.

    RFC 8226 sec. 4 and 7 leave acquisition open and certificate validity to RFC 5280 sec. 6, so
    this is the whole of that algorithm as ``pkix`` implements it: candidate paths by issuer name,
    then for each the walk of sec. 6.1 (signature, validity, issuer name, name constraints, basic
    constraints, path length, key usage, critical extensions and the policy graph). The first
    candidate that validates wins. The anchors are the caller's pinned STI-CA roots; which roots
    those are is not decided here (the owner's trust-anchor decision, see ROADMAP.md), and no store
    is read. ``inputs`` carries the sec. 6.1.1 inputs (initial policy set, constraints, a
    revocation checker). Without a checker the chain is refused, since ``pkix`` no longer reads
    "nobody asked" as "not revoked"; a caller that decides not to check revocation passes
    ``PathInputs(allow_unchecked_revocation=True)``, and the result then says so
    (``revocation_checked`` is False, ``not_checked`` names the step).

    The trust anchor's own validity at ``at`` is checked here as well, which sec. 6.1 does not ask
    for: an anchor that has expired is a pinned root nobody has renewed.

    A certificate's ``TNAuthList`` is not consulted: ``verify.check_tn_authority`` does that, after
    this, over the signer and over the CA certificates and trust anchor of the returned path
    (RFC 8226 sec. 9).

    Raises:
        CredentialError: no candidate path validates, or ``pkix`` could not decide; the message
            says which step of which section failed.
    """
    trust = []
    for anchor in anchors:
        try:
            trust.append(pkix.load_anchor(anchor.raw))
        except pkix.errors.PkixError as error:
            raise CredentialError(f"unusable trust anchor {anchor.subject}: {error}") from error
    result = pkix.validate(signer, trust, at, inputs, intermediates=list(intermediates))
    if not result.valid:
        failure = result.failure
        if failure is not None and failure.step.startswith("6.1.1(a)"):
            raise CredentialError("no certification path from the signer to an STI trust anchor")
        if failure is None and result.status == "valid":
            # The walk accepted the path; pkix refuses it only because revocation was neither
            # answered nor waived. Say so, and name the way out, instead of "valid".
            raise CredentialError(
                "no valid path to an STI trust anchor: revocation was not checked (RFC 5280 sec. "
                "6.1.3(a)(3)); pass inputs=PathInputs(revocation=<checker>), or "
                "inputs=PathInputs(allow_unchecked_revocation=True) to accept an unchecked path"
            )
        detail = f"{failure.step}: {failure.detail}" if failure is not None else result.status
        prefix = "pkix could not decide" if result.status == "unsupported" else "no valid path"
        raise CredentialError(f"{prefix} to an STI trust anchor: {detail}")
    path, anchor = _locate(signer, intermediates, anchors, trust, at, inputs)
    if not pkix.validity.check_validity(anchor, at).ok:
        raise CredentialError("the trust anchor is not valid at the given time")
    ran, skipped = _steps(result)
    return ChainResult(
        tuple(path),
        anchor,
        (*ran, "trust anchor validity at the given time"),
        skipped,
        result.revocation_checked,
    )


def _locate(
    signer: Certificate,
    intermediates: tuple[Certificate, ...],
    anchors: tuple[Certificate, ...],
    trust: list[pkix.TrustAnchor],
    at: datetime.datetime,
    inputs: pkix.result.PathInputs | None,
) -> tuple[list[Certificate], Certificate]:
    """The path and anchor ``pkix.validate`` accepted: its first candidate that walks valid.

    The search runs under the bounds ``pkix.validate`` used (``PathInputs.search_limits``), lazily
    and in the same order, so it stops at the same path; a bound that is hit anyway is
    ``CredentialError``, never pkix's own ``PathSearchLimit``.
    """
    limits = inputs.search_limits if inputs is not None else pkix.chain.DEFAULT_LIMITS
    try:
        for path in pkix.chain.iter_candidates(
            signer, intermediates, [t.issuer for t in trust], limits=limits
        ):
            for pinned, certificate in zip(trust, anchors, strict=True):
                if names_equal(pinned.issuer, path[-1].issuer) and (
                    pkix.result.path_walk(path, pinned, at, inputs).valid
                ):
                    return path, certificate
    except pkix.errors.PkixError as error:
        raise CredentialError(f"the validated path could not be found again: {error}") from error
    raise CredentialError("pkix accepted a path that cannot be found again")  # pragma: no cover
