"""Revocation notices + gossip set for CapabilityID (Slice B).

A notice is ``{v:1, jti, iss:pubhex, iat, exp, sig}``; the issuer
signs ``b"CapabilityID/v1/revoke" || canonical(notice sans sig)``.
``exp`` is the revoked token's effective expiry: after that the token
is expired anyway and the notice can be pruned.

RevocationSet is a grow-only set meant for gossip: peers exchange
``to_list()`` output and ``merge()`` it; merge is set union (keyed by
``(jti, iss)`` so a notice from a different issuer for a colliding
jti can neither block nor impersonate the real issuer's notice).
Invalid or already-expired notices are ignored on the way in, so
merging untrusted gossip is safe. A notice only revokes a token whose
issuer matches the notice issuer -- anyone can sign a notice, only
the token's issuer can revoke it.

Reference-speed, not constant-time crypto (see crypto.py). Research toy.
"""

from __future__ import annotations

import copy
import time

from .crypto import canonical_json, decompress_point, verify
from .identity import Identity

_REVOKE_TAG = b"CapabilityID/v1/revoke"
_NOTICE_KEYS = {"v", "jti", "iss", "iat", "exp", "sig"}
_HEX = set("0123456789abcdefABCDEF")


def _now(now: float | int | None) -> int:
    return int(time.time()) if now is None else int(now)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex_ok(value, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 2 * length
        and all(ch in _HEX for ch in value)
    )


def make_revocation(
    issuer_identity: Identity,
    token: dict,
    now: float | int | None = None,
) -> dict:
    """Create a signed revocation notice for *token*.

    Only the token's issuer may revoke it; raises ValueError if
    *issuer_identity* is not the token issuer or the token is
    malformed. The notice expires with the token (effective expiry,
    the minimum over the attenuation chain).
    """
    if not isinstance(issuer_identity, Identity):
        raise ValueError("issuer_identity must be an Identity")
    if not isinstance(token, dict):
        raise ValueError("token must be a dict")
    jti, iss, exp = token.get("jti"), token.get("iss"), token.get("exp")
    if not _hex_ok(jti, 8) or not _hex_ok(iss, 33) or not _is_int(exp):
        raise ValueError("malformed token: need hex jti/iss and int exp")
    if iss.lower() != issuer_identity.pub_hex:
        raise ValueError("only the token issuer can revoke it")
    cav = token.get("cav", [])
    if isinstance(cav, list):
        for block in cav:
            if isinstance(block, dict) and _is_int(block.get("exp")):
                exp = min(exp, block["exp"])
    notice = {
        "v": 1,
        "jti": jti.lower(),
        "iss": issuer_identity.pub_hex,
        "iat": _now(now),
        "exp": exp,
    }
    notice["sig"] = issuer_identity.sign(_REVOKE_TAG + canonical_json(notice)).hex()
    return notice


def _valid_notice(notice, now: int) -> bool:
    """Structural + signature + not-yet-expired check. Never raises."""
    try:
        if not isinstance(notice, dict) or set(notice.keys()) != _NOTICE_KEYS:
            return False
        if not _is_int(notice["v"]) or notice["v"] != 1:
            return False
        if not _hex_ok(notice["jti"], 8) or not _hex_ok(notice["iss"], 33):
            return False
        if not _hex_ok(notice["sig"], 64):
            return False
        if not _is_int(notice["iat"]) or not _is_int(notice["exp"]):
            return False
        if notice["exp"] <= notice["iat"] or now >= notice["exp"]:
            return False  # nonsensical or already expired: ignore
        decompress_point(bytes.fromhex(notice["iss"]))
        unsigned = {k: v for k, v in notice.items() if k != "sig"}
        payload = _REVOKE_TAG + canonical_json(unsigned)
        return verify(bytes.fromhex(notice["iss"]), payload, bytes.fromhex(notice["sig"]))
    except Exception:
        return False


class RevocationSet:
    """Grow-only set of verified revocation notices, for gossip."""

    def __init__(self) -> None:
        self._notices: dict[tuple[str, str], dict] = {}  # (jti, iss) -> notice

    def __len__(self) -> int:
        return len(self._notices)

    def add(self, notice: dict, now: float | int | None = None) -> bool:
        """Add one notice. Returns True if stored (new), False if it
        was invalid, expired, or already present."""
        if not _valid_notice(notice, _now(now)):
            return False
        key = (notice["jti"].lower(), notice["iss"].lower())
        if key in self._notices:
            return False
        stored = copy.deepcopy(notice)
        stored["jti"] = key[0]
        stored["iss"] = key[1]
        stored["sig"] = stored["sig"].lower()
        self._notices[key] = stored
        return True

    def merge(self, other, now: float | int | None = None) -> int:
        """Gossip merge: union with another RevocationSet or a list of
        notices. Returns how many notices were newly added. Invalid
        or expired notices in the input are ignored."""
        if isinstance(other, RevocationSet):
            notices = other.to_list()
        elif isinstance(other, (list, tuple)):
            notices = list(other)
        else:
            raise ValueError("merge expects a RevocationSet or a list of notices")
        moment = _now(now)
        return sum(1 for notice in notices if self.add(notice, now=moment))

    def is_revoked(self, token_or_jti, iss: str | None = None) -> bool:
        """True if a stored notice revokes this token.

        Accepts a token dict (issuer taken from the token), or a jti
        string with an optional issuer pubhex. Without an issuer, any
        notice for the jti counts. Malformed input returns False.
        """
        if isinstance(token_or_jti, dict):
            jti = token_or_jti.get("jti")
            issuer = token_or_jti.get("iss") if iss is None else iss
        else:
            jti, issuer = token_or_jti, iss
        if not _hex_ok(jti, 8):
            return False
        if issuer is not None:
            if not _hex_ok(issuer, 33):
                return False
            return (jti.lower(), issuer.lower()) in self._notices
        return any(stored_jti == jti.lower() for stored_jti, _ in self._notices)

    def prune(self, now: float | int | None = None) -> int:
        """Drop notices whose expiry has passed; returns count removed."""
        moment = _now(now)
        expired = [key for key, n in self._notices.items() if moment >= n["exp"]]
        for key in expired:
            del self._notices[key]
        return len(expired)

    def to_list(self) -> list[dict]:
        """All notices as plain dicts (deep copies), sorted for
        deterministic gossip payloads."""
        return [copy.deepcopy(self._notices[key]) for key in sorted(self._notices)]

    @classmethod
    def from_list(cls, notices, now: float | int | None = None) -> "RevocationSet":
        """Build a set from a notice list; invalid/expired ignored."""
        result = cls()
        result.merge(notices, now=now)
        return result
