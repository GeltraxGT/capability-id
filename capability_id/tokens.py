"""Attenuable capability tokens for CapabilityID (Slice B).

A token is a JSON object; the wire form is base64url(canonical JSON)
with no padding::

    {"v":1, "iss":pubhex, "sub":pubhex(holder), "aud":str,
     "scope":[str,...], "iat":int, "exp":int, "jti":hex16,
     "cav":[attenuation blocks], "sig":hex}

Root signature: the issuer signs
``b"CapabilityID/v1/token" || canonical(token sans sig)`` with
``cav == []`` (as issued). Attenuation blocks are appended later, so
the verifier reconstructs the root token with ``cav == []`` and no
``sig`` to check the root signature.

Attenuation block::

    {"by":pubhex, "to":pubhex, "scope":[...], "exp":int, "sig":hex}

Block signature: ``by`` signs ``b"CapabilityID/v1/attenuate" ||
sha256(canonical(token with cav = blocks before this one, root sig
included)) || canonical(block sans sig)``.

Attenuation can only weaken: each block's scope must be covered by the
previous scope and its ``exp`` must not exceed the previous ``exp``.
Chain continuity: first block ``by`` == root ``sub``; each next ``by``
== previous ``to``. Effective expiry is the minimum over the chain.

Scope grammar is ``"action:resource"``. A grant covers a request when
the actions are equal and the grant resource is equal to the request
resource, is ``"*"``, or ends with ``"/*"`` and the request resource
starts with the grant resource minus the trailing ``*`` (so
``read:docs/*`` covers ``read:docs/a`` but not ``read:docs``).

Proof of possession: the current holder signs
``b"CapabilityID/v1/pop" || sha256(canonical(token)) ||
request_digest_bytes || nonce_bytes || utf8(str(ts))`` where the
digest and nonce are decoded from hex.

Reference-speed, not constant-time crypto (see crypto.py). Research
toy: do not use it to protect real secrets.
"""

from __future__ import annotations

import base64
import binascii
import copy
import json
import secrets
import time

from .crypto import canonical_json, decompress_point, sha256, verify
from .identity import Identity

_TOKEN_TAG = b"CapabilityID/v1/token"
_ATTENUATE_TAG = b"CapabilityID/v1/attenuate"
_POP_TAG = b"CapabilityID/v1/pop"

_TOKEN_KEYS = {"v", "iss", "sub", "aud", "scope", "iat", "exp", "jti", "cav", "sig"}
_BLOCK_KEYS = {"by", "to", "scope", "exp", "sig"}
_HEX = set("0123456789abcdefABCDEF")


def _now(now: float | int | None) -> int:
    return int(time.time()) if now is None else int(now)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex_bytes(value, field: str, length: int | None = None) -> bytes:
    """Strict hex decoding: no whitespace, even length, optional size."""
    if not isinstance(value, str) or not value or len(value) % 2:
        raise ValueError(f"{field} must be a non-empty even-length hex string")
    if any(ch not in _HEX for ch in value):
        raise ValueError(f"{field} must be a hex string")
    raw = bytes.fromhex(value)
    if length is not None and len(raw) != length:
        raise ValueError(f"{field} must be {length} bytes ({2 * length} hex chars)")
    return raw


def _pubhex_bytes(value, field: str) -> bytes:
    raw = _hex_bytes(value, field, length=33)
    decompress_point(raw)  # raises ValueError if not a valid point
    return raw


def _parse_scope(entry) -> tuple[str, str] | None:
    """Parse "action:resource"; None if malformed."""
    if not isinstance(entry, str) or not entry:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 for ch in entry):
        return None
    action, sep, resource = entry.partition(":")
    if not sep or not action or not resource:
        return None
    return action, resource


def _validate_scope(scope, field: str = "scope") -> list[str]:
    if not isinstance(scope, list):
        raise ValueError(f"{field} must be a list of scope strings")
    for entry in scope:
        if _parse_scope(entry) is None:
            raise ValueError(f"malformed {field} entry: {entry!r} (want 'action:resource')")
    return list(scope)


def scope_covers(grant: str, request: str) -> bool:
    """True if scope *grant* covers scope *request* (see module docs).

    Malformed entries cover nothing and are covered by nothing.
    """
    parsed_grant = _parse_scope(grant)
    parsed_request = _parse_scope(request)
    if parsed_grant is None or parsed_request is None:
        return False
    grant_action, grant_resource = parsed_grant
    request_action, request_resource = parsed_request
    if grant_action != request_action:
        return False
    if grant_resource == "*" or grant_resource == request_resource:
        return True
    if grant_resource.endswith("/*"):
        return request_resource.startswith(grant_resource[:-1])
    return False


def _scope_subset(new_scope: list[str], previous_scope: list[str]) -> bool:
    """Every entry of *new_scope* is covered by some entry of the
    previous scope (elementwise cover relation)."""
    return all(
        any(scope_covers(granted, wanted) for granted in previous_scope)
        for wanted in new_scope
    )


def check_scope(effective: dict, request: str) -> bool:
    """True if the effective token claims cover ``"action:resource"``."""
    if not isinstance(effective, dict):
        return False
    scope = effective.get("scope")
    if not isinstance(scope, list):
        return False
    return any(scope_covers(granted, request) for granted in scope)


def issue(
    issuer_identity: Identity,
    holder_pub_hex: str,
    aud: str,
    scope: list[str],
    ttl: int,
    now: float | int | None = None,
) -> dict:
    """Issue a root capability token from *issuer_identity* to a holder.

    ``ttl`` is in seconds from ``now`` (default: current time).
    """
    if not isinstance(issuer_identity, Identity):
        raise ValueError("issuer_identity must be an Identity")
    _pubhex_bytes(holder_pub_hex, "holder_pub_hex")
    if not isinstance(aud, str) or not aud:
        raise ValueError("aud must be a non-empty string")
    scope = _validate_scope(scope)
    if not _is_int(ttl) or ttl <= 0:
        raise ValueError("ttl must be a positive int (seconds)")
    iat = _now(now)
    token = {
        "v": 1,
        "iss": issuer_identity.pub_hex,
        "sub": holder_pub_hex.lower(),
        "aud": aud,
        "scope": scope,
        "iat": iat,
        "exp": iat + ttl,
        "jti": secrets.token_hex(8),  # 16 hex chars
        "cav": [],
    }
    token["sig"] = issuer_identity.sign(_TOKEN_TAG + canonical_json(token)).hex()
    return token


def _validate_token_shape(token) -> None:
    """Structural validation shared by verify/attenuate/PoP. Raises
    ValueError with a clear reason on anything malformed."""
    if not isinstance(token, dict):
        raise ValueError("token must be a dict")
    if set(token.keys()) != _TOKEN_KEYS:
        raise ValueError(
            f"token keys must be exactly {sorted(_TOKEN_KEYS)}, "
            f"got {sorted(str(k) for k in token.keys())}"
        )
    if not _is_int(token["v"]) or token["v"] != 1:
        raise ValueError("unsupported token version")
    _pubhex_bytes(token["iss"], "iss")
    _pubhex_bytes(token["sub"], "sub")
    if not isinstance(token["aud"], str) or not token["aud"]:
        raise ValueError("aud must be a non-empty string")
    _validate_scope(token["scope"])
    if not _is_int(token["iat"]) or not _is_int(token["exp"]):
        raise ValueError("iat/exp must be ints")
    if token["exp"] <= token["iat"]:
        raise ValueError("exp must be after iat")
    _hex_bytes(token["jti"], "jti", length=8)
    _hex_bytes(token["sig"], "sig", length=64)
    if not isinstance(token["cav"], list):
        raise ValueError("cav must be a list of attenuation blocks")
    for index, block in enumerate(token["cav"]):
        _validate_block_shape(block, index)


def _validate_block_shape(block, index: int) -> None:
    if not isinstance(block, dict):
        raise ValueError(f"cav[{index}] must be a dict")
    if set(block.keys()) != _BLOCK_KEYS:
        raise ValueError(
            f"cav[{index}] keys must be exactly {sorted(_BLOCK_KEYS)}, "
            f"got {sorted(str(k) for k in block.keys())}"
        )
    _pubhex_bytes(block["by"], f"cav[{index}].by")
    _pubhex_bytes(block["to"], f"cav[{index}].to")
    _validate_scope(block["scope"], field=f"cav[{index}].scope")
    if not _is_int(block["exp"]):
        raise ValueError(f"cav[{index}].exp must be an int")
    _hex_bytes(block["sig"], f"cav[{index}].sig", length=64)


def _verify_chain(token: dict) -> dict:
    """Verify root signature + attenuation chain (continuity, monotonic
    weakening, block signatures). Does NOT check audience, expiry
    against the clock, or revocation. Returns the effective claims."""
    _validate_token_shape(token)

    # Root sig was made over the token as issued: cav=[], sans sig.
    root = {key: copy.deepcopy(value) for key, value in token.items() if key != "sig"}
    root["cav"] = []
    issuer_pub = bytes.fromhex(token["iss"])
    if not verify(issuer_pub, _TOKEN_TAG + canonical_json(root), bytes.fromhex(token["sig"])):
        raise ValueError("bad root signature")

    holder = token["sub"].lower()
    scope = list(token["scope"])
    exp = token["exp"]

    for index, block in enumerate(token["cav"]):
        if block["by"].lower() != holder:
            raise ValueError(
                f"chain continuity break at cav[{index}]: by != current holder"
            )
        if not _scope_subset(block["scope"], scope):
            raise ValueError(f"attenuation widens scope at cav[{index}]")
        if block["exp"] > exp:
            raise ValueError(f"attenuation widens exp at cav[{index}]")
        prior = copy.deepcopy(token)
        prior["cav"] = copy.deepcopy(token["cav"][:index])
        block_unsigned = {k: v for k, v in block.items() if k != "sig"}
        payload = (
            _ATTENUATE_TAG
            + sha256(canonical_json(prior))
            + canonical_json(block_unsigned)
        )
        if not verify(bytes.fromhex(block["by"]), payload, bytes.fromhex(block["sig"])):
            raise ValueError(f"bad attenuation signature at cav[{index}]")
        holder = block["to"].lower()
        scope = list(block["scope"])
        exp = min(exp, block["exp"])

    return {
        "holder": holder,
        "scope": scope,
        "exp": exp,
        "iss": token["iss"].lower(),
        "jti": token["jti"].lower(),
    }


def verify_token(
    token: dict,
    aud: str,
    now: float | int | None = None,
    revocations=None,
) -> dict:
    """Verify *token* for audience *aud*.

    Returns effective claims ``{holder, scope, exp, iss, jti}`` where
    ``exp`` is the minimum over the chain. Raises ValueError with a
    clear reason on any failure. ``revocations`` may be a
    RevocationSet or a list of revocation notices.
    """
    try:
        effective = _verify_chain(token)
        if token["aud"] != aud:
            raise ValueError("audience mismatch")
        if _now(now) >= effective["exp"]:
            raise ValueError("token expired")
        if revocations is not None and _is_revoked(revocations, token, _now(now)):
            raise ValueError("token revoked")
    except ValueError:
        raise
    except Exception as exc:  # unserialisable values, exotic types, ...
        raise ValueError(f"malformed token: {exc}") from None
    return effective


def _is_revoked(revocations, token: dict, now: int) -> bool:
    if hasattr(revocations, "is_revoked"):
        return bool(revocations.is_revoked(token))
    if isinstance(revocations, (list, tuple)):
        from .revocation import RevocationSet

        # Notices are re-verified on the way in; invalid ones ignored.
        return RevocationSet.from_list(list(revocations), now=now).is_revoked(token)
    raise ValueError("revocations must be a RevocationSet or a list of notices")


def attenuate(
    token: dict,
    holder_identity: Identity,
    to_pub_hex: str,
    scope: list[str] | None = None,
    exp: int | None = None,
) -> dict:
    """Delegate *token* to a new holder, optionally narrowing it.

    Defaults keep the current effective scope/exp. Raises ValueError
    if the signer is not the current holder, if the existing chain
    does not verify, or if the requested scope/exp would widen the
    token. The input token is not modified.
    """
    if not isinstance(holder_identity, Identity):
        raise ValueError("holder_identity must be an Identity")
    _pubhex_bytes(to_pub_hex, "to_pub_hex")
    try:
        effective = _verify_chain(token)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"malformed token: {exc}") from None
    if holder_identity.pub_hex != effective["holder"]:
        raise ValueError("signer is not the current holder")
    new_scope = list(effective["scope"]) if scope is None else _validate_scope(scope)
    if not _scope_subset(new_scope, effective["scope"]):
        raise ValueError("attenuation widens scope")
    new_exp = effective["exp"] if exp is None else exp
    if not _is_int(new_exp):
        raise ValueError("exp must be an int")
    if new_exp > effective["exp"]:
        raise ValueError("attenuation widens exp")

    block = {
        "by": holder_identity.pub_hex,
        "to": to_pub_hex.lower(),
        "scope": new_scope,
        "exp": new_exp,
    }
    payload = (
        _ATTENUATE_TAG
        + sha256(canonical_json(token))
        + canonical_json(block)
    )
    block["sig"] = holder_identity.sign(payload).hex()

    delegated = copy.deepcopy(token)
    delegated["cav"] = copy.deepcopy(token["cav"]) + [block]
    return delegated


def _pop_payload(token: dict, request_digest_hex: str, nonce_hex: str, ts: int) -> bytes:
    digest = _hex_bytes(request_digest_hex, "request_digest_hex")
    nonce = _hex_bytes(nonce_hex, "nonce_hex")
    return (
        _POP_TAG
        + sha256(canonical_json(token))
        + digest
        + nonce
        + str(ts).encode("utf-8")
    )


def prove(
    holder_identity: Identity,
    token: dict,
    request_digest_hex: str,
    nonce_hex: str,
    now: float | int | None = None,
) -> dict:
    """Proof of possession: the current holder signs the token digest,
    a request digest, a server nonce and a timestamp.

    Returns ``{pub, sig, ts}``. Raises ValueError if the signer is not
    the token's current holder or the inputs are malformed.
    """
    if not isinstance(holder_identity, Identity):
        raise ValueError("holder_identity must be an Identity")
    _validate_token_shape(token)
    holder = token["cav"][-1]["to"].lower() if token["cav"] else token["sub"].lower()
    if holder_identity.pub_hex != holder:
        raise ValueError("signer is not the current holder")
    ts = _now(now)
    payload = _pop_payload(token, request_digest_hex, nonce_hex, ts)
    return {"pub": holder_identity.pub_hex, "sig": holder_identity.sign(payload).hex(), "ts": ts}


def verify_pop(
    token: dict,
    proof: dict,
    request_digest_hex: str,
    nonce_hex: str,
    now: float | int | None = None,
    max_age: int = 120,
) -> bool:
    """Verify a proof of possession for *token*.

    The proof's pub must be the token's current holder, its timestamp
    must be within ``max_age`` seconds of ``now`` (either direction),
    and the signature must cover this exact token, request digest and
    nonce. Returns True; raises ValueError otherwise. Note this does
    not verify the token itself -- call verify_token as well.
    """
    try:
        _validate_token_shape(token)
        if not isinstance(proof, dict) or set(proof.keys()) != {"pub", "sig", "ts"}:
            raise ValueError("proof must be a dict {pub, sig, ts}")
        _pubhex_bytes(proof["pub"], "proof.pub")
        sig = _hex_bytes(proof["sig"], "proof.sig", length=64)
        if not _is_int(proof["ts"]):
            raise ValueError("proof.ts must be an int")
        if not _is_int(max_age) or max_age < 0:
            raise ValueError("max_age must be a non-negative int")
        holder = token["cav"][-1]["to"].lower() if token["cav"] else token["sub"].lower()
        if proof["pub"].lower() != holder:
            raise ValueError("proof pub is not the current holder")
        age = _now(now) - proof["ts"]
        if age > max_age:
            raise ValueError("proof stale")
        if age < -max_age:
            raise ValueError("proof timestamp too far in the future")
        payload = _pop_payload(token, request_digest_hex, nonce_hex, proof["ts"])
        if not verify(bytes.fromhex(proof["pub"]), payload, sig):
            raise ValueError("bad proof signature")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"malformed proof: {exc}") from None
    return True


def encode_token(token: dict) -> str:
    """Wire form: base64url(canonical JSON), no padding."""
    if not isinstance(token, dict):
        raise ValueError("token must be a dict")
    raw = base64.urlsafe_b64encode(canonical_json(token)).decode("ascii")
    return raw.rstrip("=")


def decode_token(encoded: str) -> dict:
    """Decode the wire form back to a token dict. Raises ValueError on
    anything malformed; does not verify signatures (see verify_token)."""
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("encoded token must be a non-empty string")
    text = encoded.strip()
    if any(ch.isspace() for ch in text):
        raise ValueError("encoded token must not contain whitespace")
    try:
        padded = text + "=" * (-len(text) % 4)
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        token = json.loads(raw.decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError(f"malformed encoded token: {exc}") from None
    if not isinstance(token, dict):
        raise ValueError("decoded token must be a JSON object")
    return token
