"""Challenge-response login: the server issues a challenge, the identity
signs it, the server verifies. No passwords.

Reference-speed, not constant-time crypto (see crypto.py). Research toy.
"""

from __future__ import annotations

import copy
import secrets
import time

from .crypto import canonical_json, decompress_point, verify
from .identity import Identity

_CHALLENGE_TAG = b"CapabilityID/v1/challenge"


def _now(now: float | int | None) -> int:
    return int(time.time()) if now is None else int(now)


def make_challenge(aud: str, ttl: int = 120, now: float | int | None = None) -> dict:
    """Create a login challenge for audience *aud*, valid *ttl* seconds."""
    if not isinstance(aud, str) or not aud:
        raise ValueError("aud must be a non-empty string")
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0:
        raise ValueError("ttl must be a positive int (seconds)")
    iat = _now(now)
    return {
        "v": 1,
        "aud": aud,
        "nonce": secrets.token_hex(32),
        "iat": iat,
        "exp": iat + ttl,
        "ctx": "login",
    }


def sign_challenge(identity: Identity, challenge: dict) -> dict:
    """Sign *challenge* with *identity*; returns the response dict
    {challenge, pub, sig} with hex pub/sig."""
    if not isinstance(challenge, dict):
        raise ValueError("challenge must be a dict")
    payload = _CHALLENGE_TAG + canonical_json(challenge)
    return {
        "challenge": copy.deepcopy(challenge),
        "pub": identity.pub_hex,
        "sig": identity.sign(payload).hex(),
    }


def verify_challenge(
    response: dict,
    aud: str,
    now: float | int | None = None,
    seen_nonces: set | None = None,
) -> str:
    """Verify a challenge response for audience *aud*.

    Returns the signer's public-key hex. Raises ValueError on audience
    mismatch, expiry, replay (when *seen_nonces* is given; the nonce is
    recorded only after every other check passes), or a bad signature /
    malformed response.
    """
    try:
        if not isinstance(response, dict):
            raise ValueError("response must be a dict")
        challenge = response["challenge"]
        pub_hex = response["pub"]
        sig_hex = response["sig"]
        if not isinstance(challenge, dict):
            raise ValueError("challenge must be a dict")
        if challenge.get("v") != 1 or challenge.get("ctx") != "login":
            raise ValueError("unsupported challenge version/context")
        if challenge.get("aud") != aud:
            raise ValueError("audience mismatch")
        nonce = challenge.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise ValueError("missing nonce")
        iat, exp = challenge.get("iat"), challenge.get("exp")
        if (
            isinstance(iat, bool)
            or isinstance(exp, bool)
            or not isinstance(iat, int)
            or not isinstance(exp, int)
            or exp <= iat
        ):
            raise ValueError("invalid iat/exp")
        if _now(now) >= exp:
            raise ValueError("challenge expired")
        if seen_nonces is not None and nonce in seen_nonces:
            raise ValueError("challenge replay")
        if not isinstance(pub_hex, str) or not isinstance(sig_hex, str):
            raise ValueError("pub/sig must be hex strings")
        pub = bytes.fromhex(pub_hex)
        sig = bytes.fromhex(sig_hex)
        decompress_point(pub)  # validate; raises ValueError if invalid
        payload = _CHALLENGE_TAG + canonical_json(challenge)
        if not verify(pub, payload, sig):
            raise ValueError("bad signature")
    except ValueError:
        raise
    except Exception as exc:  # malformed hex, missing keys, unserialisable, ...
        raise ValueError(f"malformed challenge response: {exc}") from None
    if seen_nonces is not None:
        seen_nonces.add(nonce)
    return pub.hex()
