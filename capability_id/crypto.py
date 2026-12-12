"""secp256k1 Schnorr signatures for CapabilityID.

Pure Python, reference speed, NOT constant-time. This is a research toy:
do not use it to protect real secrets. No third-party dependencies;
hashlib/hmac/json only.

Scheme (CONTRACT.md, binding):
- private key x in [1, n-1]; public key P = x*G, compressed 33 bytes.
- sign(m): deterministic nonce k via HMAC-SHA256 (key = x as 32 bytes,
  msg = b"CapabilityID/v1/sig" || m) reduced mod n, retrying with an
  appended counter if k == 0; R = k*G; if R.y is odd, k = n - k so R.y
  is even (x-only R, even-y convention);
  e = int(SHA256(b"CapabilityID/v1/sig" || R.x(32) || P_compressed || m)) mod n;
  s = (k + e*x) mod n. Signature = R.x(32) || s(32) = 64 bytes.
- verify(P, m, sig): lift R.x to the even-y point; check s*G == R + e*P;
  reject s >= n, R.x >= p, and invalid P.
"""

from __future__ import annotations

import hashlib
import hmac
import json

# secp256k1 domain parameters.
P_FIELD = 2**256 - 2**32 - 977
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G_POINT = (_GX, _GY)

_SIG_TAG = b"CapabilityID/v1/sig"

Point = tuple[int, int] | None  # None is the point at infinity.


def sha256(data: bytes) -> bytes:
    """Return the SHA-256 digest of *data*."""
    return hashlib.sha256(bytes(data)).digest()


def canonical_json(obj) -> bytes:
    """Canonical JSON encoding used for every signed payload."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _is_on_curve(point: Point) -> bool:
    if point is None:
        return True
    x, y = point
    return (
        0 <= x < P_FIELD
        and 0 <= y < P_FIELD
        and (y * y - (x * x * x + 7)) % P_FIELD == 0
    )


def point_add(p1: Point, p2: Point) -> Point:
    """Add two secp256k1 points (None = infinity). Reference speed,
    not constant-time."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P_FIELD == 0:
            return None
        # Point doubling.
        slope = (3 * x1 * x1) * pow(2 * y1, -1, P_FIELD) % P_FIELD
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P_FIELD) % P_FIELD
    x3 = (slope * slope - x1 - x2) % P_FIELD
    y3 = (slope * (x1 - x3) - y1) % P_FIELD
    return (x3, y3)


def point_mul(scalar: int, point: Point = G_POINT) -> Point:
    """Scalar multiplication by double-and-add. Reference speed,
    not constant-time."""
    if point is None or scalar % N_ORDER == 0:
        return None
    scalar %= N_ORDER
    result: Point = None
    addend: Point = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def compress_point(point: Point) -> bytes:
    """Compress a point to 33 bytes (0x02 even-y / 0x03 odd-y || x)."""
    if point is None or not _is_on_curve(point):
        raise ValueError("cannot compress infinity or off-curve point")
    x, y = point
    return bytes([0x03 if y & 1 else 0x02]) + x.to_bytes(32, "big")


def decompress_point(data: bytes) -> tuple[int, int]:
    """Decompress 33 bytes to a point, validating it is on the curve.

    Raises ValueError on any malformed or off-curve input.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) != 33:
        raise ValueError("compressed point must be 33 bytes")
    prefix = data[0]
    if prefix not in (0x02, 0x03):
        raise ValueError("compressed point prefix must be 0x02 or 0x03")
    x = int.from_bytes(data[1:], "big")
    if x >= P_FIELD:
        raise ValueError("x coordinate out of field")
    alpha = (pow(x, 3, P_FIELD) + 7) % P_FIELD
    # p % 4 == 3, so a square root (if one exists) is alpha**((p+1)/4).
    y = pow(alpha, (P_FIELD + 1) // 4, P_FIELD)
    if (y * y) % P_FIELD != alpha:
        raise ValueError("point is not on the curve")
    if (y & 1) != (prefix & 1):
        y = P_FIELD - y
    point = (x, y)
    if not _is_on_curve(point):  # defensive; square check above covers it
        raise ValueError("point is not on the curve")
    return point


def _validate_private(priv: int) -> int:
    if isinstance(priv, bool) or not isinstance(priv, int):
        raise ValueError("private key must be an int")
    if not 1 <= priv < N_ORDER:
        raise ValueError("private key out of range [1, n-1]")
    return priv


def pubkey_from_private(priv: int) -> bytes:
    """Compressed 33-byte public key for private key *priv*."""
    _validate_private(priv)
    return compress_point(point_mul(priv, G_POINT))


def _deterministic_nonce(priv: int, msg: bytes) -> int:
    counter = 0
    while True:
        suffix = b"" if counter == 0 else counter.to_bytes(4, "big")
        digest = hmac.new(
            priv.to_bytes(32, "big"), _SIG_TAG + suffix + msg, hashlib.sha256
        ).digest()
        k = int.from_bytes(digest, "big") % N_ORDER
        if k != 0:
            return k
        counter += 1


def _challenge_scalar(r_x_bytes: bytes, pub: bytes, msg: bytes) -> int:
    return int.from_bytes(sha256(_SIG_TAG + r_x_bytes + pub + msg), "big") % N_ORDER


def sign(priv: int, msg: bytes) -> bytes:
    """Sign *msg* with private key *priv*; returns 64-byte signature
    R.x(32) || s(32) with even-y R. Deterministic. Not constant-time."""
    _validate_private(priv)
    if not isinstance(msg, (bytes, bytearray)):
        raise ValueError("msg must be bytes")
    msg = bytes(msg)
    pub = pubkey_from_private(priv)
    k = _deterministic_nonce(priv, msg)
    r_point = point_mul(k, G_POINT)
    assert r_point is not None  # k in [1, n-1]
    if r_point[1] & 1:
        k = N_ORDER - k
        r_point = (r_point[0], P_FIELD - r_point[1])
    r_x = r_point[0].to_bytes(32, "big")
    e = _challenge_scalar(r_x, pub, msg)
    s = (k + e * priv) % N_ORDER
    return r_x + s.to_bytes(32, "big")


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify a 64-byte signature. Never raises on bad input; returns
    False for malformed keys, messages, or signatures. Not constant-time."""
    try:
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != 33:
            return False
        if not isinstance(msg, (bytes, bytearray)):
            return False
        if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
            return False
        pub = bytes(pub)
        msg = bytes(msg)
        sig = bytes(sig)
        p_point = decompress_point(pub)
        r_x_bytes, s_bytes = sig[:32], sig[32:]
        r_x = int.from_bytes(r_x_bytes, "big")
        s = int.from_bytes(s_bytes, "big")
        if r_x >= P_FIELD or s >= N_ORDER or s == 0:
            return False
        # Lift R.x to the even-y point.
        alpha = (pow(r_x, 3, P_FIELD) + 7) % P_FIELD
        r_y = pow(alpha, (P_FIELD + 1) // 4, P_FIELD)
        if (r_y * r_y) % P_FIELD != alpha:
            return False
        if r_y & 1:
            r_y = P_FIELD - r_y
        r_point = (r_x, r_y)
        e = _challenge_scalar(r_x_bytes, pub, msg)
        return point_mul(s, G_POINT) == point_add(r_point, point_mul(e, p_point))
    except Exception:
        return False
