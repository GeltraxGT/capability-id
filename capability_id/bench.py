"""Benchmark: CapabilityID tokens vs equivalent JWTs (Slice B).

Runnable: ``python3 -m capability_id.bench [--json] [--runs N]``

Builds equivalent claims (same iss/sub/aud/scope/iat/exp/jti) as:

- a CapabilityID root token, and with 1 and 2 attenuation blocks;
- a real JWT HS256, constructed and verified with hmac/hashlib
  (header.payload.signature, base64url, no padding);
- a JWT RS256 *size-only* construction: same header/payload shape
  with a 256-byte placeholder signature. There is no RSA in the
  stdlib path used here, so this measures constructed wire bytes
  only -- it is NOT a real RS256 signature and is never verified.

Reports wire bytes and median verify latency on this machine.
CapabilityID crypto is reference-speed pure Python, not
constant-time and not production numbers; HS256 is a single HMAC.
That asymmetry is the honest headline, not a bug in the benchmark.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import platform
import statistics
import sys
import time

from .crypto import canonical_json, sha256
from .identity import Identity
from .tokens import attenuate, encode_token, issue, prove, verify_pop, verify_token

_AUD = "https://api.example.com"
_SCOPE = ["read:docs/*", "write:docs/drafts/*"]
# Bench-only HMAC key, published in source on purpose: not a credential.
_HS256_SECRET = b"capabilityid-bench-secret-not-a-credential"
_RS256_PLACEHOLDER_SIG = bytes(256)  # size only; see module docstring


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    return base64.b64decode(
        (text + "=" * (-len(text) % 4)).encode("ascii"), altchars=b"-_", validate=True
    )


def _make_jwt(alg: str, claims: dict) -> str:
    header = {"alg": alg, "typ": "JWT"}
    signing_input = f"{_b64url(canonical_json(header))}.{_b64url(canonical_json(claims))}"
    if alg == "HS256":
        sig = hmac.new(_HS256_SECRET, signing_input.encode("ascii"), hashlib.sha256).digest()
    elif alg == "RS256":
        sig = _RS256_PLACEHOLDER_SIG  # placeholder bytes, size only
    else:  # pragma: no cover - internal use only
        raise ValueError(f"unsupported alg {alg!r}")
    return f"{signing_input}.{_b64url(sig)}"


def _verify_jwt_hs256(jwt: str, aud: str, now: int) -> dict:
    header_b64, payload_b64, sig_b64 = jwt.split(".")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected = hmac.new(_HS256_SECRET, signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64url_decode(sig_b64)):
        raise ValueError("bad JWT signature")
    header = json.loads(_b64url_decode(header_b64))
    if header.get("alg") != "HS256":
        raise ValueError("unexpected JWT alg")
    claims = json.loads(_b64url_decode(payload_b64))
    if claims.get("aud") != aud:
        raise ValueError("audience mismatch")
    if now >= claims["exp"]:
        raise ValueError("JWT expired")
    return claims


def _median_ms(fn, runs: int) -> float:
    fn()  # warmup, untimed
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000.0)
    return statistics.median(samples)


def _measure_round_robin(fns: dict, max_rounds: int, budget_s: float | None,
                         min_rounds: int = 15) -> tuple[dict, int]:
    """Median latency per callable, measured round-robin so machine
    contention hits every artefact alike instead of whichever phase
    happened to run during a spike. With a time budget, stops after
    ``budget_s`` once ``min_rounds`` rounds are done; returns the
    medians and the actual round count."""
    for fn in fns.values():
        fn()  # warmup, untimed
    samples = {name: [] for name in fns}
    started = time.perf_counter()
    rounds = 0
    while rounds < max_rounds:
        for name, fn in fns.items():
            start = time.perf_counter()
            fn()
            samples[name].append((time.perf_counter() - start) * 1000.0)
        rounds += 1
        if (
            budget_s is not None
            and rounds >= min_rounds
            and time.perf_counter() - started >= budget_s
        ):
            break
    return {name: statistics.median(values) for name, values in samples.items()}, rounds


def run_benchmark(runs: int | None = None) -> dict:
    """Run the benchmark and return a plain-dict result.

    ``runs`` overrides both run counts exactly. By default the
    CapabilityID verifies run up to 200 round-robin rounds time-boxed
    to ~20s (reference Python verify is slow; actual rounds are
    reported) and the (much cheaper) HS256 verify runs 2000 times.
    """
    if runs is not None and (not isinstance(runs, int) or isinstance(runs, bool) or runs <= 0):
        raise ValueError("runs must be a positive int")
    token_max_rounds = runs if runs is not None else 200
    token_budget_s = None if runs is not None else 20.0
    jwt_runs = runs if runs is not None else 2000

    # Fixed bench-only keys (small ints) for reproducibility; the
    # pubhex length -- and therefore every size below -- is the same
    # for any key. These are not credentials.
    issuer = Identity.from_private(11)
    holder = Identity.from_private(22)
    delegate1 = Identity.from_private(33)
    delegate2 = Identity.from_private(44)

    now = int(time.time())
    root = issue(issuer, holder.pub_hex, _AUD, list(_SCOPE), ttl=3600, now=now)
    one = attenuate(
        root, holder, delegate1.pub_hex,
        scope=["read:docs/*"], exp=root["exp"] - 600,
    )
    two = attenuate(
        one, delegate1, delegate2.pub_hex,
        scope=["read:docs/public/*"], exp=root["exp"] - 1200,
    )

    # Equivalent JWT claims: identical iss/sub/aud/scope/iat/exp/jti.
    claims = {
        "iss": root["iss"],
        "sub": root["sub"],
        "aud": root["aud"],
        "scope": list(root["scope"]),
        "iat": root["iat"],
        "exp": root["exp"],
        "jti": root["jti"],
    }
    jwt_hs256 = _make_jwt("HS256", claims)
    jwt_rs256 = _make_jwt("RS256", claims)  # size-only placeholder sig

    digest_hex = sha256(b"GET /docs/public/readme").hex()
    nonce_hex = sha256(b"bench-nonce").hex()
    proof = prove(delegate2, two, digest_hex, nonce_hex, now=now)

    def verify_two_with_pop() -> None:
        verify_token(two, _AUD, now=now)
        verify_pop(two, proof, digest_hex, nonce_hex, now=now)

    token_latency, token_rounds = _measure_round_robin(
        {
            "capability_root": lambda: verify_token(root, _AUD, now=now),
            "capability_2_attenuations": lambda: verify_token(two, _AUD, now=now),
            "capability_2_attenuations_plus_pop": verify_two_with_pop,
        },
        max_rounds=token_max_rounds,
        budget_s=token_budget_s,
    )

    return {
        "note": (
            "reference Python, this machine; CapabilityID crypto is "
            "pure-Python secp256k1 Schnorr (not constant-time, not "
            "production numbers); HS256 verify is one HMAC-SHA256; "
            "RS256 figure is constructed wire bytes with a 256-byte "
            "placeholder signature (size only, never verified)"
        ),
        "machine": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
        "claims": {"aud": _AUD, "scope": list(_SCOPE), "ttl_seconds": 3600},
        "wire_bytes": {
            "capability_root": len(encode_token(root).encode("ascii")),
            "capability_1_attenuation": len(encode_token(one).encode("ascii")),
            "capability_2_attenuations": len(encode_token(two).encode("ascii")),
            "jwt_hs256": len(jwt_hs256.encode("ascii")),
            "jwt_rs256_size_only_placeholder": len(jwt_rs256.encode("ascii")),
        },
        "verify_latency_median_ms": {
            **token_latency,
            "jwt_hs256": _median_ms(
                lambda: _verify_jwt_hs256(jwt_hs256, _AUD, now), jwt_runs
            ),
        },
        "runs": {
            "capability_rounds": token_rounds,
            "capability_time_boxed": token_budget_s is not None,
            "jwt_hs256": jwt_runs,
        },
    }


def _print_table(result: dict) -> None:
    sizes = result["wire_bytes"]
    latency = result["verify_latency_median_ms"]
    print("CapabilityID vs JWT benchmark")
    print(result["note"])
    print(f"machine: {result['machine']}")
    boxed = " (time-boxed)" if result["runs"]["capability_time_boxed"] else ""
    print(
        f"runs: capability x{result['runs']['capability_rounds']} rounds{boxed}, "
        f"jwt_hs256 x{result['runs']['jwt_hs256']} (median)"
    )
    print()
    print(f"{'artefact':<46}{'wire bytes':>12}{'verify ms':>14}")
    print("-" * 72)
    rows = [
        ("CapabilityID root token", sizes["capability_root"], latency["capability_root"]),
        ("CapabilityID +1 attenuation", sizes["capability_1_attenuation"], None),
        (
            "CapabilityID +2 attenuations",
            sizes["capability_2_attenuations"],
            latency["capability_2_attenuations"],
        ),
        (
            "CapabilityID +2 attenuations + PoP verify",
            sizes["capability_2_attenuations"],
            latency["capability_2_attenuations_plus_pop"],
        ),
        ("JWT HS256 (real HMAC)", sizes["jwt_hs256"], latency["jwt_hs256"]),
        (
            "JWT RS256 (256B placeholder sig, size only)",
            sizes["jwt_rs256_size_only_placeholder"],
            None,
        ),
    ]
    for name, size, ms in rows:
        ms_text = f"{ms:.3f}" if ms is not None else "-"
        print(f"{name:<46}{size:>12}{ms_text:>14}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m capability_id.bench",
        description="CapabilityID token vs JWT size/latency benchmark "
        "(reference Python, this machine).",
    )
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    parser.add_argument(
        "--runs", type=int, default=None,
        help="verify repetitions for every artefact "
        "(default: CapabilityID up to 200 rounds time-boxed to ~20s, "
        "JWT HS256 x2000)",
    )
    args = parser.parse_args(argv)
    if args.runs is not None and args.runs <= 0:
        parser.error("--runs must be positive")
    result = run_benchmark(runs=args.runs)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_table(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
