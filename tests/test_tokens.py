"""Slice B tests: capability tokens, attenuation, scope, PoP, bench."""

import copy
import io
import json
import unittest
from contextlib import redirect_stdout

from capability_id import bench
from capability_id.crypto import canonical_json, sha256
from capability_id.identity import Identity
from capability_id.revocation import RevocationSet, make_revocation
from capability_id.tokens import (
    attenuate,
    check_scope,
    decode_token,
    encode_token,
    issue,
    prove,
    scope_covers,
    verify_pop,
    verify_token,
)

NOW = 1_700_000_000
AUD = "https://api.example.com"
SCOPE = ["read:docs/*", "write:docs/drafts/*"]


class TokenTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = Identity.from_private(101)
        cls.holder = Identity.from_private(202)
        cls.delegate = Identity.from_private(303)
        cls.delegate2 = Identity.from_private(404)
        cls.stranger = Identity.from_private(505)

    def make_token(self, scope=None, ttl=3600, now=NOW, aud=AUD):
        return issue(
            self.issuer, self.holder.pub_hex, aud,
            list(SCOPE) if scope is None else scope, ttl=ttl, now=now,
        )


class TestIssueVerify(TokenTestCase):
    def test_issue_verify_happy(self):
        token = self.make_token()
        effective = verify_token(token, AUD, now=NOW + 10)
        self.assertEqual(effective["holder"], self.holder.pub_hex)
        self.assertEqual(effective["scope"], SCOPE)
        self.assertEqual(effective["exp"], NOW + 3600)
        self.assertEqual(effective["iss"], self.issuer.pub_hex)
        self.assertEqual(effective["jti"], token["jti"])
        self.assertEqual(len(token["jti"]), 16)

    def test_encode_decode_roundtrip(self):
        token = self.make_token()
        encoded = encode_token(token)
        self.assertNotIn("=", encoded)
        self.assertEqual(decode_token(encoded), token)
        # And the decoded copy still verifies.
        verify_token(decode_token(encoded), AUD, now=NOW)

    def test_decode_malformed(self):
        for bad in ["", "!!!", "aGVsbG8", 42, None]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                decode_token(bad)

    def test_wrong_aud_rejected(self):
        with self.assertRaisesRegex(ValueError, "audience"):
            verify_token(self.make_token(), "https://other.example.com", now=NOW)

    def test_expired_rejected(self):
        token = self.make_token(ttl=60)
        verify_token(token, AUD, now=NOW + 59)
        with self.assertRaisesRegex(ValueError, "expired"):
            verify_token(token, AUD, now=NOW + 60)

    def test_tampered_scope_rejected(self):
        token = self.make_token()
        token["scope"] = ["read:*", "write:*"]
        with self.assertRaisesRegex(ValueError, "root signature"):
            verify_token(token, AUD, now=NOW)

    def test_tampered_root_sig_rejected(self):
        token = self.make_token()
        flipped = "0" if token["sig"][0] != "0" else "1"
        token["sig"] = flipped + token["sig"][1:]
        with self.assertRaisesRegex(ValueError, "root signature"):
            verify_token(token, AUD, now=NOW)

    def test_tampered_exp_rejected(self):
        token = self.make_token()
        token["exp"] += 100000
        with self.assertRaises(ValueError):
            verify_token(token, AUD, now=NOW)

    def test_malformed_tokens_raise_value_error(self):
        good = self.make_token()
        variants = [None, "token", 42, [], {}]
        for key in ["v", "iss", "sub", "aud", "scope", "iat", "exp", "jti", "cav", "sig"]:
            broken = copy.deepcopy(good)
            del broken[key]
            variants.append(broken)
        for mutate in [
            lambda t: t.update(v=2),
            lambda t: t.update(iss="zz"),
            lambda t: t.update(scope="read:docs"),
            lambda t: t.update(scope=["noscope"]),
            lambda t: t.update(exp="soon"),
            lambda t: t.update(cav={}),
            lambda t: t.update(extra="field"),
        ]:
            broken = copy.deepcopy(good)
            mutate(broken)
            variants.append(broken)
        for variant in variants:
            with self.assertRaises(ValueError, msg=repr(variant)[:80]):
                verify_token(variant, AUD, now=NOW)


class TestScopeCover(unittest.TestCase):
    def test_cover_rules(self):
        cases = [
            ("read:docs/a", "read:docs/a", True),
            ("read:docs/a", "read:docs/b", False),
            ("read:*", "read:anything/at/all", True),
            ("read:*", "write:docs/a", False),
            ("read:docs/*", "read:docs/a", True),
            ("read:docs/*", "read:docs/sub/deep", True),
            ("read:docs/*", "read:docs", False),
            ("read:docs/*", "read:docsx/a", False),
            ("read:docs/*", "read:docs/*", True),
            ("read:docs/*", "read:docs/sub/*", True),
            ("read:docs/*", "read:*", False),
            ("*:docs/a", "read:docs/a", False),  # no action wildcard
            ("read:docs", "read:docs/*", False),
            ("malformed", "read:docs/a", False),
            ("read:docs/a", "malformed", False),
            ("read:", "read:docs", False),
            (":docs", "read:docs", False),
        ]
        for grant, request, expected in cases:
            self.assertEqual(scope_covers(grant, request), expected, (grant, request))

    def test_check_scope(self):
        effective = {"scope": SCOPE}
        self.assertTrue(check_scope(effective, "read:docs/readme"))
        self.assertTrue(check_scope(effective, "write:docs/drafts/post"))
        self.assertFalse(check_scope(effective, "write:docs/readme"))
        self.assertFalse(check_scope(effective, "delete:docs/readme"))
        self.assertFalse(check_scope({}, "read:docs/readme"))
        self.assertFalse(check_scope(effective, "garbage"))


class TestAttenuation(TokenTestCase):
    def test_attenuation_narrows_scope_and_exp(self):
        token = self.make_token()
        delegated = attenuate(
            token, self.holder, self.delegate.pub_hex,
            scope=["read:docs/public/*"], exp=NOW + 600,
        )
        # Original untouched; root sig still verifies with blocks appended.
        self.assertEqual(token["cav"], [])
        effective = verify_token(delegated, AUD, now=NOW + 10)
        self.assertEqual(effective["holder"], self.delegate.pub_hex)
        self.assertEqual(effective["scope"], ["read:docs/public/*"])
        self.assertEqual(effective["exp"], NOW + 600)
        # Effective expiry is the chain minimum.
        with self.assertRaisesRegex(ValueError, "expired"):
            verify_token(delegated, AUD, now=NOW + 600)

    def test_attenuation_defaults_keep_scope_and_exp(self):
        delegated = attenuate(self.make_token(), self.holder, self.delegate.pub_hex)
        effective = verify_token(delegated, AUD, now=NOW)
        self.assertEqual(effective["scope"], SCOPE)
        self.assertEqual(effective["exp"], NOW + 3600)
        self.assertEqual(effective["holder"], self.delegate.pub_hex)

    def test_second_attenuation(self):
        one = attenuate(
            self.make_token(), self.holder, self.delegate.pub_hex,
            scope=["read:docs/*"], exp=NOW + 1800,
        )
        two = attenuate(
            one, self.delegate, self.delegate2.pub_hex,
            scope=["read:docs/public/readme"], exp=NOW + 900,
        )
        effective = verify_token(two, AUD, now=NOW)
        self.assertEqual(effective["holder"], self.delegate2.pub_hex)
        self.assertEqual(effective["scope"], ["read:docs/public/readme"])
        self.assertEqual(effective["exp"], NOW + 900)

    def test_local_widening_scope_rejected(self):
        token = self.make_token()
        for wider in [["read:*"], ["delete:docs/*"], ["read:docs/*", "admin:*"]]:
            with self.assertRaisesRegex(ValueError, "widens scope"):
                attenuate(token, self.holder, self.delegate.pub_hex, scope=wider)

    def test_local_widening_exp_rejected(self):
        with self.assertRaisesRegex(ValueError, "widens exp"):
            attenuate(
                self.make_token(), self.holder, self.delegate.pub_hex,
                exp=NOW + 3601,
            )

    def test_attenuate_by_non_holder_rejected(self):
        with self.assertRaisesRegex(ValueError, "not the current holder"):
            attenuate(self.make_token(), self.stranger, self.delegate.pub_hex)

    def _forge_block(self, token, signer, to_pub, scope, exp):
        """Append a correctly-signed block bypassing attenuate()'s
        local checks, to prove the verifier enforces the rules."""
        block = {"by": signer.pub_hex, "to": to_pub, "scope": scope, "exp": exp}
        payload = (
            b"CapabilityID/v1/attenuate"
            + sha256(canonical_json(token))
            + canonical_json(block)
        )
        block["sig"] = signer.sign(payload).hex()
        forged = copy.deepcopy(token)
        forged["cav"] = copy.deepcopy(token["cav"]) + [block]
        return forged

    def test_forged_widening_scope_block_rejected(self):
        forged = self._forge_block(
            self.make_token(), self.holder, self.delegate.pub_hex,
            ["read:*"], NOW + 3600,
        )
        with self.assertRaisesRegex(ValueError, "widens scope"):
            verify_token(forged, AUD, now=NOW)

    def test_forged_widening_exp_block_rejected(self):
        forged = self._forge_block(
            self.make_token(), self.holder, self.delegate.pub_hex,
            ["read:docs/*"], NOW + 7200,
        )
        with self.assertRaisesRegex(ValueError, "widens exp"):
            verify_token(forged, AUD, now=NOW)

    def test_chain_continuity_break_rejected(self):
        # Stranger signs a narrowing block, but is not the holder.
        forged = self._forge_block(
            self.make_token(), self.stranger, self.delegate.pub_hex,
            ["read:docs/*"], NOW + 3600,
        )
        with self.assertRaisesRegex(ValueError, "continuity"):
            verify_token(forged, AUD, now=NOW)

    def test_chain_continuity_break_second_block(self):
        one = attenuate(self.make_token(), self.holder, self.delegate.pub_hex)
        # Original holder tries to delegate again after handing off.
        forged = self._forge_block(
            one, self.holder, self.delegate2.pub_hex, SCOPE, NOW + 3600
        )
        with self.assertRaisesRegex(ValueError, "continuity"):
            verify_token(forged, AUD, now=NOW)

    def test_tampered_block_rejected(self):
        delegated = attenuate(
            self.make_token(), self.holder, self.delegate.pub_hex,
            scope=["read:docs/public/*"], exp=NOW + 600,
        )
        delegated["cav"][0]["to"] = self.stranger.pub_hex
        with self.assertRaisesRegex(ValueError, "attenuation signature"):
            verify_token(delegated, AUD, now=NOW)


class TestProofOfPossession(TokenTestCase):
    def setUp(self):
        self.token = attenuate(
            self.make_token(), self.holder, self.delegate.pub_hex,
            scope=["read:docs/*"], exp=NOW + 1800,
        )
        self.digest = sha256(b"GET /docs/readme").hex()
        self.nonce = sha256(b"server-nonce").hex()

    def test_pop_happy(self):
        proof = prove(self.delegate, self.token, self.digest, self.nonce, now=NOW + 5)
        self.assertEqual(proof["pub"], self.delegate.pub_hex)
        self.assertEqual(proof["ts"], NOW + 5)
        self.assertTrue(
            verify_pop(self.token, proof, self.digest, self.nonce, now=NOW + 10)
        )

    def test_pop_wrong_holder_rejected(self):
        # Previous holder no longer holds the token.
        with self.assertRaisesRegex(ValueError, "not the current holder"):
            prove(self.holder, self.token, self.digest, self.nonce, now=NOW)
        # A proof signed by a stranger naming themselves is rejected.
        payload_proof = {
            "pub": self.stranger.pub_hex,
            "sig": self.stranger.sign(b"anything").hex(),
            "ts": NOW,
        }
        with self.assertRaisesRegex(ValueError, "not the current holder"):
            verify_pop(self.token, payload_proof, self.digest, self.nonce, now=NOW)
        # A proof naming the holder but signed by a stranger fails sig.
        forged = {
            "pub": self.delegate.pub_hex,
            "sig": self.stranger.sign(b"anything").hex(),
            "ts": NOW,
        }
        with self.assertRaisesRegex(ValueError, "bad proof signature"):
            verify_pop(self.token, forged, self.digest, self.nonce, now=NOW)

    def test_pop_stale_rejected(self):
        proof = prove(self.delegate, self.token, self.digest, self.nonce, now=NOW)
        with self.assertRaisesRegex(ValueError, "stale"):
            verify_pop(self.token, proof, self.digest, self.nonce, now=NOW + 121)
        verify_pop(self.token, proof, self.digest, self.nonce, now=NOW + 120)

    def test_pop_wrong_digest_and_nonce_rejected(self):
        proof = prove(self.delegate, self.token, self.digest, self.nonce, now=NOW)
        other_digest = sha256(b"DELETE /docs/readme").hex()
        with self.assertRaisesRegex(ValueError, "bad proof signature"):
            verify_pop(self.token, proof, other_digest, self.nonce, now=NOW)
        other_nonce = sha256(b"other-nonce").hex()
        with self.assertRaisesRegex(ValueError, "bad proof signature"):
            verify_pop(self.token, proof, self.digest, other_nonce, now=NOW)

    def test_pop_bound_to_token(self):
        proof = prove(self.delegate, self.token, self.digest, self.nonce, now=NOW)
        other_token = attenuate(
            self.make_token(), self.holder, self.delegate.pub_hex,
            scope=["read:docs/*"], exp=NOW + 1800,
        )
        with self.assertRaises(ValueError):
            verify_pop(other_token, proof, self.digest, self.nonce, now=NOW)


class TestRevokedToken(TokenTestCase):
    def test_revoked_token_rejected_via_set(self):
        token = self.make_token()
        revocations = RevocationSet()
        verify_token(token, AUD, now=NOW, revocations=revocations)
        notice = make_revocation(self.issuer, token, now=NOW)
        self.assertTrue(revocations.add(notice, now=NOW))
        with self.assertRaisesRegex(ValueError, "revoked"):
            verify_token(token, AUD, now=NOW, revocations=revocations)
        # A plain notice list is also accepted.
        with self.assertRaisesRegex(ValueError, "revoked"):
            verify_token(token, AUD, now=NOW, revocations=[notice])

    def test_attenuated_token_still_revoked(self):
        token = self.make_token()
        delegated = attenuate(token, self.holder, self.delegate.pub_hex)
        revocations = RevocationSet.from_list(
            [make_revocation(self.issuer, token, now=NOW)], now=NOW
        )
        with self.assertRaisesRegex(ValueError, "revoked"):
            verify_token(delegated, AUD, now=NOW, revocations=revocations)


class TestBenchSmoke(unittest.TestCase):
    def test_bench_small_run_positive_sizes(self):
        result = bench.run_benchmark(runs=2)
        for name, size in result["wire_bytes"].items():
            self.assertGreater(size, 0, name)
        for name, ms in result["verify_latency_median_ms"].items():
            self.assertGreater(ms, 0, name)
        self.assertGreater(
            result["wire_bytes"]["capability_2_attenuations"],
            result["wire_bytes"]["capability_root"],
        )
        self.assertIn("placeholder", result["note"])

    def test_bench_main_json(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(bench.main(["--json", "--runs", "1"]), 0)
        parsed = json.loads(out.getvalue())
        self.assertGreater(parsed["wire_bytes"]["jwt_hs256"], 0)


if __name__ == "__main__":
    unittest.main()
