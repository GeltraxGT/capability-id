import base64
import copy
import unittest

from capability_id.challenge import make_challenge, sign_challenge, verify_challenge
from capability_id.crypto import N_ORDER, sha256, verify
from capability_id.identity import Identity

AUD = "https://example.test"


class TestIdentity(unittest.TestCase):
    def test_generate_unique_and_valid(self):
        a, b = Identity.generate(), Identity.generate()
        self.assertNotEqual(a.public_key, b.public_key)
        self.assertEqual(len(a.public_key), 33)
        self.assertTrue(1 <= a.private_key < N_ORDER)

    def test_from_private_validates_range(self):
        for bad in (0, N_ORDER, -1, "1", None, True):
            with self.assertRaises(ValueError):
                Identity.from_private(bad)

    def test_id_format_and_stability(self):
        identity = Identity.from_private(42)
        self.assertRegex(identity.id, r"^cid1[a-z2-7]{26}$")
        self.assertEqual(identity.id, Identity.from_private(42).id)
        self.assertNotEqual(identity.id, Identity.from_private(43).id)
        expected = "cid1" + base64.b32encode(
            sha256(identity.public_key)[:16]
        ).decode().lower().rstrip("=")
        self.assertEqual(identity.id, expected)
        self.assertNotIn("=", identity.id)

    def test_pub_hex_and_sign(self):
        identity = Identity.from_private(7)
        self.assertEqual(bytes.fromhex(identity.pub_hex), identity.public_key)
        sig = identity.sign(b"hello")
        self.assertTrue(verify(identity.public_key, b"hello", sig))
        self.assertFalse(verify(identity.public_key, b"hellp", sig))

    def test_mismatched_public_key_rejected(self):
        other = Identity.from_private(8)
        with self.assertRaises(ValueError):
            Identity(private_key=7, public_key=other.public_key)

    def test_export_import_roundtrip(self):
        identity = Identity.generate()
        restored = Identity.import_private_hex(identity.export_private_hex())
        self.assertEqual(restored, identity)
        self.assertEqual(Identity.from_dict(identity.to_dict()), identity)
        self.assertIn("private_key_hex_SECRET", identity.to_dict())
        for bad in ("", "zz", "0", format(N_ORDER, "x"), None):
            with self.assertRaises(ValueError):
                Identity.import_private_hex(bad)


class TestChallenge(unittest.TestCase):
    def setUp(self):
        self.identity = Identity.from_private(99)
        self.now = 1_700_000_000

    def _response(self, aud=AUD, ttl=120, now=None):
        challenge = make_challenge(aud, ttl=ttl, now=self.now if now is None else now)
        return challenge, sign_challenge(self.identity, challenge)

    def test_make_challenge_shape(self):
        challenge = make_challenge(AUD, ttl=60, now=self.now)
        self.assertEqual(challenge["v"], 1)
        self.assertEqual(challenge["aud"], AUD)
        self.assertEqual(challenge["ctx"], "login")
        self.assertEqual(challenge["iat"], self.now)
        self.assertEqual(challenge["exp"], self.now + 60)
        self.assertRegex(challenge["nonce"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(
            make_challenge(AUD, now=self.now)["nonce"], challenge["nonce"]
        )
        with self.assertRaises(ValueError):
            make_challenge("")
        with self.assertRaises(ValueError):
            make_challenge(AUD, ttl=0)

    def test_happy_path(self):
        _, response = self._response()
        seen = set()
        pub = verify_challenge(response, AUD, now=self.now + 1, seen_nonces=seen)
        self.assertEqual(pub, self.identity.pub_hex)
        self.assertEqual(seen, {response["challenge"]["nonce"]})
        # Without a seen set, verification still succeeds.
        self.assertEqual(
            verify_challenge(response, AUD, now=self.now + 1),
            self.identity.pub_hex,
        )

    def test_replay_rejected(self):
        _, response = self._response()
        seen = set()
        verify_challenge(response, AUD, now=self.now, seen_nonces=seen)
        with self.assertRaises(ValueError):
            verify_challenge(response, AUD, now=self.now, seen_nonces=seen)

    def test_failed_attempt_does_not_burn_nonce(self):
        _, response = self._response()
        seen = set()
        bad = copy.deepcopy(response)
        bad["sig"] = "00" * 64
        with self.assertRaises(ValueError):
            verify_challenge(bad, AUD, now=self.now, seen_nonces=seen)
        self.assertEqual(seen, set())
        self.assertEqual(
            verify_challenge(response, AUD, now=self.now, seen_nonces=seen),
            self.identity.pub_hex,
        )

    def test_expired_rejected(self):
        _, response = self._response(ttl=120)
        with self.assertRaises(ValueError):
            verify_challenge(response, AUD, now=self.now + 120)
        with self.assertRaises(ValueError):
            verify_challenge(response, AUD, now=self.now + 10_000)

    def test_wrong_aud_rejected(self):
        _, response = self._response()
        with self.assertRaises(ValueError):
            verify_challenge(response, "https://other.test", now=self.now)
        # Challenge minted for another aud, presented here.
        _, other = self._response(aud="https://other.test")
        with self.assertRaises(ValueError):
            verify_challenge(other, AUD, now=self.now)

    def test_tampered_challenge_rejected(self):
        _, response = self._response()
        for mutate in (
            lambda c: c.update(nonce="00" * 32),
            lambda c: c.update(exp=c["exp"] + 9999),
            lambda c: c.update(iat=c["iat"] - 9999),
            lambda c: c.update(ctx="admin"),
            lambda c: c.update(extra="field"),
        ):
            tampered = copy.deepcopy(response)
            mutate(tampered["challenge"])
            with self.assertRaises(ValueError):
                verify_challenge(tampered, AUD, now=self.now)

    def test_tampered_sig_and_pub_rejected(self):
        _, response = self._response()
        bad_sig = copy.deepcopy(response)
        sig = bytearray(bytes.fromhex(bad_sig["sig"]))
        sig[40] ^= 1
        bad_sig["sig"] = bytes(sig).hex()
        with self.assertRaises(ValueError):
            verify_challenge(bad_sig, AUD, now=self.now)

        other = Identity.from_private(100)
        bad_pub = copy.deepcopy(response)
        bad_pub["pub"] = other.pub_hex
        with self.assertRaises(ValueError):
            verify_challenge(bad_pub, AUD, now=self.now)

    def test_malformed_response_rejected(self):
        for bad in (None, {}, {"challenge": {}}, {"challenge": None, "pub": "x", "sig": "y"}):
            with self.assertRaises(ValueError):
                verify_challenge(bad, AUD, now=self.now)
        _, response = self._response()
        response["pub"] = "not-hex"
        with self.assertRaises(ValueError):
            verify_challenge(response, AUD, now=self.now)


if __name__ == "__main__":
    unittest.main()
