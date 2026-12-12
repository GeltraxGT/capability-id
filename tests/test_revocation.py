"""Slice B tests: revocation notices, gossip merge, prune."""

import copy
import unittest

from capability_id.identity import Identity
from capability_id.revocation import RevocationSet, make_revocation
from capability_id.tokens import attenuate, issue

NOW = 1_700_000_000
AUD = "https://api.example.com"


class RevocationTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = Identity.from_private(101)
        cls.other_issuer = Identity.from_private(606)
        cls.holder = Identity.from_private(202)
        cls.delegate = Identity.from_private(303)

    def make_token(self, issuer=None, ttl=3600):
        return issue(
            issuer or self.issuer, self.holder.pub_hex, AUD,
            ["read:docs/*"], ttl=ttl, now=NOW,
        )


class TestMakeRevocation(RevocationTestCase):
    def test_notice_shape_and_expiry(self):
        token = self.make_token()
        notice = make_revocation(self.issuer, token, now=NOW + 5)
        self.assertEqual(notice["v"], 1)
        self.assertEqual(notice["jti"], token["jti"])
        self.assertEqual(notice["iss"], self.issuer.pub_hex)
        self.assertEqual(notice["iat"], NOW + 5)
        self.assertEqual(notice["exp"], NOW + 3600)
        self.assertEqual(len(notice["sig"]), 128)

    def test_notice_expires_with_attenuated_token(self):
        token = attenuate(
            self.make_token(), self.holder, self.delegate.pub_hex, exp=NOW + 600
        )
        notice = make_revocation(self.issuer, token, now=NOW)
        self.assertEqual(notice["exp"], NOW + 600)

    def test_only_issuer_can_revoke(self):
        with self.assertRaisesRegex(ValueError, "only the token issuer"):
            make_revocation(self.other_issuer, self.make_token(), now=NOW)


class TestRevocationSet(RevocationTestCase):
    def test_add_and_is_revoked(self):
        token = self.make_token()
        revocations = RevocationSet()
        self.assertFalse(revocations.is_revoked(token))
        self.assertTrue(
            revocations.add(make_revocation(self.issuer, token, now=NOW), now=NOW)
        )
        self.assertTrue(revocations.is_revoked(token))
        self.assertTrue(revocations.is_revoked(token["jti"]))
        self.assertTrue(revocations.is_revoked(token["jti"], iss=self.issuer.pub_hex))
        # Same jti under a different issuer is not this revocation.
        self.assertFalse(
            revocations.is_revoked(token["jti"], iss=self.other_issuer.pub_hex)
        )
        self.assertEqual(len(revocations), 1)

    def test_duplicate_add_returns_false(self):
        token = self.make_token()
        notice = make_revocation(self.issuer, token, now=NOW)
        revocations = RevocationSet()
        self.assertTrue(revocations.add(notice, now=NOW))
        self.assertFalse(revocations.add(copy.deepcopy(notice), now=NOW))
        self.assertEqual(len(revocations), 1)

    def test_invalid_notices_ignored(self):
        token = self.make_token()
        good = make_revocation(self.issuer, token, now=NOW)
        tampered_sig = copy.deepcopy(good)
        tampered_sig["sig"] = ("0" if good["sig"][0] != "0" else "1") + good["sig"][1:]
        tampered_jti = copy.deepcopy(good)
        tampered_jti["jti"] = "00" * 8
        variants = [
            tampered_sig,
            tampered_jti,
            None,
            "notice",
            {},
            {k: v for k, v in good.items() if k != "sig"},
            dict(good, v=2),
            dict(good, extra="field"),
        ]
        revocations = RevocationSet()
        for variant in variants:
            self.assertFalse(revocations.add(variant, now=NOW), repr(variant)[:80])
        self.assertEqual(len(revocations), 0)
        self.assertFalse(revocations.is_revoked(token))

    def test_expired_notice_ignored(self):
        token = self.make_token(ttl=60)
        notice = make_revocation(self.issuer, token, now=NOW)
        revocations = RevocationSet()
        self.assertFalse(revocations.add(notice, now=NOW + 60))
        self.assertEqual(len(revocations), 0)

    def test_gossip_merge_union(self):
        token_a = self.make_token()
        token_b = self.make_token()
        token_c = self.make_token(issuer=self.other_issuer)
        alice = RevocationSet.from_list(
            [make_revocation(self.issuer, token_a, now=NOW)], now=NOW
        )
        bob = RevocationSet.from_list(
            [
                make_revocation(self.issuer, token_b, now=NOW),
                make_revocation(self.other_issuer, token_c, now=NOW),
            ],
            now=NOW,
        )
        self.assertEqual(alice.merge(bob, now=NOW), 2)
        self.assertEqual(len(alice), 3)
        for token in (token_a, token_b, token_c):
            self.assertTrue(alice.is_revoked(token))
        # Merging again (or self) adds nothing: union is idempotent.
        self.assertEqual(alice.merge(bob, now=NOW), 0)
        self.assertEqual(alice.merge(alice, now=NOW), 0)
        # Merging from a plain list works too, invalid entries ignored.
        dave = RevocationSet()
        self.assertEqual(dave.merge(alice.to_list() + [{"bogus": True}], now=NOW), 3)
        self.assertEqual(len(dave), 3)

    def test_to_list_from_list_roundtrip(self):
        token = self.make_token()
        original = RevocationSet.from_list(
            [make_revocation(self.issuer, token, now=NOW)], now=NOW
        )
        restored = RevocationSet.from_list(original.to_list(), now=NOW)
        self.assertEqual(restored.to_list(), original.to_list())
        self.assertTrue(restored.is_revoked(token))
        # to_list hands out copies, not live state.
        leaked = original.to_list()
        leaked[0]["jti"] = "00" * 8
        self.assertTrue(original.is_revoked(token))

    def test_prune(self):
        short = self.make_token(ttl=60)
        long = self.make_token(ttl=3600)
        revocations = RevocationSet.from_list(
            [
                make_revocation(self.issuer, short, now=NOW),
                make_revocation(self.issuer, long, now=NOW),
            ],
            now=NOW,
        )
        self.assertEqual(revocations.prune(NOW + 59), 0)
        self.assertEqual(revocations.prune(NOW + 60), 1)
        self.assertFalse(revocations.is_revoked(short))
        self.assertTrue(revocations.is_revoked(long))
        self.assertEqual(revocations.prune(NOW + 3600), 1)
        self.assertEqual(len(revocations), 0)


if __name__ == "__main__":
    unittest.main()
