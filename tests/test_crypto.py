import unittest

from capability_id.crypto import (
    G_POINT,
    N_ORDER,
    P_FIELD,
    canonical_json,
    compress_point,
    decompress_point,
    point_add,
    point_mul,
    pubkey_from_private,
    sha256,
    sign,
    verify,
)

KEYS = [1, 2, 3, 0xDEADBEEF, N_ORDER - 1, 12345678901234567890]
MESSAGES = [b"", b"hello", b"\x00\xff binary \x00", b"x" * 10_000]


class TestCurve(unittest.TestCase):
    def test_generator_on_curve_and_order(self):
        self.assertEqual(decompress_point(compress_point(G_POINT)), G_POINT)
        self.assertIsNone(point_mul(N_ORDER))
        self.assertEqual(point_mul(1), G_POINT)
        self.assertEqual(point_add(G_POINT, None), G_POINT)
        self.assertEqual(point_add(None, G_POINT), G_POINT)
        neg = (G_POINT[0], P_FIELD - G_POINT[1])
        self.assertIsNone(point_add(G_POINT, neg))

    def test_compress_decompress_roundtrip(self):
        for k in KEYS:
            point = point_mul(k)
            self.assertEqual(decompress_point(compress_point(point)), point)
            self.assertEqual(len(compress_point(point)), 33)

    def test_decompress_rejects_invalid(self):
        for bad in (b"", b"\x02" + b"\x00" * 31, b"\x04" + b"\x00" * 32,
                    b"\x02" + P_FIELD.to_bytes(32, "big"), "not bytes", None):
            with self.assertRaises(ValueError):
                decompress_point(bad)
        # x with no curve point: find one deterministically.
        for x in range(1000):
            alpha = (pow(x, 3, P_FIELD) + 7) % P_FIELD
            if pow(alpha, (P_FIELD - 1) // 2, P_FIELD) == P_FIELD - 1:
                with self.assertRaises(ValueError):
                    decompress_point(b"\x02" + x.to_bytes(32, "big"))
                break
        else:  # pragma: no cover
            self.fail("no non-residue x found")

    def test_pubkey_from_private(self):
        self.assertEqual(pubkey_from_private(1), compress_point(G_POINT))
        for bad in (0, N_ORDER, N_ORDER + 1, -1, "1", None, True):
            with self.assertRaises(ValueError):
                pubkey_from_private(bad)


class TestSignVerify(unittest.TestCase):
    def test_roundtrip_multiple_keys_and_messages(self):
        for key in KEYS:
            pub = pubkey_from_private(key)
            for msg in MESSAGES:
                sig = sign(key, msg)
                self.assertEqual(len(sig), 64)
                self.assertTrue(verify(pub, msg, sig), (key, msg[:10]))

    def test_deterministic_signature(self):
        for key in KEYS:
            self.assertEqual(sign(key, b"same"), sign(key, b"same"))
        self.assertNotEqual(sign(1, b"a"), sign(1, b"b"))
        self.assertNotEqual(sign(1, b"a"), sign(2, b"a"))

    def test_forgery_tampered_message(self):
        pub = pubkey_from_private(42)
        sig = sign(42, b"pay alice")
        self.assertFalse(verify(pub, b"pay mallory", sig))
        self.assertFalse(verify(pub, b"pay alice ", sig))
        self.assertFalse(verify(pub, b"", sig))

    def test_forgery_tampered_signature_bytes(self):
        pub = pubkey_from_private(42)
        sig = bytearray(sign(42, b"msg"))
        for i in (0, 15, 31, 32, 47, 63):
            tampered = bytearray(sig)
            tampered[i] ^= 0x01
            self.assertFalse(verify(pub, b"msg", bytes(tampered)), i)

    def test_forgery_wrong_pubkey(self):
        sig = sign(42, b"msg")
        self.assertFalse(verify(pubkey_from_private(43), b"msg", sig))

    def test_verify_rejects_out_of_range_s_and_r(self):
        pub = pubkey_from_private(42)
        sig = sign(42, b"msg")
        for s in (N_ORDER, N_ORDER + 1, 2**256 - 1, 0):
            forged = sig[:32] + s.to_bytes(32, "big")
            self.assertFalse(verify(pub, b"msg", forged))
        forged_r = P_FIELD.to_bytes(32, "big") + sig[32:]
        self.assertFalse(verify(pub, b"msg", forged_r))

    def test_verify_invalid_pub_never_raises(self):
        sig = sign(42, b"msg")
        for bad_pub in (b"", b"\x02" + b"\x00" * 31, b"\x04" + b"\x11" * 32,
                        b"\x02" + P_FIELD.to_bytes(32, "big"), None, "hex", 42):
            self.assertFalse(verify(bad_pub, b"msg", sig))

    def test_verify_malformed_inputs_never_raise(self):
        pub = pubkey_from_private(42)
        sig = sign(42, b"msg")
        for args in ((pub, b"msg", b""), (pub, b"msg", sig[:63]),
                     (pub, b"msg", sig + b"\x00"), (pub, "msg", sig),
                     (pub, None, sig), (None, None, None)):
            self.assertFalse(verify(*args))

    def test_sign_rejects_bad_key_or_msg(self):
        for bad in (0, N_ORDER, -5, "key"):
            with self.assertRaises(ValueError):
                sign(bad, b"msg")
        with self.assertRaises(ValueError):
            sign(1, "not bytes")


class TestHelpers(unittest.TestCase):
    def test_canonical_json(self):
        self.assertEqual(canonical_json({"b": 1, "a": [2, 3]}), b'{"a":[2,3],"b":1}')
        self.assertEqual(canonical_json({"x": "é"}), '{"x":"é"}'.encode())

    def test_sha256(self):
        self.assertEqual(len(sha256(b"")), 32)
        self.assertEqual(sha256(b"abc"), sha256(b"abc"))


if __name__ == "__main__":
    unittest.main()
