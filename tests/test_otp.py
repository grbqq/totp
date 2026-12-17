"""otp.py testleri — RFC 4226 / RFC 6238 resmi test vektörleri."""

import base64
import unittest

from totp.otp import (
    decode_secret,
    generate_secret,
    hotp,
    normalize_secret,
    seconds_remaining,
    totp,
    verify,
)

# ASCII "12345678901234567890" -> base32
SECRET_20 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

# RFC 4226 Ek D: sayaç 0..9 için 6 haneli HOTP değerleri
HOTP_VECTORS = [
    ("755224", 0),
    ("287082", 1),
    ("359152", 2),
    ("969429", 3),
    ("338314", 4),
    ("254676", 5),
    ("287922", 6),
    ("162583", 7),
    ("399871", 8),
    ("520489", 9),
]


class SecretTests(unittest.TestCase):
    def test_decode_known_secret(self):
        self.assertEqual(decode_secret(SECRET_20), b"12345678901234567890")

    def test_normalize_whitespace_and_case(self):
        messy = "  gezd gnbv gy3t qojq gezd gnbv gy3t qojq  "
        self.assertEqual(decode_secret(messy), b"12345678901234567890")

    def test_generate_secret_roundtrip(self):
        secret = generate_secret(20)
        self.assertEqual(len(secret), 32)
        self.assertEqual(len(decode_secret(secret)), 20)

    def test_invalid_secret(self):
        with self.assertRaises(ValueError):
            decode_secret("!!!")


class HotpTests(unittest.TestCase):
    def test_rfc4226_vectors(self):
        for expected, counter in HOTP_VECTORS:
            self.assertEqual(hotp(SECRET_20, counter), expected, f"sayaç {counter}")

    def test_rejects_bad_digits(self):
        with self.assertRaises(ValueError):
            hotp(SECRET_20, 0, digits=5)

    def test_rejects_negative_counter(self):
        with self.assertRaises(ValueError):
            hotp(SECRET_20, -1)

    def test_rejects_unknown_algorithm(self):
        with self.assertRaises(ValueError):
            hotp(SECRET_20, 0, algorithm="MD5")


class TotpTests(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        # RFC 6238 Ek B, 8 haneli
        self.assertEqual(totp(SECRET_20, at=59, digits=8), "94287082")
        self.assertEqual(totp(SECRET_20, at=1111111109, digits=8), "07081804")
        self.assertEqual(totp(SECRET_20, at=1234567890, digits=8), "89005924")

    def test_rfc6238_sha256_vector(self):
        secret = base64.b32encode(b"12345678901234567890123456789012").decode()
        self.assertEqual(totp(secret, at=59, digits=8, algorithm="SHA256"), "46119246")

    def test_rfc6238_sha512_vector(self):
        secret = base64.b32encode(b"1234567890123456789012345678901234567890123456789012345678901234").decode()
        self.assertEqual(totp(secret, at=59, digits=8, algorithm="SHA512"), "90693936")

    def test_same_time_same_code(self):
        self.assertEqual(totp(SECRET_20, at=1000), totp(SECRET_20, at=1000))

    def test_step_change(self):
        self.assertNotEqual(totp(SECRET_20, at=0, step=30), totp(SECRET_20, at=30, step=30))


class VerifyTests(unittest.TestCase):
    def test_current_code_is_valid(self):
        code = totp(SECRET_20, at=1000)
        self.assertTrue(verify(SECRET_20, code, at=1000))

    def test_previous_step_with_default_window(self):
        code = totp(SECRET_20, at=1000)
        self.assertTrue(verify(SECRET_20, code, at=1030, window=1))

    def test_outside_window_rejected(self):
        code = totp(SECRET_20, at=1000)
        self.assertFalse(verify(SECRET_20, code, at=1090, window=1))

    def test_wrong_code_rejected(self):
        self.assertFalse(verify(SECRET_20, "000000", at=1000))

    def test_non_numeric_rejected(self):
        self.assertFalse(verify(SECRET_20, "abcdef", at=1000))

    def test_seconds_remaining(self):
        self.assertEqual(seconds_remaining(30, at=1000), 20)
        self.assertEqual(seconds_remaining(30, at=1049), 1)


if __name__ == "__main__":
    unittest.main()
