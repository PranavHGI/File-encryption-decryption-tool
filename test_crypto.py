"""Run with:  python -m unittest test_crypto -v"""
import os
import unittest

from crypto_engine import (ALGS, KDFS, DecryptionError, decrypt_bytes, encrypt_bytes,
                           inspect_bytes, rewrap)

PW = "correct horse battery"
DATA = os.urandom(5000)


class CryptoTests(unittest.TestCase):
    def test_every_algorithm_and_kdf_round_trips(self):
        for alg in ALGS.values():
            for kdf in KDFS.values():
                blob, _ = encrypt_bytes(DATA, PW, alg, kdf)
                self.assertEqual(decrypt_bytes(blob, PW), DATA, (alg, kdf))

    def test_empty_file(self):
        for alg in ALGS.values():
            blob, _ = encrypt_bytes(b"", PW, alg)
            self.assertEqual(decrypt_bytes(blob, PW), b"")

    def test_wrong_password_and_tampering_fail_for_every_algorithm(self):
        for alg in ALGS.values():
            blob, _ = encrypt_bytes(DATA, PW, alg)
            with self.assertRaises(DecryptionError):
                decrypt_bytes(blob, "wrong password")
            for pos in (-1, -40, 20, 5):  # tag/body, body, salt area, header
                bad = bytearray(blob)
                bad[pos] ^= 1
                with self.assertRaises(DecryptionError, msg=(alg, pos)):
                    decrypt_bytes(bytes(bad), PW)

    def test_lost_password_recovery_key_unlocks(self):
        blob, key = encrypt_bytes(DATA, PW, "chacha20-poly1305")
        self.assertEqual(decrypt_bytes(blob, recovery_key=key), DATA)
        self.assertEqual(decrypt_bytes(blob, recovery_key=key.lower().replace("-", " ")), DATA)
        with self.assertRaises(DecryptionError):
            decrypt_bytes(blob, recovery_key="AAAA-BBBB")
        with self.assertRaises(DecryptionError):
            decrypt_bytes(blob, recovery_key=encrypt_bytes(b"x", PW)[1])  # someone else's key

    def test_no_recovery_key_means_no_recovery(self):
        blob, key = encrypt_bytes(DATA, PW, recovery=False)
        self.assertIsNone(key)
        with self.assertRaises(DecryptionError):
            decrypt_bytes(blob, recovery_key="A" * 52)

    def test_reset_password_with_recovery_key(self):
        blob, key = encrypt_bytes(DATA, PW)
        new = rewrap(blob, "brand new password", recovery_key=key)
        self.assertEqual(decrypt_bytes(new, "brand new password"), DATA)
        self.assertEqual(decrypt_bytes(new, recovery_key=key), DATA)  # recovery key still works
        with self.assertRaises(DecryptionError):
            decrypt_bytes(new, PW)  # old password is dead
        self.assertEqual(new[-len(blob) // 2:], blob[-len(blob) // 2:])  # ciphertext untouched

    def test_change_password_with_old_password(self):
        blob, _ = encrypt_bytes(DATA, PW, "aes-256-cbc-hmac-sha256", "scrypt")
        self.assertEqual(decrypt_bytes(rewrap(blob, "another password", password=PW), "another password"), DATA)
        with self.assertRaises(DecryptionError):
            rewrap(blob, "another password", password="wrong")

    def test_inspect_needs_no_password(self):
        blob, _ = encrypt_bytes(DATA, PW, "chacha20-poly1305", "scrypt")
        info = inspect_bytes(blob)
        self.assertEqual((info["algorithm"], info["key_derivation"], info["has_recovery_key"]),
                         ("chacha20-poly1305", "scrypt", True))

    def test_bad_inputs_rejected(self):
        for junk in (b"abc", b"not an encrypted file " * 20):
            with self.assertRaises(DecryptionError):
                decrypt_bytes(junk, PW)
        with self.assertRaises(ValueError):
            encrypt_bytes(b"x", PW, "rot13")

    def test_output_hides_plaintext_and_is_randomised(self):
        marker = b"TOP-SECRET-MARKER" * 5
        a, _ = encrypt_bytes(marker, PW)
        b, _ = encrypt_bytes(marker, PW)
        self.assertNotIn(marker[:17], a)
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()
