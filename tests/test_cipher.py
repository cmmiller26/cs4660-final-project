"""Unit tests for the public AES128 cipher class."""

import random
import unittest

from aes128 import AES128


class TestCipher(unittest.TestCase):
    def test_constructor_rejects_wrong_length_key(self):
        with self.assertRaises(ValueError):
            AES128(b"\x00" * 15)
        with self.assertRaises(ValueError):
            AES128(b"\x00" * 17)

    def test_encrypt_block_rejects_wrong_length_input(self):
        cipher = AES128(b"\x00" * 16)
        with self.assertRaises(ValueError):
            cipher.encrypt_block(b"\x00" * 15)

    def test_decrypt_block_rejects_wrong_length_input(self):
        cipher = AES128(b"\x00" * 16)
        with self.assertRaises(ValueError):
            cipher.decrypt_block(b"\x00" * 17)

    def test_fips_197_appendix_b_full_block(self):
        # FIPS 197 (2023) Appendix B / C.1 worked example.
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        cipher = AES128(key)
        self.assertEqual(cipher.encrypt_block(plaintext), ciphertext)
        self.assertEqual(cipher.decrypt_block(ciphertext), plaintext)

    def test_round_trip_random_blocks(self):
        rng = random.Random(0)
        for i in range(20):
            key = bytes(rng.randrange(256) for _ in range(16))
            pt = bytes(rng.randrange(256) for _ in range(16))
            with self.subTest(i=i):
                cipher = AES128(key)
                self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(pt)), pt)

    def test_encryption_is_deterministic(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")

        first = AES128(key).encrypt_block(pt)
        second = AES128(key).encrypt_block(pt)
        self.assertEqual(first, second)

        cipher = AES128(key)
        self.assertEqual(cipher.encrypt_block(pt), cipher.encrypt_block(pt))


if __name__ == "__main__":
    unittest.main()
