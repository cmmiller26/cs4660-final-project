"""Unit tests for aes128.key_schedule (FIPS 197 Section 5.2 key expansion)."""

import unittest

from aes128.key_schedule import key_schedule


class TestKeySchedule(unittest.TestCase):
    def test_rejects_wrong_length_key(self):
        with self.assertRaises(ValueError):
            key_schedule(b"\x00" * 15)
        with self.assertRaises(ValueError):
            key_schedule(b"\x00" * 17)

    def test_returns_44_words(self):
        words = key_schedule(b"\x00" * 16)
        self.assertEqual(len(words), 44)
        for w in words:
            self.assertIsInstance(w, bytes)
            self.assertEqual(len(w), 4)

    def test_first_four_words_match_key(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        words = key_schedule(key)
        self.assertEqual(b"".join(words[:4]), key)

    def test_stallings_table_6_4_first_round_word(self):
        # Reference: Stallings, "Cryptography and Network Security",
        # Table 6.4 (AES key expansion worked example): w[4] = dc9037b0
        # for key 0f1571c947d9e8590cb7add6af7f6798.
        key = bytes.fromhex("0f1571c947d9e8590cb7add6af7f6798")
        words = key_schedule(key)
        self.assertEqual(words[4], bytes.fromhex("dc9037b0"))

    def test_fips_197_appendix_a1_full_expansion(self):
        # FIPS 197 (2023) Appendix A.1 worked example for key
        # 2b7e151628aed2a6abf7158809cf4f3c. Spot-checks span the start, an
        # interior round, and the final round key (which ends ...b6630ca6).
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        words = key_schedule(key)
        # Round 1 key: a0fafe17 88542cb1 23a33939 2a6c7605
        self.assertEqual(words[4], bytes.fromhex("a0fafe17"))
        self.assertEqual(words[7], bytes.fromhex("2a6c7605"))
        # Round 10 key: d014f9a8 c9ee2589 e13f0cc8 b6630ca6
        self.assertEqual(words[40], bytes.fromhex("d014f9a8"))
        self.assertEqual(words[43], bytes.fromhex("b6630ca6"))


if __name__ == "__main__":
    unittest.main()
