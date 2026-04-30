"""Unit tests for aes128.sbox (forward and inverse S-box tables)."""

import unittest

from aes128.sbox import INV_SBOX, SBOX


class TestSBox(unittest.TestCase):
    def test_table_lengths(self):
        self.assertEqual(len(SBOX), 256)
        self.assertEqual(len(INV_SBOX), 256)

    def test_sbox_known_values(self):
        # Spot checks against FIPS 197 (2023) Figure 7 / Appendix S-box table.
        self.assertEqual(SBOX[0x00], 0x63)
        self.assertEqual(SBOX[0x53], 0xED)
        self.assertEqual(SBOX[0xFF], 0x16)

    def test_inv_sbox_round_trip(self):
        for i in range(256):
            with self.subTest(i=i):
                self.assertEqual(INV_SBOX[SBOX[i]], i)


if __name__ == "__main__":
    unittest.main()
