"""Unit tests for aes128.gf256 (GF(2^8) arithmetic)."""

import unittest

from aes128.gf256 import gf_inv, gf_mul, xtime


class TestXtime(unittest.TestCase):
    def test_xtime_57_is_ae(self):
        # FIPS 197 (2023) Section 4.2: {57} . {02} = {ae}.
        self.assertEqual(xtime(0x57), 0xAE)


class TestGfMul(unittest.TestCase):
    def test_gf_mul_57_times_83_is_c1(self):
        # FIPS 197 (2023) Section 4.2 worked example.
        self.assertEqual(gf_mul(0x57, 0x83), 0xC1)

    def test_gf_mul_57_times_13_is_fe(self):
        # FIPS 197 (2023) Section 4.2 worked example (built from xtime chain).
        self.assertEqual(gf_mul(0x57, 0x13), 0xFE)

    def test_gf_mul_is_commutative(self):
        for a, b in [(0x02, 0x57), (0x53, 0xCA), (0x0E, 0xB0), (0xFF, 0x01)]:
            with self.subTest(a=a, b=b):
                self.assertEqual(gf_mul(a, b), gf_mul(b, a))


class TestGfInv(unittest.TestCase):
    def test_gf_inv_53_is_ca(self):
        # FIPS 197 (2023) Section 5.1.1 worked example: {53}^{-1} = {ca}.
        self.assertEqual(gf_inv(0x53), 0xCA)

    def test_gf_inv_one_is_one(self):
        self.assertEqual(gf_inv(0x01), 0x01)

    def test_gf_inv_zero_is_zero(self):
        # AES convention (FIPS 197 Section 5.1.1): the S-box treats {00}
        # as its own "inverse" so SubBytes is well-defined on zero.
        self.assertEqual(gf_inv(0x00), 0x00)

    def test_gf_mul_inv_round_trip(self):
        for x in range(1, 256):
            with self.subTest(x=x):
                self.assertEqual(gf_mul(x, gf_inv(x)), 1)


if __name__ == "__main__":
    unittest.main()
