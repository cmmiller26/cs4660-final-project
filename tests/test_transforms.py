"""Unit tests for aes128.transforms (round transformations on State)."""

import unittest

from aes128.state import State
from aes128.transforms import (
    add_round_key,
    inv_mix_columns,
    inv_shift_rows,
    inv_sub_bytes,
    mix_columns,
    shift_rows,
    sub_bytes,
)


def _state_hex(state: State) -> str:
    return state.to_bytes().hex()


class TestFipsAppendixBRoundOneTrace(unittest.TestCase):
    """Step-by-step values from FIPS 197 (2023) Appendix B, round 1.

    Initial key 000102030405060708090a0b0c0d0e0f, plaintext
    00112233445566778899aabbccddeeff. Expected hex strings are the column-major
    serialization of the state after each step.
    """

    def setUp(self):
        self.state = State.from_bytes(
            bytes.fromhex("00112233445566778899aabbccddeeff")
        )
        self.round0_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

    def test_add_round_key_initial(self):
        add_round_key(self.state, self.round0_key)
        self.assertEqual(_state_hex(self.state), "00102030405060708090a0b0c0d0e0f0")

    def test_sub_bytes_round_one(self):
        add_round_key(self.state, self.round0_key)
        sub_bytes(self.state)
        self.assertEqual(_state_hex(self.state), "63cab7040953d051cd60e0e7ba70e18c")

    def test_shift_rows_round_one(self):
        add_round_key(self.state, self.round0_key)
        sub_bytes(self.state)
        shift_rows(self.state)
        self.assertEqual(_state_hex(self.state), "6353e08c0960e104cd70b751bacad0e7")

    def test_mix_columns_round_one(self):
        add_round_key(self.state, self.round0_key)
        sub_bytes(self.state)
        shift_rows(self.state)
        mix_columns(self.state)
        self.assertEqual(_state_hex(self.state), "5f72641557f5bc92f7be3b291db9f91a")


class TestInverses(unittest.TestCase):
    SAMPLE = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

    def test_inv_sub_bytes_round_trip(self):
        s = State.from_bytes(self.SAMPLE)
        sub_bytes(s)
        inv_sub_bytes(s)
        self.assertEqual(s.to_bytes(), self.SAMPLE)

    def test_inv_shift_rows_round_trip(self):
        s = State.from_bytes(self.SAMPLE)
        shift_rows(s)
        inv_shift_rows(s)
        self.assertEqual(s.to_bytes(), self.SAMPLE)

    def test_inv_mix_columns_round_trip(self):
        s = State.from_bytes(self.SAMPLE)
        mix_columns(s)
        inv_mix_columns(s)
        self.assertEqual(s.to_bytes(), self.SAMPLE)

    def test_add_round_key_self_inverse(self):
        s = State.from_bytes(self.SAMPLE)
        key = bytes.fromhex("0123456789abcdef0123456789abcdef")
        add_round_key(s, key)
        add_round_key(s, key)
        self.assertEqual(s.to_bytes(), self.SAMPLE)


if __name__ == "__main__":
    unittest.main()
