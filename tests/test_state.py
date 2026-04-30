"""Unit tests for aes128.state (column-major 4x4 byte grid)."""

import unittest

from aes128.state import State


class TestState(unittest.TestCase):
    def test_from_bytes_rejects_short_input(self):
        with self.assertRaises(ValueError):
            State.from_bytes(b"too short")

    def test_from_bytes_rejects_long_input(self):
        with self.assertRaises(ValueError):
            State.from_bytes(b"\x00" * 17)

    def test_round_trip_to_bytes(self):
        data = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(State.from_bytes(data).to_bytes(), data)

    def test_column_major_layout(self):
        # FIPS 197 (2023) Section 3.4: input bytes fill the state column by
        # column, so byte at flat offset r + 4*c sits at row r, column c.
        state = State.from_bytes(bytes(range(16)))
        self.assertEqual(state[0, 0], 0)
        self.assertEqual(state[1, 0], 1)
        self.assertEqual(state[0, 1], 4)
        self.assertEqual(state[3, 3], 15)

    def test_setitem_round_trip(self):
        state = State.from_bytes(bytes(16))
        state[2, 1] = 0xAB
        self.assertEqual(state[2, 1], 0xAB)


if __name__ == "__main__":
    unittest.main()
