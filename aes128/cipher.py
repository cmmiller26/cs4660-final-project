"""AES-128 single-block encryption and decryption.

Implements the cipher (FIPS 197 §5.1) and the straightforward inverse cipher
(FIPS 197 §5.3) over 16-byte blocks.
"""

from .key_schedule import key_schedule
from .state import State
from .transforms import (
    sub_bytes, inv_sub_bytes,
    shift_rows, inv_shift_rows,
    mix_columns, inv_mix_columns,
    add_round_key
)

class AES128:
    """AES-128 block cipher.

    Encryption follows FIPS 197 §5.1 Algorithm 1: an initial AddRoundKey, nine
    full rounds (SubBytes, ShiftRows, MixColumns, AddRoundKey), and a final
    round that omits MixColumns. Decryption follows §5.3 Algorithm 3 and
    applies the inverse transformations in reverse order.
    """

    def __init__(self, key: bytes):
        """Expand a 16-byte key into eleven 16-byte round keys (FIPS 197 §5.2)."""
        words = key_schedule(key)
        # key_schedule returns 44 four-byte words; group them into eleven
        # 16-byte round keys indexed 0..10 for use by AddRoundKey.
        self.round_keys = [b''.join(words[4*r:4*r+4]) for r in range(11)]

    def encrypt_block(self, pt: bytes) -> bytes:
        """Encrypt a single 16-byte plaintext block (FIPS 197 §5.1 Algorithm 1).

        `pt` must be exactly 16 bytes.
        """
        if len(pt) != 16:
            raise ValueError(f"Plaintext block must be 16 bytes, got {len(pt)}")
        state = State.from_bytes(pt)
        add_round_key(state, self.round_keys[0])

        for r in range(1, 10):
            sub_bytes(state)
            shift_rows(state)
            mix_columns(state)
            add_round_key(state, self.round_keys[r])

        sub_bytes(state)
        shift_rows(state)
        add_round_key(state, self.round_keys[10])

        return state.to_bytes()

    def decrypt_block(self, ct: bytes) -> bytes:
        """Decrypt a single 16-byte ciphertext block (FIPS 197 §5.3 Algorithm 3).

        Implements the straightforward inverse cipher; the equivalent inverse
        cipher of §5.3.5 (which would require a transformed key schedule) is
        not used. `ct` must be exactly 16 bytes.
        """
        if len(ct) != 16:
            raise ValueError(f"Ciphertext block must be 16 bytes, got {len(ct)}")
        state = State.from_bytes(ct)
        add_round_key(state, self.round_keys[10])

        for r in range(9, 0, -1):
            inv_shift_rows(state)
            inv_sub_bytes(state)
            add_round_key(state, self.round_keys[r])
            inv_mix_columns(state)

        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, self.round_keys[0])

        return state.to_bytes()
