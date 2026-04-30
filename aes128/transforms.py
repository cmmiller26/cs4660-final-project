"""Round transformations on the State array.

Implements the forward and inverse round steps from FIPS 197 §5.1.1–§5.1.4 and
§5.3.1–§5.3.3, plus AddRoundKey (§5.1.4), which is its own inverse.
"""

from .gf256 import gf_mul, xtime
from .sbox import SBOX, INV_SBOX
from .state import State

def sub_bytes(state: State) -> None:
    """SubBytes: replace each state byte with its S-box image (FIPS 197 §5.1.1)."""
    for i in range(16):
        state.data[i] = SBOX[state.data[i]]

def inv_sub_bytes(state: State) -> None:
    """InvSubBytes: replace each state byte with its inverse S-box image (FIPS 197 §5.3.2)."""
    for i in range(16):
        state.data[i] = INV_SBOX[state.data[i]]

def shift_rows(state: State) -> None:
    """ShiftRows: cyclically shift row r to the left by r positions (FIPS 197 §5.1.2)."""
    state[1, 0], state[1, 1], state[1, 2], state[1, 3] = state[1, 1], state[1, 2], state[1, 3], state[1, 0]
    state[2, 0], state[2, 1], state[2, 2], state[2, 3] = state[2, 2], state[2, 3], state[2, 0], state[2, 1]
    state[3, 0], state[3, 1], state[3, 2], state[3, 3] = state[3, 3], state[3, 0], state[3, 1], state[3, 2]

def inv_shift_rows(state: State) -> None:
    """InvShiftRows: cyclically shift row r to the right by r positions (FIPS 197 §5.3.1)."""
    state[1, 0], state[1, 1], state[1, 2], state[1, 3] = state[1, 3], state[1, 0], state[1, 1], state[1, 2]
    state[2, 0], state[2, 1], state[2, 2], state[2, 3] = state[2, 2], state[2, 3], state[2, 0], state[2, 1]
    state[3, 0], state[3, 1], state[3, 2], state[3, 3] = state[3, 1], state[3, 2], state[3, 3], state[3, 0]

def mix_columns(state: State) -> None:
    """MixColumns: multiply each column by the fixed MDS matrix (FIPS 197 §5.1.3)."""
    for c in range(4):
        a0, a1, a2, a3 = state[0, c], state[1, c], state[2, c], state[3, c]
        # `xtime(x) ^ x` computes {03} . x in GF(2^8) (since 3 = 2 XOR 1);
        # `xtime` is used directly rather than gf_mul(x, 2) to skip the loop.
        state[0, c] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3
        state[1, c] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3
        state[2, c] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3)
        state[3, c] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3)

def inv_mix_columns(state: State) -> None:
    """InvMixColumns: multiply each column by the inverse MDS matrix (FIPS 197 §5.3.3)."""
    for c in range(4):
        a0, a1, a2, a3 = state[0, c], state[1, c], state[2, c], state[3, c]
        # Coefficients {0E, 0B, 0D, 09} are the entries of the inverse
        # MixColumns matrix from FIPS 197 §5.3.3.
        state[0, c] = gf_mul(a0, 0x0E) ^ gf_mul(a1, 0x0B) ^ gf_mul(a2, 0x0D) ^ gf_mul(a3, 0x09)
        state[1, c] = gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0E) ^ gf_mul(a2, 0x0B) ^ gf_mul(a3, 0x0D)
        state[2, c] = gf_mul(a0, 0x0D) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0E) ^ gf_mul(a3, 0x0B)
        state[3, c] = gf_mul(a0, 0x0B) ^ gf_mul(a1, 0x0D) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0E)

def add_round_key(state: State, round_key: bytes) -> None:
    """AddRoundKey: XOR the 16-byte round key into the state (FIPS 197 §5.1.4).

    `round_key` must be exactly 16 bytes.
    """
    for i in range(16):
        state.data[i] ^= round_key[i]
