"""AES-128 key expansion.

Expands a 16-byte key into 44 four-byte words (eleven round keys) using the
RotWord, SubWord, and Rcon helpers. Implements FIPS 197 §5.2 with Nk = 4 and
Nr = 10 hardcoded.
"""

from .gf256 import xtime
from .sbox import SBOX

def _rot_word(word: bytes) -> bytes:
    """Cyclic left shift of a 4-byte word by one byte (FIPS 197 §5.2 Eq. 5.10)."""
    return word[1:] + word[:1]

def _sub_word(word: bytes) -> bytes:
    """Apply the S-box independently to each byte of a 4-byte word (FIPS 197 §5.2 Eq. 5.11)."""
    return bytes(SBOX[b] for b in word)

def _build_rcon_table() -> bytes:
    """Precompute the leftmost bytes of Rcon[1..10] by repeated xtime (FIPS 197 §5.2)."""
    rcon = bytearray(10)
    rcon[0] = 0x01
    for i in range(1, 10):
        rcon[i] = xtime(rcon[i - 1])
    return bytes(rcon)

# FIPS 197 §5.2 indexes Rcon from 1 (Rcon[1]..Rcon[10]); this Python list is
# 0-indexed, so _rcon(i) for spec round i >= 1 reads _RCON_TABLE[i - 1].
_RCON_TABLE = _build_rcon_table()

def _rcon(i: int) -> bytes:
    """Return the 4-byte round constant for spec round `i` (1-based, 1..10)."""
    return bytes([_RCON_TABLE[i - 1], 0x00, 0x00, 0x00])

def key_schedule(key: bytes) -> list[bytes]:
    """Expand a 16-byte AES-128 key into 44 four-byte words (FIPS 197 §5.2).

    `key` must be exactly 16 bytes.
    """
    if len(key) != 16:
        raise ValueError(f"Key must be 16 bytes, got {len(key)}")

    w = [key[i:i+4] for i in range(0, 16, 4)]

    for i in range(4, 44):
        temp = w[i - 1]
        # AES-128 hardcodes Nk = 4, so the multiple-of-Nk branch in the
        # FIPS 197 §5.2 pseudocode collapses to `i % 4 == 0`.
        if i % 4 == 0:
            temp = bytes(a ^ b for a, b in zip(_sub_word(_rot_word(temp)), _rcon(i // 4)))
        w.append(bytes(a ^ b for a, b in zip(w[i - 4], temp)))

    return w
