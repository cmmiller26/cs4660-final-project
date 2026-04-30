"""AES S-box and inverse S-box, derived from the GF(2^8) inverse and an affine map.

Implements the S-box construction described in FIPS 197 §5.1.1.
"""

from .gf256 import gf_inv

def _affine_transform(b: int) -> int:
    """Apply the AES S-box affine map to a byte (FIPS 197 §5.1.1 Eq. 5.3)."""
    c = 0x63  # affine constant from FIPS 197 §5.1.1
    result = 0
    for i in range(8):
        bit = (b >> i) & 1
        bit ^= (b >> ((i + 4) % 8)) & 1
        bit ^= (b >> ((i + 5) % 8)) & 1
        bit ^= (b >> ((i + 6) % 8)) & 1
        bit ^= (b >> ((i + 7) % 8)) & 1
        bit ^= (c >> i) & 1
        result |= (bit << i)
    return result

def _build_sbox() -> bytes:
    """Compute the 256-byte forward S-box table."""
    sbox = bytearray(256)
    for i in range(256):
        inv = gf_inv(i)
        sbox[i] = _affine_transform(inv)
    return bytes(sbox)

def _build_inv_sbox(sbox: bytes) -> bytes:
    """Compute the 256-byte inverse S-box table from `sbox`."""
    inv_sbox = bytearray(256)
    for i in range(256):
        inv_sbox[sbox[i]] = i
    return bytes(inv_sbox)

# Built once at import time so callers reuse the same tables.
SBOX = _build_sbox()
INV_SBOX = _build_inv_sbox(SBOX)
