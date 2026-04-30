"""From-scratch AES-128 implementation following FIPS 197.

Modules: `gf256` (GF(2^8) arithmetic), `sbox` (S-box and inverse S-box tables),
`state` (4x4 column-major State), `key_schedule` (key expansion), `transforms`
(round transformations), and `cipher` (AES128 block encryption/decryption).
The public API is the `AES128` class re-exported below.
"""

from .cipher import AES128

__all__ = ["AES128"]
