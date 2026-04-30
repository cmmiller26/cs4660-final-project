"""Finite field arithmetic in GF(2^8) used by AES.

Provides addition, the xtime doubling primitive, full multiplication, and
multiplicative inverse via the extended Euclidean algorithm. Implements
FIPS 197 §4.1, §4.2, and §4.4.
"""


def gf_add(a: int, b: int) -> int:
    """Add two GF(2^8) elements (FIPS 197 §4.1). Equivalent to bitwise XOR."""
    return a ^ b


def xtime(a: int) -> int:
    """Multiply a GF(2^8) element by x (i.e. by {02}) per FIPS 197 §4.2 Eq. 4.5.

    `a` must be in 0..255.
    """
    if a & 0x80:
        # 0x1B is the low 8 bits of the AES irreducible polynomial
        # m(x) = x^8 + x^4 + x^3 + x + 1 (0x11B); XOR-ing here performs
        # reduction modulo m(x) after the shift (FIPS 197 §4.2).
        a = (a << 1) ^ 0x1B
    else:
        a <<= 1
    return a & 0xFF


def gf_mul(a: int, b: int) -> int:
    """Multiply two GF(2^8) elements modulo m(x) per FIPS 197 §4.2.

    Both `a` and `b` must be in 0..255.
    """
    result = 0
    for _ in range(8):
        if b & 1:
            result = gf_add(result, a)
        a = xtime(a)
        b >>= 1
    return result

def _poly_mul(a: int, b: int) -> int:
    """Unreduced polynomial multiplication over GF(2)[x]; result may exceed 8 bits.

    Distinct from `gf_mul`, which reduces modulo m(x). Used by `gf_inv`'s
    extended Euclidean algorithm where intermediate degrees can grow.
    """
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        b >>= 1
    return result


def _poly_divmod(a: int, b: int) -> tuple[int, int]:
    """Polynomial long division over GF(2)[x]; returns (quotient, remainder). `b` must be nonzero."""
    deg_a = a.bit_length() - 1
    deg_b = b.bit_length() - 1
    quotient = 0
    while deg_a >= deg_b:
        shift = deg_a - deg_b
        quotient |= (1 << shift)
        a ^= (b << shift)
        deg_a = a.bit_length() - 1
    return quotient, a

def gf_inv(a: int) -> int:
    """Return the multiplicative inverse of `a` in GF(2^8) per FIPS 197 §4.4.

    Uses the extended Euclidean algorithm on `a` and m(x) = 0x11B.
    `a` must be in 0..255.
    """
    if a == 0:
        # AES convention: the S-box defines the inverse of zero as zero
        # (FIPS 197 §5.1.1, Eq. 5.2). This is not a true multiplicative inverse.
        return 0
    prev_r, r = 0x11B, a
    prev_t, t = 0, 1
    while r != 0:
        q, new_r = _poly_divmod(prev_r, r)
        prev_r, r = r, new_r
        prev_t, t = t, prev_t ^ _poly_mul(q, t)
    return prev_t
