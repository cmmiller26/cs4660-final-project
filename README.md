# AES-128 from scratch

A from-scratch Python implementation of AES-128 following FIPS 197, written
without third-party cryptographic libraries. The repository contains a small
library (`aes128/`), a single-block encrypt/decrypt CLI demo (`cli.py`), and a
test suite (`tests/`) covering each module, the FIPS 197 Appendix B trace, and
the NIST CAVP Known Answer Test vectors. Scope is deliberately limited to
ECB-style single-block encryption and decryption with 128-bit keys: no modes
of operation (CBC, CTR, GCM), no padding schemes, and no key sizes other than
AES-128.

## Repository layout

```text
aes128/                  AES-128 library (no third-party deps)
  __init__.py            re-exports the public AES128 class
  gf256.py               GF(2^8) arithmetic and the multiplicative inverse
  sbox.py                forward and inverse S-box tables
  state.py               4x4 column-major State container
  key_schedule.py        AES-128 key expansion (44 four-byte words)
  transforms.py          SubBytes, ShiftRows, MixColumns, AddRoundKey + inverses
  cipher.py              AES128 class with encrypt_block / decrypt_block
cli.py                   single-block encrypt/decrypt CLI (presentation demo)
tests/
  test_gf256.py          GF(2^8) arithmetic
  test_sbox.py           S-box / inverse S-box tables
  test_state.py          State indexing and serialization
  test_key_schedule.py   key expansion (incl. Stallings Table 6.4)
  test_transforms.py     FIPS 197 Appendix B round-1 trace + inverse round-trips
  test_cipher.py         FIPS 197 Appendix B / C.1 full block + input validation
  test_kat.py            NIST CAVP ECB-AES128 KAT runner
  kat_vectors/           NIST CAVP .rsp vector files
docs/
  NIST.FIPS.197-upd1.pdf  AES specification (FIPS 197, May 2023 update)
  AESAVS.pdf              AES Algorithm Validation Suite (KAT format spec)
  Project_Abstract_AES128.md
  Project_Update_AES128.md
```

## Requirements

Python 3.10 or later. Standard library only — no `pip install` step. The
absence of dependencies is a deliberate choice: a from-scratch AES would be
undermined by importing a cryptographic package, and it keeps setup trivial
for a course grader.

## Setup

The four NIST CAVP ECB-AES128 KAT files are committed under
`tests/kat_vectors/`, so the test suite runs offline as-is. To regenerate
them from upstream, download `KAT_AES.zip` from the NIST CAVP block ciphers
page (<https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/block-ciphers>)
and extract the four AES-128 ECB files into `tests/kat_vectors/`:

```bash
mkdir -p tests/kat_vectors
curl -L -o /tmp/KAT_AES.zip \
    https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/KAT_AES.zip
unzip -j /tmp/KAT_AES.zip 'ECBGFSbox128.rsp' 'ECBKeySbox128.rsp' \
                          'ECBVarKey128.rsp' 'ECBVarTxt128.rsp' \
                          -d tests/kat_vectors/
```

If `tests/kat_vectors/` is empty or any of the four files is missing,
`test_kat.py` skips the affected test rather than failing, so the rest of
the suite still runs.

## Usage

### Library

The public API is the `AES128` class re-exported from the `aes128` package.
Construct it with a 16-byte key, then call `encrypt_block` or `decrypt_block`
with a 16-byte block:

```python
from aes128 import AES128

key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")

cipher = AES128(key)
ciphertext = cipher.encrypt_block(plaintext)
recovered = cipher.decrypt_block(ciphertext)

assert ciphertext.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
assert recovered == plaintext
```

Constructing `AES128` with a key that is not exactly 16 bytes, or calling
`encrypt_block` / `decrypt_block` with an input that is not exactly 16
bytes, raises `ValueError` with a message that names the bad length.

### CLI

`cli.py` exposes two subcommands, `encrypt` and `decrypt`. Both take
`--key` and `--input` as 32-hex-character strings (16 bytes each) and print
the resulting block as lowercase hex on stdout, with no surrounding text.

Worked example using the FIPS 197 Appendix B / C.1 vector:

```bash
$ python cli.py encrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input 00112233445566778899aabbccddeeff
69c4e0d86a7b0430d8cdb78070b4c55a

$ python cli.py decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input 69c4e0d86a7b0430d8cdb78070b4c55a
00112233445566778899aabbccddeeff
```

`python cli.py --help` and `python cli.py {encrypt,decrypt} --help` print
full usage. Malformed inputs (wrong length, non-hex characters) produce a
single `error: ...` line on stderr and a nonzero exit code, with no Python
traceback.

## Testing

From the project root:

```bash
python -m unittest discover tests
```

Add `-v` for per-test output. Individual modules can be targeted, e.g.
`python -m unittest tests.test_cipher`.

Coverage:

- Per-module unit tests for `gf256`, `sbox`, `state`, `key_schedule`,
  `transforms`, and the `AES128` cipher class.
- The FIPS 197 Appendix B round-1 trace, asserting the State value after
  each transformation in round 1.
- The FIPS 197 Appendix B / C.1 full-block vector (encrypt and decrypt).
- The NIST CAVP ECB-AES128 KAT vectors (GFSbox, KeySbox, VarKey, VarTxt) when
  the `.rsp` files are present under `tests/kat_vectors/`; otherwise those
  test methods skip.
- Input-validation tests asserting that wrong-length keys and blocks raise
  `ValueError`.

## Design notes

The State is laid out in column-major order per FIPS 197 §3.4: input bytes
fill the 4×4 grid column by column, so the byte at flat offset `r + 4*c`
sits at row `r`, column `c`. `State.from_bytes` and `State.to_bytes` use
this ordering directly without a separate transpose step.

Decryption uses the straightforward inverse cipher of FIPS 197 §5.3
(Algorithm 3) rather than the equivalent inverse cipher of §5.3.5. The
equivalent inverse would permit reusing the forward round structure but
requires a transformed key schedule (`InvMixColumns` applied to the middle
round keys), which would add complexity without buying anything for a
single-block reference implementation.

The S-box, inverse S-box, and Rcon tables are computed once at import time
rather than hardcoded. The S-box is built by composing the GF(2⁸)
multiplicative inverse with the affine map of FIPS 197 §5.1.1; the Rcon
table is built by repeated `xtime` per FIPS 197 §5.2. Building the tables
from arithmetic was a deliberate choice for the from-scratch goal — the
S-box is a consequence of the field structure, not an opaque lookup table.

The GF(2⁸) multiplicative inverse used to construct the S-box is computed
via the extended Euclidean algorithm over GF(2)[x] modulo the AES
irreducible polynomial m(x) = x⁸ + x⁴ + x³ + x + 1 (0x11B), per
FIPS 197 §4.4. The convention `gf_inv(0) = 0` matches FIPS 197 §5.1.1
Eq. 5.2 and is not a true multiplicative inverse.

## References

- NIST FIPS 197 (Updated May 2023), *Advanced Encryption Standard (AES)*.
  Local copy at [`docs/NIST.FIPS.197-upd1.pdf`](docs/NIST.FIPS.197-upd1.pdf);
  online at <https://csrc.nist.gov/pubs/fips/197/final>.
- NIST CAVP, *Block Ciphers* (test vector index):
  <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/block-ciphers>.
- NIST AESAVS (November 15, 2002), *AES Algorithm Validation Suite*. Local
  copy at [`docs/AESAVS.pdf`](docs/AESAVS.pdf).

## AI acknowledgment

I wrote the cryptographic core under `aes128/` — the AES-128 algorithm
itself, including GF(2⁸) arithmetic, the S-box construction, the State
class, the key schedule, the round transformations, and the cipher
orchestration — myself, working from FIPS 197. I used Claude (an AI
assistant) for conceptual clarification while relearning Python syntax and
for guidance on Python package structure, but the algorithm code, the
design decisions, and the comments inside `aes128/` are my own.

I used AI assistance for the non-algorithmic scaffolding around the
library: `cli.py`, the test suite under `tests/`, and a portion of the
docstring citations within `aes128/` (specifically, verifying which
FIPS 197 section corresponds to each function — the docstring prose itself
is my own).

No AI-generated code or substantive written content is included in the AES
algorithm implementation.

## Author and course

Colin Miller. CS 4660: Cryptography, Spring 2026, University of Iowa.
Instructor: Elizabeth Kleiman.
