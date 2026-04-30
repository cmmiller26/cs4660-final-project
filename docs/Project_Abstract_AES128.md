# Project Abstract: Independent Implementation of AES-128

## Project Description

This project involves a functional, "from-scratch" implementation of the Advanced Encryption Standard (AES) using Python. The objective is to develop a standalone library capable of performing both encryption and decryption using a 128-bit key (AES-128) without relying on external cryptographic packages like `PyCryptodome` or `cryptography`. The focus of the implementation will be on technical accuracy and a deep adherence to the algebraic structures defined in the Rijndael cipher.

## Technical Details

The software will implement the following core transformations across the standard 10-round architecture:

- **SubBytes:** Construction of the S-box through multiplicative inverses in the finite field GF(2⁸) followed by an affine transformation.
- **ShiftRows:** Executing cyclic left shifts of the 4×4 State matrix rows.
- **MixColumns:** Implementing polynomial multiplication modulo x⁴ + 1 over GF(2⁸) using the irreducible polynomial x⁸ + x⁴ + x³ + x + 1.
- **AddRoundKey:** Performing bitwise XOR between the State and the derived Round Key.
- **Key Expansion:** Generating the 11 necessary round keys using the AES key schedule (including RotWord, SubWord, and Rcon).

For decryption, the corresponding inverse transformations (InvSubBytes, InvShiftRows, and InvMixColumns) will be implemented to restore the original plaintext.

## Resources and Validation

To ensure the implementation is cryptographically sound, the output will be validated against the NIST Cryptographic Algorithm Validation Program (CAVP) "Known Answer Test" (KAT) vectors.

**Primary Resources:**

- FIPS 197: Advanced Encryption Standard (AES) Specification — https://csrc.nist.gov/pubs/fips/197/final
- NIST CAVP: AES Test Vectors — https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/block-ciphers
- Stallings, W.: *Cryptography and Network Security: Principles and Practice*, 8th Edition (Chapters 5 & 6)
