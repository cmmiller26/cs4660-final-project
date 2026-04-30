# Project Update: Independent Implementation of AES-128

## What I've Done So Far

All of my progress up to this point has been on the research and design side. I haven't written any code yet. What I did do was read through FIPS 197 (the official AES specification), Chapters 5 and 6 of Stallings, and the NIST CAVP documentation to figure out the KAT vector file format. From all of that I put together the class outline below, which is what I'll actually be implementing.

- **gf256:** GF(2⁸) arithmetic, including `gf_add`, `xtime`, `gf_mul`, and `gf_inv` (using the EEA I already wrote for the RSA homework).
- **SBox:** generates the forward and inverse S-boxes from multiplicative inverse plus affine transform; not hard-coded.
- **State:** 4×4 column-major byte matrix with `from_bytes`, `to_bytes`, and row/column accessors.
- **KeySchedule:** runs the AES key schedule to produce `w[0..43]`, with `_rot_word`, `_sub_word`, and `_rcon` helpers.
- **transforms:** stateless `sub_bytes`, `shift_rows`, `mix_columns`, `add_round_key` (plus inverses) that mutate the State.
- **AES128:** public cipher class, with `encrypt_block(pt)` and `decrypt_block(ct)` using the straightforward inverse cipher.
- **test_kat:** loads the NIST CAVP `.rsp` files and runs the ECB KAT vectors against my implementation.

## What I Still Need to Do

- Actually write all the code, working bottom-up: `gf256` first, then `SBox` and `KeySchedule`, then `transforms`, then `AES128`.
- Port my EEA code from the RSA homework into `gf_inv`.
- Validate each piece as I go: the Ch. 5 and 6 worked examples for GF(2⁸), the S-box table in FIPS 197 Appendix A for `SBox`, Table 6.4 in Stallings for the key schedule, and the step-by-step example in FIPS 197 Appendix B for the full round flow.
- Run the NIST CAVP ECB-AES128 KAT vectors (GFSbox, KeySbox, VarKey, VarTxt) as my final correctness check.
- Build the single-block CLI demo for the final presentation.

## Challenges and How I Plan to Address Them

The main challenge is that I can't diff my output against a reference library like PyCryptodome when something goes wrong, since the whole point is a from-scratch build. Fortunately FIPS 197 Appendix B walks through a full encryption showing every intermediate State, so I can check my code step by step. I'm also going to lock down `gf256` first and test it against the Ch. 5 worked examples before building anything on top of it, since arithmetic bugs there would cascade into everything else.
