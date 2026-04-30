"""NIST CAVP Known Answer Tests for AES-128 ECB.

Runs each vector from the four AES-128 ECB Known Answer Test files supplied by
NIST's Cryptographic Algorithm Validation Program. The four categories are
defined in AESAVS Section 6.2 (and tabulated in Appendices B-E):

* GFSbox  - fixed all-zero key with plaintexts that exercise the GF-derived
            S-box / MixColumns paths early (AESAVS Appendix B).
* KeySbox - fixed all-zero plaintext with keys that drive specific values
            through the key schedule's S-box pathway (AESAVS Appendix C).
* VarKey  - fixed all-zero plaintext with keys that have a single 1-bit
            sweeping every position (AESAVS Appendix E).
* VarTxt  - fixed all-zero key with plaintexts that have a single 1-bit
            sweeping every position (AESAVS Appendix D).

Setup
-----
The four ``.rsp`` vector files live in ``tests/kat_vectors/`` and are
committed to the repository so this test runs offline. To regenerate them,
download NIST's archive::

    curl -L -o /tmp/KAT_AES.zip \\
        https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/KAT_AES.zip
    unzip -j /tmp/KAT_AES.zip 'ECBGFSbox128.rsp' 'ECBKeySbox128.rsp' \\
                              'ECBVarKey128.rsp' 'ECBVarTxt128.rsp' \\
                              -d tests/kat_vectors/

If the directory is empty or a file is missing, the corresponding test
``skipTest``s with a pointer back to this docstring rather than failing.
"""

import pathlib
import unittest
from dataclasses import dataclass

from aes128 import AES128

KAT_DIR = pathlib.Path(__file__).parent / "kat_vectors"


@dataclass(frozen=True)
class Vector:
    count: int
    key: bytes
    plaintext: bytes
    ciphertext: bytes


def _parse_rsp(path: pathlib.Path) -> tuple[list[Vector], list[Vector]]:
    """Parse a CAVP ``.rsp`` response file into encrypt and decrypt vectors.

    The file format (as distributed in CAVP's KAT_AES.zip) uses ``#`` for
    comments, ``[ENCRYPT]`` / ``[DECRYPT]`` headers to switch the active
    section, and ``KEY``/``PLAINTEXT``/``CIPHERTEXT``/``COUNT`` assignments.
    AESAVS Section 6.2 specifies the field set; the bracketed direction
    headers are a convention of the actual ``.rsp`` archive and not in the
    AESAVS document itself.
    """
    encrypt: list[Vector] = []
    decrypt: list[Vector] = []
    target = encrypt
    pending: dict[str, str] = {}

    def flush() -> None:
        if {"COUNT", "KEY", "PLAINTEXT", "CIPHERTEXT"} <= pending.keys():
            target.append(Vector(
                count=int(pending["COUNT"]),
                key=bytes.fromhex(pending["KEY"]),
                plaintext=bytes.fromhex(pending["PLAINTEXT"]),
                ciphertext=bytes.fromhex(pending["CIPHERTEXT"]),
            ))
        pending.clear()

    # Field order differs across [ENCRYPT] (COUNT/KEY/PLAINTEXT/CIPHERTEXT)
    # and [DECRYPT] (COUNT/KEY/CIPHERTEXT/PLAINTEXT) sections, so we flush on
    # the boundaries between records (a new COUNT or a section header) rather
    # than on a specific terminating field.
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                flush()
                header = line[1:-1].strip().upper()
                if header == "ENCRYPT":
                    target = encrypt
                elif header == "DECRYPT":
                    target = decrypt
                continue
            if "=" in line:
                name, _, value = line.partition("=")
                key = name.strip().upper()
                if key == "COUNT":
                    flush()
                pending[key] = value.strip()

    flush()
    return encrypt, decrypt


class TestKAT(unittest.TestCase):
    def _run_file(self, filename: str) -> None:
        if not KAT_DIR.is_dir() or not any(KAT_DIR.iterdir()):
            self.skipTest(
                f"KAT vectors missing in {KAT_DIR}; see tests/test_kat.py "
                "module docstring for setup."
            )
        path = KAT_DIR / filename
        if not path.is_file():
            self.skipTest(
                f"{filename} missing in {KAT_DIR}; see tests/test_kat.py "
                "module docstring for setup."
            )
        encrypt_vectors, decrypt_vectors = _parse_rsp(path)
        self.assertGreater(
            len(encrypt_vectors) + len(decrypt_vectors), 0,
            f"{filename} parsed to zero vectors; file may be malformed.",
        )

        for v in encrypt_vectors:
            with self.subTest(file=filename, direction="ENCRYPT", count=v.count):
                cipher = AES128(v.key)
                self.assertEqual(cipher.encrypt_block(v.plaintext), v.ciphertext)

        for v in decrypt_vectors:
            with self.subTest(file=filename, direction="DECRYPT", count=v.count):
                cipher = AES128(v.key)
                self.assertEqual(cipher.decrypt_block(v.ciphertext), v.plaintext)

    def test_gfsbox(self):
        self._run_file("ECBGFSbox128.rsp")

    def test_keysbox(self):
        self._run_file("ECBKeySbox128.rsp")

    def test_varkey(self):
        self._run_file("ECBVarKey128.rsp")

    def test_vartxt(self):
        self._run_file("ECBVarTxt128.rsp")


if __name__ == "__main__":
    unittest.main()
