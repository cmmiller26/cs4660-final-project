"""Single-block AES-128 encrypt/decrypt CLI for the course demo.

Two subcommands, each requiring a 32-hex-character ``--key`` and ``--input``.
Output is the resulting block as lowercase hex on stdout, with no extra text.

Example (FIPS 197 Appendix B / C.1)::

    $ python cli.py encrypt \\
          --key 000102030405060708090a0b0c0d0e0f \\
          --input 00112233445566778899aabbccddeeff
    69c4e0d86a7b0430d8cdb78070b4c55a

    $ python cli.py decrypt \\
          --key 000102030405060708090a0b0c0d0e0f \\
          --input 69c4e0d86a7b0430d8cdb78070b4c55a
    00112233445566778899aabbccddeeff
"""

import argparse
import sys

from aes128 import AES128


def _parse_hex16(label: str, value: str) -> bytes:
    """Validate that ``value`` is exactly 32 hex chars and return 16 bytes.

    Raises ``ValueError`` with a label-aware message on any malformed input.
    """
    if len(value) != 32:
        raise ValueError(
            f"{label} must be exactly 32 hex characters (16 bytes); got {len(value)}"
        )
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex: {exc}") from None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="AES-128 single-block encrypt/decrypt demo.",
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="{encrypt,decrypt}")

    enc = sub.add_parser(
        "encrypt",
        description="Encrypt one 16-byte block under a 16-byte key.",
        help="Encrypt one 16-byte block.",
    )
    enc.add_argument("--key", required=True, metavar="HEX",
                     help="16-byte key as 32 hex characters.")
    enc.add_argument("--input", required=True, metavar="HEX",
                     help="16-byte plaintext block as 32 hex characters.")

    dec = sub.add_parser(
        "decrypt",
        description="Decrypt one 16-byte block under a 16-byte key.",
        help="Decrypt one 16-byte block.",
    )
    dec.add_argument("--key", required=True, metavar="HEX",
                     help="16-byte key as 32 hex characters.")
    dec.add_argument("--input", required=True, metavar="HEX",
                     help="16-byte ciphertext block as 32 hex characters.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        key = _parse_hex16("--key", args.key)
        block = _parse_hex16("--input", args.input)
        cipher = AES128(key)
        if args.command == "encrypt":
            result = cipher.encrypt_block(block)
        else:
            result = cipher.decrypt_block(block)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(result.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
