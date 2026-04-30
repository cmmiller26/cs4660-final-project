"""4x4 State array used by the AES round transformations.

Implements the byte ordering described in FIPS 197 §3.4.
"""


class State:
    """The AES State as a 4x4 array of bytes with a column-major byte layout.

    Per FIPS 197 §3.4, input bytes fill the 4x4 grid column by column: the byte
    at flat offset ``r + 4 * c`` in `data` sits at row `r`, column `c`. Indexing
    via ``state[r, c]`` honors that mapping.
    """

    def __init__(self, data: bytearray):
        """Wrap a 16-byte mutable buffer already laid out in column-major order."""
        self.data = data

    @classmethod
    def from_bytes(cls, b: bytes) -> "State":
        """Build a State from a 16-byte input block (FIPS 197 §3.4)."""
        if len(b) != 16:
            raise ValueError(f"State must be 16 bytes, got {len(b)}")
        return cls(bytearray(b))

    def to_bytes(self) -> bytes:
        """Return the State as 16 raw bytes in column-major order (FIPS 197 §3.4)."""
        return bytes(self.data)

    def __getitem__(self, rc: tuple[int, int]) -> int:
        """Return the byte at row `r`, column `c` (FIPS 197 §3.4)."""
        r, c = rc
        return self.data[r + 4 * c]  # column-major: column c starts at offset 4*c

    def __setitem__(self, rc: tuple[int, int], value: int) -> None:
        """Set the byte at row `r`, column `c` (FIPS 197 §3.4)."""
        r, c = rc
        self.data[r + 4 * c] = value
