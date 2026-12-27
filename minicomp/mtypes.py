"""
mtypes.py - Facts about Torjane's types, shared by every phase.

Types are kept as plain strings so they are easy to print and compare:

    "int"      signed 64-bit integer.  Overflow is an ERROR (checked).
    "u8"       unsigned  8-bit integer.  Arithmetic WRAPS around (mod 2**8).
    "u32"      unsigned 32-bit integer.  Arithmetic WRAPS around (mod 2**32).
    "u64"      unsigned 64-bit integer.  Arithmetic WRAPS around (mod 2**64).
    "bool", "string", "void"
    "[u32;8]"  a fixed-size array of 8 u32 values (no spaces inside).

Why two kinds of integer?
  * 'int' is for ordinary counting.  Silent overflow there is a classic bug
    (CWE-190), so the compiler stops the program instead.
  * u8/u32/u64 are for bit-level work such as hash functions and ciphers,
    which *depend* on wrap-around (SHA-256 adds modulo 2**32).  This mirrors
    Rust (checked by default, wrapping on request) and C's unsigned types.
"""

import re
from typing import Optional, Tuple

INT_MIN, INT_MAX = -(2 ** 63), 2 ** 63 - 1

# Bit width of each unsigned type.
UNSIGNED_BITS = {"u8": 8, "u32": 32, "u64": 64}
# 'big' (Torjane 2): a signed integer of any size up to BIG_BITS bits, for
# RSA / Diffie-Hellman labs.  The VM only: the C backend refuses it (for now).
BIG_BITS = 4096
BIG_LIMIT = 2 ** BIG_BITS               # |value| must stay below this
INTEGER_TYPES = {"int", "u8", "u32", "u64", "big"}
SCALAR_TYPES = INTEGER_TYPES | {"bool"}          # allowed as array elements
CASTABLE_FROM = INTEGER_TYPES | {"bool"}         # what 'as' accepts as input

# Limit on array length: keeps memory use predictable in the VM and keeps
# arrays small enough to live on the C stack in the native backend.
MAX_ARRAY_LEN = 65_536

# Numeric codes used in the binary .mbc format and in typed VM instructions.
TYPE_CODES = {"void": 0, "int": 1, "bool": 2, "string": 3, "u8": 4, "u32": 5, "u64": 6,
              "big": 7}
TYPE_NAMES = {v: k for k, v in TYPE_CODES.items()}


def is_integer(t: Optional[str]) -> bool:
    return t in INTEGER_TYPES


def is_unsigned(t: Optional[str]) -> bool:
    return t in UNSIGNED_BITS


def bits(t: str) -> int:
    """Width in bits of an integer type ('int' is 64, 'big' up to 4096)."""
    if t == "big":
        return BIG_BITS
    return UNSIGNED_BITS.get(t, 64)


def mask(t: str) -> int:
    """All-ones value of an unsigned type, e.g. 0xFF for u8."""
    return (1 << UNSIGNED_BITS[t]) - 1


def value_range(t: str) -> Tuple[int, int]:
    """Smallest and largest value an integer type can hold."""
    if t == "int":
        return INT_MIN, INT_MAX
    if t == "big":
        return -(BIG_LIMIT - 1), BIG_LIMIT - 1
    q = mod_modulus(t)
    if q is not None:
        return 0, q - 1
    return 0, mask(t)


def fits(value: int, t: str) -> bool:
    lo, hi = value_range(t)
    return lo <= value <= hi


def wrap(value: int, t: str) -> int:
    """Convert any Python int into type `t` the way C/Rust 'as' does.

    Unsigned: keep the low bits.  int: keep the low 64 bits and read them as
    a two's-complement signed number (so 2**64-1 becomes -1).
    """
    if t == "int":
        value &= (1 << 64) - 1
        return value - (1 << 64) if value > INT_MAX else value
    if t == "big":
        return value                         # range is checked where values are made
    q = mod_modulus(t)
    if q is not None:
        return value % q                     # 'mod q' values are always in 0..q-1
    return value & mask(t)


# ------------------------------------------------------------------ arrays
def array_type(elem: str, length: int) -> str:
    return f"[{elem};{length}]"


def array_info(t: Optional[str]) -> Optional[Tuple[str, int]]:
    """'[u32;8]' -> ('u32', 8).  Anything else -> None."""
    if not t or not t.startswith("[") or not t.endswith("]") or ";" not in t:
        return None
    elem, _, length = t[1:-1].partition(";")
    return elem, int(length)


def is_array(t: Optional[str]) -> bool:
    return array_info(t) is not None


def pretty(t: Optional[str]) -> str:
    """How a type is shown to people: '[u32;8]' -> '[u32; 8]', 'mod3329' -> 'mod 3329'."""
    info = array_info(t)
    if info:
        return f"[{pretty(info[0])}; {info[1]}]"
    q = mod_modulus(t)
    return f"mod {q}" if q is not None else str(t)


# ------------------------------------------------------------------ mod q
# Torjane 2 'mod q' types: "mod3329" holds a value in 0..3328, and + - *
# reduce modulo 3329 automatically (as in ML-KEM / Kyber, q = 3329).
# They exist only up to the type checker: modlower.py rewrites them into
# 'int' arithmetic with explicit, constant-time reductions, so the VM, the
# bytecode format, the C backend and the prover need nothing new.
MOD_MIN, MOD_MAX = 2, 2 ** 31 - 1     # q*q must fit in a 64-bit int
_MOD_RE = re.compile(r"mod(\d+)")


def mod_type(q: int) -> str:
    return f"mod{q}"


def mod_modulus(t: Optional[str]) -> Optional[int]:
    """'mod3329' -> 3329, anything else -> None."""
    m = _MOD_RE.fullmatch(t or "")
    return int(m.group(1)) if m else None


def is_mod(t: Optional[str]) -> bool:
    return mod_modulus(t) is not None


def is_prime(n: int) -> bool:
    """Deterministic Miller-Rabin for n < 3.3e24 (enough for any modulus here)."""
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True
