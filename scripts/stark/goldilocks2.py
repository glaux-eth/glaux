# SPDX-License-Identifier: MIT
"""Goldilocks arithmetic and codecs for the experimental non-ZK preimage proof.

Openings can reveal the witness. This does not prove SLH-DSA signatures.
Never use this proof alone for authorization.
"""

from __future__ import annotations

from dataclasses import dataclass

P = 0xFFFFFFFF00000001
N = 256
OFFSET = 7
G = 13797081185216407910
OMEGA = pow(G, 8, P)
ROWS = tuple(pow(OMEGA, i, P) for i in range(32))
DOMAIN = tuple(OFFSET * pow(G, i, P) % P for i in range(N))
INV_OFFSET = 2635249152773512046
INV_TWO = 9223372034707292161


def limb(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < P:
        raise ValueError("noncanonical Goldilocks limb")
    return value.to_bytes(8, "big")


def limbs(data: bytes) -> tuple[int, ...]:
    values = tuple(int.from_bytes(data[i : i + 8], "big") for i in range(0, len(data), 8))
    if len(data) % 8 or any(v >= P for v in values):
        raise ValueError("invalid Goldilocks encoding")
    return values


@dataclass(frozen=True, slots=True)
class K:
    """re + im*u, u² = 7. Arithmetic reduces, decoders reject overflow."""

    re: int = 0
    im: int = 0

    def __post_init__(self):
        object.__setattr__(self, "re", self.re % P)
        object.__setattr__(self, "im", self.im % P)

    def __add__(self, b: K | int) -> K:
        return K(self.re + b, self.im) if isinstance(b, int) else K(self.re + b.re, self.im + b.im)

    __radd__ = __add__

    def __neg__(self) -> K:
        return K(-self.re, -self.im)

    def __sub__(self, b: K | int) -> K:
        return self + (-b)

    def __rsub__(self, b: int) -> K:
        return -self + b

    def __mul__(self, b: K | int) -> K:
        if isinstance(b, int):
            return K(self.re * b, self.im * b)
        return K(self.re * b.re + 7 * self.im * b.im, self.im * b.re + self.re * b.im)

    __rmul__ = __mul__

    def __pow__(self, exponent: int) -> K:
        if exponent < 0:
            return self.inverse() ** -exponent
        result, base = K(1), self
        while exponent:
            if exponent & 1:
                result *= base
            exponent >>= 1
            base *= base
        return result

    def inverse(self) -> K:
        norm = (self.re**2 - 7 * self.im**2) % P
        if not norm:
            raise ZeroDivisionError
        return K(self.re, -self.im) * pow(norm, -1, P)

    def __truediv__(self, b: K) -> K:
        return self * b.inverse()

    def wire(self) -> bytes:
        return limb(self.re) + limb(self.im)

    def packed(self) -> int:
        return self.re | self.im << 64

    @classmethod
    def from_wire(cls, data: bytes) -> K:
        if len(data) != 16:
            raise ValueError("expected 16 bytes")
        return cls(*limbs(data))

    @classmethod
    def from_packed(cls, word: int) -> K:
        return cls.from_wire(limb(word & ((1 << 64) - 1)) + limb(word >> 64))


def encode(values) -> bytes:
    return b"".join(v.wire() for v in values)


def decode(data: bytes) -> tuple[K, ...]:
    return tuple(K.from_wire(data[i : i + 16]) for i in range(0, len(data), 16))


def horner(coefficients, x: K | int):
    value = coefficients[-1]
    for c in reversed(coefficients[:-1]):
        value = value * x + c
        if isinstance(value, int):
            value %= P
    return value


def ntt(values, root: int) -> list[K]:
    """Natural order radix-2 transform for base or extension coefficients."""
    n = len(values)
    if not n or n & (n - 1):
        raise ValueError("expected a power of two")
    if n == 1:
        return [K() + values[0]]
    even = ntt(values[::2], root * root % P)
    odd = ntt(values[1::2], root * root % P)
    odd = [v * pow(root, i, P) for i, v in enumerate(odd)]
    return [a + b * sign for sign in (1, -1) for a, b in zip(even, odd)]


def intt(values, root: int) -> list[K]:
    scale = pow(len(values), -1, P)
    return [v * scale for v in ntt(values, pow(root, -1, P))]


def coset_eval(coefficients) -> list[K]:
    if len(coefficients) > N:
        raise ValueError("polynomial exceeds domain")
    scaled = [c * pow(OFFSET, i, P) for i, c in enumerate(coefficients)]
    return ntt(scaled + [0] * (N - len(scaled)), G)


def coset_interpolate(values) -> list[K]:
    if len(values) != N:
        raise ValueError("wrong domain length")
    return [v * pow(INV_OFFSET, i, P) for i, v in enumerate(intt(values, G))]
