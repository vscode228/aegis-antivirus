"""Small, dependency-free Ed25519 implementation (RFC 8032).

Only used to verify signed signature packs.  Signing helpers are included for
the maintainer tool in ``tools/sign_pack.py``; the private key never ships with
the application.
"""

from __future__ import annotations

import hashlib

q = 2**255 - 19
l = 2**252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, q - 2, q)) % q
_I = pow(2, (q - 1) // 4, q)

Point = tuple[int, int, int, int]


def _recover_x(y: int, sign: int) -> int | None:
    if y >= q:
        return None
    x2 = (y * y - 1) * pow(_d * y * y + 1, q - 2, q) % q
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (q + 3) // 8, q)
    if (x * x - x2) % q != 0:
        x = x * _I % q
    if (x * x - x2) % q != 0:
        return None
    if (x & 1) != sign:
        x = q - x
    return x


def _base_point() -> Point:
    y = 4 * pow(5, q - 2, q) % q
    x = _recover_x(y, 0)
    if x is None:
        raise ValueError("bad curve parameters")
    return (x, y, 1, x * y % q)


_B = _base_point()


def _add(p: Point, r: Point) -> Point:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = r
    a = (y1 - x1) * (y2 - x2) % q
    b = (y1 + x1) * (y2 + x2) % q
    c = t1 * 2 * _d * t2 % q
    d = z1 * 2 * z2 % q
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (e * f % q, g * h % q, f * g % q, e * h % q)


def _double(p: Point) -> Point:
    x1, y1, z1, _t1 = p
    a = x1 * x1 % q
    b = y1 * y1 % q
    c = 2 * z1 * z1 % q
    d = -a
    e = (x1 + y1) * (x1 + y1) - a - b
    g = d + b
    f = g - c
    h = d - b
    return (e * f % q, g * h % q, f * g % q, e * h % q)


def _mul(point: Point, scalar: int) -> Point:
    result: Point = (0, 1, 1, 0)
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def _encode(point: Point) -> bytes:
    x, y, z, _t = point
    zinv = pow(z, q - 2, q)
    x = x * zinv % q
    y = y * zinv % q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(data: bytes) -> Point | None:
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % q)


def public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _encode(_mul(_B, scalar))


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    public = _encode(_mul(_B, scalar))
    nonce = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % l
    r = _encode(_mul(_B, nonce))
    challenge = int.from_bytes(
        hashlib.sha512(r + public + message).digest(), "little"
    ) % l
    s = (nonce + challenge * scalar) % l
    return r + s.to_bytes(32, "little")


def verify(public: bytes, signature: bytes, message: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    point = _decode(public)
    if point is None:
        return False
    r_bytes = signature[:32]
    r_point = _decode(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= l:
        return False
    challenge = int.from_bytes(
        hashlib.sha512(r_bytes + public + message).digest(), "little"
    ) % l
    left = _mul(_B, s)
    right = _add(r_point, _mul(point, challenge))
    return _encode(left) == _encode(right)
