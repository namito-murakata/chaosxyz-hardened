"""Shamir Secret Sharing for threshold key reconstruction.

Implements (k, n) threshold scheme over GF(2^8).
"""

import os
import random


# GF(2^8) arithmetic with irreducible polynomial 0x11B
def _gf_mul(a: int, b: int) -> int:
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return result


def _gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8) via extended Euclid."""
    if a == 0:
        return 0
    # Brute force for simplicity (256 elements)
    for b in range(1, 256):
        if _gf_mul(a, b) == 1:
            return b
    raise ValueError("No inverse found")


def _gf_div(a: int, b: int) -> int:
    return _gf_mul(a, _gf_inv(b))


def _lagrange_interpolate(shares: list, x: int) -> int:
    """Lagrange interpolation at point x given (xi, yi) shares."""
    result = 0
    for i, (xi, yi) in enumerate(shares):
        # Compute Lagrange basis polynomial Li(x)
        num = 1
        den = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = _gf_mul(num, x ^ xj)
                den = _gf_mul(den, xi ^ xj)
        li = _gf_mul(num, _gf_inv(den))
        result ^= _gf_mul(yi, li)
    return result


def split(secret: bytes, threshold: int, total: int) -> list:
    """Split a secret into `total` shares requiring `threshold` to reconstruct.

    Returns list of (x, y) share tuples as bytes.
    Each share is (x_byte + y_bytes).
    """
    if threshold > total:
        raise ValueError("threshold cannot exceed total")
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if total > 255:
        raise ValueError("total cannot exceed 255")

    secret_len = len(secret)

    # Generate random coefficients ONCE per byte position
    # coeffs[byte_idx] = [secret_byte, a1, a2, ..., a_{k-1}]
    all_coeffs = []
    for byte_idx in range(secret_len):
        byte = secret[byte_idx]
        coeffs = [byte] + [random.randrange(1, 256) for _ in range(threshold - 1)]
        all_coeffs.append(coeffs)

    # Evaluate polynomial at each x
    shares = []
    for x in range(1, total + 1):
        share_bytes = bytearray()
        for byte_idx in range(secret_len):
            coeffs = all_coeffs[byte_idx]
            val = 0
            for i in range(threshold - 1, -1, -1):
                val = _gf_mul(val, x) ^ coeffs[i]
            share_bytes.append(val)
        share = bytes([x]) + bytes(share_bytes)
        shares.append(share)

    return shares


def reconstruct(shares: list, threshold: int) -> bytes:
    """Reconstruct secret from at least `threshold` shares."""
    if len(shares) < threshold:
        raise ValueError(f"Need at least {threshold} shares, got {len(shares)}")

    # Use first `threshold` shares
    selected = shares[:threshold]

    # Parse x coordinates and y values
    xs = [s[0] for s in selected]
    # Reconstruct each byte
    secret_len = len(selected[0]) - 1
    result = bytearray(secret_len)

    for byte_idx in range(secret_len):
        points = []
        for share in selected:
            x = share[0]
            y = share[1 + byte_idx]
            points.append((x, y))
        result[byte_idx] = _lagrange_interpolate(points, 0)

    return bytes(result)
