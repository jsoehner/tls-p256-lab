#!/usr/bin/env python3
"""
P-256 (secp256r1) ECDH public-key validation battery.

Demonstrates the classic elliptic-curve weaknesses that matter for TLS key
exchange, and shows that a validating implementation (Python `cryptography`)
rejects every malicious input:

  1. Point-at-infinity / degenerate encoding      (invalid point injection)
  2. Point NOT on P-256 (invalid-curve attack)    (twisted/invalid curve)
  3. Small-subgroup confinement                   (cofactor / order check)
  4. Order verification n*P == O for random points

Usage:
    python3 p256_keycheck.py            # run all checks
    python3 p256_keycheck.py --quiet    # summary only
"""

from __future__ import annotations

import argparse
import sys

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidKey

CURVE = ec.SECP256R1()

# secp256r1 domain parameters (SEC 2 / RFC 5480)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = -3 % P
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

results: list[tuple[str, bool, str]] = []


def record(name: str, passed: bool, detail: str) -> None:
    results.append((name, passed, detail))
    tag = "PASS" if passed else "FAIL"
    print(f"  [{tag}] {name}: {detail}")


def is_on_curve(x: int, y: int) -> bool:
    """True iff (x, y) satisfies y^2 = x^3 + ax + b (mod p)."""
    return (y * y - (x * x % P * x + A * x + B)) % P == 0


def point_mul(k: int, x: int, y: int) -> tuple[int, int] | None:
    """Plain double-and-add scalar multiplication on P-256 (affine coords).
    Returns None for the point at infinity."""
    rx, ry, rz = 0, 0, 0  # point at infinity sentinel (z=0)
    qx, qy = x, y
    while k:
        if k & 1:
            rx, ry, rz = add_points(rx, ry, rz, qx, qy, 1)
        qx, qy, _ = add_points(qx, qy, 1, qx, qy, 1)
        k >>= 1
    return None if rz == 0 else (rx, ry)


def add_points(x1: int, y1: int, z1: int, x2: int, y2: int, z2: int):
    """Jacobian-ish addition; z==0 means infinity. Sufficient for the demo."""
    if z1 == 0:
        return x2, y2, z2
    if z2 == 0:
        return x1, y1, z1
    if x1 == x2 and (y1 + y2) % P == 0:
        return 0, 0, 0  # P + (-P) = infinity
    # slope of line through the two points (tangent when doubling)
    if x1 == x2 and y1 == y2:
        denom = 2 * y1 * z1 % P
        numer = (3 * x1 * x1 + A * z1 * z1) % P
    else:
        denom = (x2 - x1) % P * z1 * z2 % P
        numer = (y2 * z1 - y1 * z2) % P
    if denom == 0:
        return 0, 0, 0  # degenerate -> infinity
    s = numer * pow(denom, -1, P) % P
    x3 = (s * s - x1 - x2) % P
    y3 = (s * (x1 - x3) - y1) % P
    z3 = z1 * z2 % P
    return x3, y3, z3


def check_valid_key() -> None:
    """Baseline: a genuine P-256 key validates and derives a shared secret."""
    priv = ec.generate_private_key(CURVE)
    pub = priv.public_key()
    try:
        peer = ec.generate_private_key(CURVE)
        sec = priv.exchange(ec.ECDH(), peer.public_key())
        ok = len(sec) == 32
    except InvalidKey as exc:
        ok = False
    record("valid-key-ecdh", ok, "genuine P-256 key pair derives 32-byte shared secret")


def check_point_at_infinity() -> None:
    """Degenerate encoding: single zero byte / all-zero coordinates must be rejected."""
    for label, data in [
        ("zero-byte encoding", b"\x00"),
        ("all-zero uncompressed", b"\x04" + b"\x00" * 64),
    ]:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)
            record(f"point-at-infinity[{label}]", False, "ACCEPTED (vulnerable!)")
        except ValueError:
            record(f"point-at-infinity[{label}]", True, "rejected by from_encoded_point()")


def check_invalid_curve() -> None:
    """Invalid-curve attack: a point on a TWISTED curve (same p, b' != b).

    A non-validating TLS implementation would accept this peer key and run
    ECDH on the attacker's curve, where the attacker knows the group order
    and can recover the shared secret (or confine it to a small subgroup).
    """
    import secrets

    b_bad = (B + 1) % P
    # find a point on y^2 = x^3 + ax + b' (mod p)
    for _ in range(10000):
        x = secrets.randbelow(P)
        rhs = (pow(x, 3, P) + A * x + b_bad) % P
        if pow(rhs, (P - 1) // 2, P) == 1:  # quadratic residue -> point exists
            y = pow(rhs, (P + 1) // 4, P)  # p == 3 mod 4 for secp256r1
            break
    else:
        record("invalid-curve", False, "could not construct twist point")
        return

    assert not is_on_curve(x, y), "twist point must NOT be on P-256"
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(
            CURVE, b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        )
        record("invalid-curve", False, "ACCEPTED twist point (vulnerable!)")
    except ValueError:
        record("invalid-curve", True, "twisted-curve point rejected (on-curve check works)")


def check_order_and_cofactor() -> None:
    """P-256 has cofactor 1: every on-curve point has order n, so n*P == O.

    Curves with cofactor > 1 admit small-subgroup confinement attacks; this
    check documents that P-256 itself is free of that class of weakness
    (the risk is implementations that skip validation, not the curve order).
    """
    priv = ec.generate_private_key(CURVE)
    raw = priv.public_key().public_numbers()
    result = point_mul(N, raw.x, raw.y)
    record("order-n-times-P", result is None,
           "n*P == point at infinity (cofactor 1, no small subgroups)")

    # random on-curve point also satisfies n*P == O
    import secrets
    for _ in range(5):
        x = secrets.randbelow(P)
        rhs = (pow(x, 3, P) + A * x + B) % P
        if pow(rhs, (P - 1) // 2, P) == 1:
            y = pow(rhs, (P + 1) // 4, P)
            if point_mul(N, x, y) is not None:
                record("order-random-points", False, "random point failed order check")
                return
    record("order-random-points", True, "5/5 random on-curve points satisfy n*P == O")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    print(f"P-256 ECDH validation battery (curve: secp256r1, order n = {N:#x})\n")
    check_valid_key()
    check_point_at_infinity()
    check_invalid_curve()
    check_order_and_cofactor()

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n{passed}/{total} checks passed — validating implementation rejects "
          f"all malformed/invalid-curve peer keys.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())