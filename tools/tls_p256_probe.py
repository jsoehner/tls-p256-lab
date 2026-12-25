#!/usr/bin/env python3
"""
TLS P-256 key-exchange probe.

Audits a live TLS endpoint for elliptic-curve weaknesses relevant to ECDH:

  1. Which curves the server actually accepts (P-256, P-384, P-521, X25519)
  2. Whether a P-256-only handshake succeeds (ECDHE-P256 negotiation)
  3. Whether weak/legacy curves are offered (e.g. secp160r1, SECP128R1)
  4. Certificate ECDSA curve + signature algorithm hygiene
  5. Whether the server supports TLS 1.3 with P-256 key shares

Usage:
    python3 tls_p256_probe.py <host> [port]
    python3 tls_p256_probe.py --insecure <host> [port]   # skip cert verification
"""

from __future__ import annotations

import argparse
import socket
import ssl
import sys

# Curves to probe, ordered strongest -> weakest.
PROBE_CURVES = [
    ("X25519", "X25519"),
    ("P-256", "prime256v1"),
    ("P-384", "secp384r1"),
    ("P-521", "secp521r1"),
    # Legacy/weak curves — server accepting ANY of these is a finding:
    ("SECP160R1 (weak)", "secp160r1"),
    ("SECP128R1 (weak)", "secp128r1"),
]

WEAK_CURVE_NAMES = {"secp160r1", "secp128r1", "secp160k1", "secp112r1"}


def probe_curve(host: str, port: int, curve_name: str, insecure: bool) -> dict | None:
    """Attempt a handshake pinned to a single curve; return result dict or None."""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_ecdh_curve(curve_name)
    except (ssl.SSLError, ValueError) as exc:
        return {"curve": curve_name, "error": f"curve not supported by client: {exc}"}

    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return {
                    "curve": curve_name,
                    "tls_version": ssock.version(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                }
    except ssl.SSLError as exc:
        return {"curve": curve_name, "error": f"handshake failed: {exc.reason}"}
    except (socket.error, OSError) as exc:
        return {"curve": curve_name, "error": f"connection error: {exc}"}


def describe_curve(key) -> str:
    from cryptography.hazmat.primitives.asymmetric import ec as cec

    if isinstance(key, cec.EllipticCurvePublicKey):
        name = getattr(key.curve, "name", None) or key.curve.__class__.__name__
        return f"EC {name} ({key.curve.key_size}-bit)"
    return f"{type(key).__name__} ({getattr(key, 'key_size', '?')}-bit)"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host")
    ap.add_argument("port", nargs="?", type=int, default=443)
    ap.add_argument("--insecure", action="store_true", help="skip certificate verification")
    args = ap.parse_args()

    host, port = args.host, args.port
    print(f"Probing {host}:{port} for P-256 / ECDH curve weaknesses\n")

    findings: list[str] = []
    accepted: list[dict] = []

    for label, curve in PROBE_CURVES:
        res = probe_curve(host, port, curve, args.insecure)
        if res is None:
            continue
        if "error" in res:
            print(f"  [-] {label:<18} {res['error']}")
        else:
            print(f"  [+] {label:<18} {res['tls_version']}  {res['cipher']}")
            accepted.append(res)
            if curve in WEAK_CURVE_NAMES:
                findings.append(f"WEAK CURVE ACCEPTED: server accepts {curve}")
            # Forward-secrecy check: TLS<=1.2 ciphers without ECDHE = static RSA kx
            ver = res.get("tls_version", "")
            cipher = res.get("cipher") or ""
            if ver in ("TLSv1", "TLSv1.1", "TLSv1.2") and "ECDHE" not in cipher:
                findings.append(
                    f"NO FORWARD SECRECY: static RSA key exchange negotiated "
                    f"({cipher}) when probing {label}"
                )

    # Certificate hygiene
    print("\nCertificate check:")
    ctx = ssl.create_default_context()
    if args.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(True)
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        print(f"  subject curve/key: {describe_curve(key)}")
        print(f"  signature algorithm: {cert.signature_algorithm_oid._name}")
        from cryptography.hazmat.primitives.asymmetric import ec as cec

        if isinstance(key, cec.EllipticCurvePublicKey) and key.curve.key_size < 256:
            findings.append(f"WEAK CERTIFICATE: EC key only {key.curve.key_size}-bit")
    except Exception as exc:
        print(f"  [!] could not inspect certificate: {exc}")

    print("\nFindings:")
    if not accepted:
        print("  [!] No ECDH handshake succeeded on any probed curve.")
    p256_ok = any(r["curve"] == "prime256v1" for r in accepted)
    print(f"  P-256 (prime256v1) key exchange: {'SUPPORTED' if p256_ok else 'NOT negotiated'}")
    if findings:
        for f in findings:
            print(f"  [!] {f}")
    else:
        print("  No weak-curve findings.")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())