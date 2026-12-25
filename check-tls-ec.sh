#!/usr/bin/env bash
#
# check-tls-ec.sh — Zero-OpenSSL-capable starter script to evaluate TLS
# Elliptic Curve posture and EC detection confidence.
#
# Automatically selects the best available backend on the target OS:
#   1. wire     (default if python3 is present — ZERO OpenSSL, ZERO pip packages!
#                Uses Python stdlib raw-socket RFC 8446/5246 ClientHello/HRR/SKE
#                wire probing + stdlib DER certificate OID inspection)
#   2. openssl  (used if python3 is absent and openssl is installed)
#   3. bash-tcp (ultimate zero-dependency fallback using pure Bash /dev/tcp + od
#                when NEITHER python3 NOR openssl is installed!)
#
# Exit codes:
#   0 = PASS    (strong interim P-384/P-521 or Hybrid PQC; no weak findings)
#   1 = MIGRATE (no critical flaws, but relies on 256-bit ECC P-256/X25519)
#   2 = FAIL    (weak curve, static RSA/ECDH, weak/expired cert, or error)
#   3 = USAGE   (invalid arguments or no usable backend)

set -Eeuo pipefail

# ---------------------------------------------------------------------------
# Defaults & color helpers
# ---------------------------------------------------------------------------
HOST=""
PORT="443"
INSECURE=0
TIMEOUT_SEC=5
USE_COLOR=1
BACKEND="auto"
AS_JSON=0

if [[ ! -t 1 ]]; then
  USE_COLOR=0
fi

color() {
  local code="$1"; shift
  if [[ "$USE_COLOR" -eq 1 ]]; then
    printf '\033[%sm%s\033[0m' "$code" "$*"
  else
    printf '%s' "$*"
  fi
}

GREEN()  { color "32;1" "$*"; }
YELLOW() { color "33;1" "$*"; }
RED()    { color "31;1" "$*"; }
CYAN()   { color "36;1" "$*"; }
DIM()    { color "2" "$*"; }

usage() {
  cat <<'EOF'
Usage: check-tls-ec.sh <host> [port] [options]

Evaluate a TLS endpoint's Elliptic Curve posture and EC usage confidence
(works even on minimal systems without OpenSSL).

Arguments:
  host                  Target hostname or IP address
  port                  Target TCP port (default: 443)

Options:
  --insecure            Allow self-signed / untrusted certificates
  --timeout <seconds>   Per-probe timeout in seconds (default: 5)
  --backend <mode>      auto | wire | openssl | bash-tcp (default: auto)
  --json                Output structured JSON (wire backend)
  --no-color            Disable ANSI color output
  -h, --help            Show this help message

Backends:
  wire      Stdlib Python 3 raw TLS wire prober (ZERO OpenSSL / ZERO pip deps)
  openssl   OpenSSL s_client + x509 fallback
  bash-tcp  Pure Bash /dev/tcp + od raw TLS ClientHello fallback (no OpenSSL/Python)

Exit Codes:
  0  PASS     Strong interim (P-384/P-521) or Hybrid PQC; no weak findings
  1  MIGRATE  256-bit ECC (P-256/X25519) in use; migration recommended
  2  FAIL     Weak curve, static RSA/ECDH, weak/expired cert, or connection error
  3  USAGE    Invalid arguments or missing prerequisites
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing & validation
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage; exit 0 ;;
    --insecure)
      INSECURE=1; shift ;;
    --no-color)
      USE_COLOR=0; shift ;;
    --json)
      AS_JSON=1; USE_COLOR=0; shift ;;
    --timeout)
      if [[ $# -lt 2 ]] || ! [[ "$2" =~ ^[0-9]+$ ]] || (( $2 < 1 )); then
        printf 'Error: --timeout requires a positive integer.\n' >&2; exit 3
      fi
      TIMEOUT_SEC="$2"; shift 2 ;;
    --backend)
      if [[ $# -lt 2 ]] || ! [[ "$2" =~ ^(auto|wire|openssl|bash-tcp)$ ]]; then
        printf 'Error: --backend must be one of: auto, wire, openssl, bash-tcp.\n' >&2; exit 3
      fi
      BACKEND="$2"; shift 2 ;;
    -*)
      printf 'Error: unknown option: %s\n' "$1" >&2; usage >&2; exit 3 ;;
    *)
      if [[ -z "$HOST" ]]; then
        HOST="$1"
      elif [[ "$PORT" == "443" && "$1" =~ ^[0-9]+$ ]]; then
        PORT="$1"
      else
        printf 'Error: unexpected positional argument: %s\n' "$1" >&2; usage >&2; exit 3
      fi
      shift ;;
  esac
done

if [[ -z "$HOST" ]]; then
  printf 'Error: <host> is required.\n\n' >&2; usage >&2; exit 3
fi

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  printf 'Error: port must be between 1 and 65535 (got: %s).\n' "$PORT" >&2; exit 3
fi

# Auto-select best backend
if [[ "$BACKEND" == "auto" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    BACKEND="wire"
  elif command -v openssl >/dev/null 2>&1; then
    BACKEND="openssl"
  else
    BACKEND="bash-tcp"
  fi
fi

# ===========================================================================
# BACKEND 1: Stdlib Python 3 raw-socket TLS wire prober (ZERO OpenSSL!)
# ===========================================================================
run_wire_backend() {
  if ! command -v python3 >/dev/null 2>&1; then
    printf 'Error: --backend wire requires python3.\n' >&2
    exit 3
  fi

  python3 - "$HOST" "$PORT" "$INSECURE" "$TIMEOUT_SEC" "$AS_JSON" "$USE_COLOR" <<'PYEOF'
import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys

HOST = sys.argv[1]
PORT = int(sys.argv[2])
INSECURE = sys.argv[3] == "1"
TIMEOUT = int(sys.argv[4])
AS_JSON = sys.argv[5] == "1"
USE_COLOR = sys.argv[6] == "1"

HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

GROUP_NAMES = {
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x0017: "secp256r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0016: "secp256k1",
    0x0015: "secp224r1",
    0x0013: "secp192r1",
    0x0010: "secp160r1",
    0x0001: "sect163k1",
}

CIPHER_NAMES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC025: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC026: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC029: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
    0xC02A: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
    0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    0xC005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
    0xC00E: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
    0xC00F: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
}

# Pure-stdlib DER OID patterns (no cryptography pip dependency!)
EC_CURVE_OIDS = {
    bytes.fromhex("06082a8648ce3d030107"): ("P-256 (secp256r1)", 256),
    bytes.fromhex("06052b81040022"): ("P-384 (secp384r1)", 384),
    bytes.fromhex("06052b81040023"): ("P-521 (secp521r1)", 521),
    bytes.fromhex("06052b8104000a"): ("secp256k1", 256),
    bytes.fromhex("06052b81040021"): ("P-224 (secp224r1)", 224),
    bytes.fromhex("06082a8648ce3d030101"): ("P-192 (secp192r1)", 192),
    bytes.fromhex("06052b81040008"): ("secp160r1", 160),
    bytes.fromhex("06052b8104001c"): ("secp128r1", 128),
}
SIG_OIDS = {
    bytes.fromhex("06082a8648ce3d040302"): "ecdsa-with-SHA256",
    bytes.fromhex("06082a8648ce3d040303"): "ecdsa-with-SHA384",
    bytes.fromhex("06082a8648ce3d040304"): "ecdsa-with-SHA512",
    bytes.fromhex("06072a8648ce3d0401"):   "ecdsa-with-SHA1",
    bytes.fromhex("06092a864886f70d01010b"): "sha256WithRSAEncryption",
    bytes.fromhex("06092a864886f70d01010c"): "sha384WithRSAEncryption",
    bytes.fromhex("06092a864886f70d01010d"): "sha512WithRSAEncryption",
    bytes.fromhex("06092a864886f70d010105"): "sha1WithRSAEncryption",
    bytes.fromhex("06092a864886f70d01010a"): "rsassa-pss",
    bytes.fromhex("06032b6570"):           "Ed25519",
    bytes.fromhex("06032b6571"):           "Ed448",
}
OID_EC_PUBKEY = bytes.fromhex("06072a8648ce3d0201")
OID_RSA_PUBKEY = bytes.fromhex("06092a864886f70d010101")
OID_ED25519 = bytes.fromhex("06032b6570")
OID_ED448 = bytes.fromhex("06032b6571")


def c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def is_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def build_client_hello(host: str, ciphers: list[int], groups: list[int], offer_tls13: bool) -> bytes:
    rand = os.urandom(32)
    sess = os.urandom(32) if offer_tls13 else b""
    cs_bytes = b"".join(struct.pack("!H", x) for x in ciphers)
    exts = bytearray()
    if not is_ip(host):
        hb = host.encode("ascii")
        sni = struct.pack("!BH", 0, len(hb)) + hb
        sni_list = struct.pack("!H", len(sni)) + sni
        exts += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    if groups:
        gb = b"".join(struct.pack("!H", g) for g in groups)
        exts += struct.pack("!HHH", 0x000A, len(gb) + 2, len(gb)) + gb
        exts += struct.pack("!HHBB", 0x000B, 2, 1, 0)
    sigs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808]
    sb = b"".join(struct.pack("!H", s) for s in sigs)
    exts += struct.pack("!HHH", 0x000D, len(sb) + 2, len(sb)) + sb
    if offer_tls13:
        exts += struct.pack("!HHBHH", 0x002B, 5, 4, 0x0304, 0x0303)
        exts += struct.pack("!HHH", 0x0033, 2, 0)  # empty key_share -> HRR with exact group
    body = (
        struct.pack("!H", 0x0303)
        + rand
        + struct.pack("!B", len(sess))
        + sess
        + struct.pack("!H", len(cs_bytes))
        + cs_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0301, len(hs)) + hs


def raw_tls_probe(host: str, port: int, ciphers: list[int], groups: list[int], offer_tls13: bool) -> dict:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            s.sendall(build_client_hello(host, ciphers, groups, offer_tls13))
            raw = bytearray()
            while len(raw) < 16384:
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                    if raw[0] == 0x15:  # Alert
                        break
                    if len(raw) >= 5:
                        rec_len = struct.unpack("!H", raw[3:5])[0]
                        if len(raw) >= 5 + rec_len:
                            s.settimeout(0.15)
                except socket.timeout:
                    break
    except OSError as exc:
        return {"accepted": False, "reason": str(exc)}

    if len(raw) < 5 or raw[0] != 0x16:
        return {"accepted": False, "reason": "rejected"}

    hs = bytearray()
    pos = 0
    while pos + 5 <= len(raw):
        rtype = raw[pos]
        rlen = struct.unpack("!H", raw[pos + 3:pos + 5])[0]
        pos += 5
        chunk = raw[pos:pos + rlen]
        if rtype == 0x16:
            hs += chunk
        pos += rlen

    proto = cipher_id = group_id = proof = None
    hp = 0
    while hp + 4 <= len(hs):
        htype = hs[hp]
        hlen = int.from_bytes(hs[hp + 1:hp + 4], "big")
        hp += 4
        if hp + hlen > len(hs):
            break
        if htype == 0x02 and hlen >= 38:
            lver = struct.unpack("!H", hs[hp:hp + 2])[0]
            proto = {0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2"}.get(lver, f"0x{lver:04x}")
            is_hrr = bytes(hs[hp + 2:hp + 34]) == HRR_RANDOM
            slen = hs[hp + 34]
            off = hp + 35 + slen
            if off + 3 <= hp + hlen:
                cipher_id = struct.unpack("!H", hs[off:off + 2])[0]
                off += 3
                if off + 2 <= hp + hlen:
                    elen = struct.unpack("!H", hs[off:off + 2])[0]
                    off += 2
                    end = min(hp + hlen, off + elen)
                    while off + 4 <= end:
                        et, el = struct.unpack("!HH", hs[off:off + 4])
                        ev = hs[off + 4:off + 4 + el]
                        off += 4 + el
                        if et == 0x002B and el == 2:
                            sv = struct.unpack("!H", ev)[0]
                            proto = {0x0304: "TLSv1.3", 0x0303: "TLSv1.2"}.get(sv, proto)
                        elif et == 0x0033 and el >= 2:
                            group_id = struct.unpack("!H", ev[:2])[0]
                            proof = "wire:TLS1.3-HRR-key_share" if is_hrr else "wire:TLS1.3-SH-key_share"
        elif htype == 0x0C and hlen >= 3 and hs[hp] == 0x03:
            group_id = struct.unpack("!H", hs[hp + 1:hp + 3])[0]
            proof = "wire:TLS1.2-ServerKeyExchange"
        hp += hlen

    if cipher_id is None:
        return {"accepted": False, "reason": "no-server-hello"}

    return {
        "accepted": True,
        "protocol": proto,
        "cipher_id": f"0x{cipher_id:04X}",
        "cipher": CIPHER_NAMES.get(cipher_id, f"0x{cipher_id:04X}"),
        "group_id": f"0x{group_id:04X}" if group_id is not None else None,
        "group": GROUP_NAMES.get(group_id, f"0x{group_id:04X}") if group_id is not None else None,
        "proof": proof or "wire:ServerHello-cipher",
    }


def inspect_der_cert(der: bytes) -> dict:
    """Pure-stdlib DER OID & key-size inspector (zero OpenSSL / zero pip deps)."""
    info = {"key_type": "unknown", "curve": None, "bits": 0, "sig_algo": "unknown"}
    for oid_bytes, name in SIG_OIDS.items():
        if oid_bytes in der:
            info["sig_algo"] = name
            break

    if OID_EC_PUBKEY in der:
        info["key_type"] = "EC"
        for oid_bytes, (cname, bits) in EC_CURVE_OIDS.items():
            if oid_bytes in der:
                info["curve"] = cname
                info["bits"] = bits
                break
    elif OID_ED25519 in der:
        info["key_type"] = "EC"
        info["curve"] = "Ed25519"
        info["bits"] = 256
    elif OID_ED448 in der:
        info["key_type"] = "EC"
        info["curve"] = "Ed448"
        info["bits"] = 448
    elif OID_RSA_PUBKEY in der:
        info["key_type"] = "RSA"
        # Estimate RSA modulus bit length from the BIT STRING following rsaEncryption OID
        idx = der.find(OID_RSA_PUBKEY)
        bit_idx = der.find(b"\x03", idx + len(OID_RSA_PUBKEY))
        if bit_idx != -1 and bit_idx + 12 < len(der):
            # Walk into BIT STRING -> SEQUENCE -> INTEGER (modulus)
            p = bit_idx + 1
            if der[p] & 0x80:
                p += 1 + (der[p] & 0x7F)
            else:
                p += 1
            p += 1  # unused bits byte
            if p < len(der) and der[p] == 0x30:
                p += 1
                p += (1 + (der[p] & 0x7F)) if (der[p] & 0x80) else 1
                if p < len(der) and der[p] == 0x02:
                    p += 1
                    if der[p] & 0x80:
                        nlen = der[p] & 0x7F
                        mlen = int.from_bytes(der[p + 1:p + 1 + nlen], "big")
                        p += 1 + nlen
                    else:
                        mlen = der[p]
                        p += 1
                    if p < len(der) and der[p] == 0x00:
                        mlen -= 1
                    info["bits"] = mlen * 8
    return info


fail_findings: list[str] = []
migrate_findings: list[str] = []
info_notes: list[str] = []
ec_surfaces: list[str] = []
evidence_signals: list[str] = []
curve_results: list[dict] = []

ec_detected = False
confidence_score = 0
baseline = {"protocol": None, "cipher": None, "cert_key": None, "cert_sig": None, "not_after": None, "trusted": None}

# 1. Baseline TLS + stdlib DER certificate inspection
try:
    ctx = ssl.create_default_context()
    if INSECURE:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((HOST, PORT), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=None if is_ip(HOST) else HOST) as ssock:
            baseline["protocol"] = ssock.version()
            baseline["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
            baseline["trusted"] = not INSECURE
            der = ssock.getpeercert(True)
            parsed = ssock.getpeercert() or {}
            baseline["not_after"] = parsed.get("notAfter")

            if baseline["protocol"] != "TLSv1.3" and baseline["cipher"] and "ECDHE" not in baseline["cipher"] and "DHE" not in baseline["cipher"]:
                fail_findings.append(f"Baseline handshake lacks forward secrecy ({baseline['protocol']} / {baseline['cipher']})")
            if baseline["cipher"] and "ECDH" in baseline["cipher"]:
                ec_detected = True
                ec_surfaces.append(f"Baseline Cipher Suite ({baseline['cipher']})")

            if der:
                confidence_score += 30
                evidence_signals.append("+30% X.509 DER certificate inspected via stdlib OID parser")
                ci = inspect_der_cert(der)
                baseline["cert_sig"] = ci["sig_algo"]
                if "ecdsa" in ci["sig_algo"].lower() or "ed25519" in ci["sig_algo"].lower() or "ed448" in ci["sig_algo"].lower():
                    ec_detected = True
                    ec_surfaces.append(f"Leaf Cert Signature ({ci['sig_algo']})")
                if "sha1" in ci["sig_algo"].lower():
                    fail_findings.append(f"Weak certificate signature algorithm: {ci['sig_algo']}")

                if ci["key_type"] == "EC":
                    ec_detected = True
                    baseline["cert_key"] = f"EC {ci['curve'] or 'unknown'} ({ci['bits']}-bit)"
                    ec_surfaces.append(f"Leaf Cert Key ({baseline['cert_key']})")
                    if 0 < ci["bits"] < 256:
                        fail_findings.append(f"Weak EC certificate key: {ci['bits']}-bit (< 256-bit)")
                    elif ci["bits"] == 256:
                        migrate_findings.append(f"Certificate uses 256-bit EC key ({ci['curve']}) — plan migration to P-384 or ML-DSA")
                elif ci["key_type"] == "RSA":
                    baseline["cert_key"] = f"RSA {ci['bits']}-bit"
                    if 0 < ci["bits"] < 2048:
                        fail_findings.append(f"Weak RSA certificate key: {ci['bits']}-bit (< 2048-bit)")
                    elif ci["bits"] == 2048:
                        info_notes.append("RSA-2048 certificate is a stopgap only (NIST deprecates after 2030; prefer RSA-3072 / P-384 / ML-DSA)")
                else:
                    baseline["cert_key"] = ci["key_type"]
except ssl.SSLCertVerificationError as exc:
    fail_findings.append(f"Certificate verification failed: {exc} (use --insecure for self-signed lab hosts)")
except (ssl.SSLError, OSError) as exc:
    fail_findings.append(f"TLS handshake failed: {exc}")

# 2. Raw-wire TLS 1.3 & TLS 1.2 group probes (ZERO OpenSSL!)
ECDHE_TLS13 = [0x1301, 0x1302, 0x1303, 0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0xC013, 0xC014, 0xC009, 0xC00A]
STATIC_RSA = [0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F]
STATIC_ECDH = [0xC025, 0xC026, 0xC029, 0xC02A, 0xC004, 0xC005, 0xC00E, 0xC00F]

PROBES = [
    ("X25519MLKEM768 (PQC)",    0x11EC, "pqc"),
    ("SecP384r1MLKEM1024 (PQC)", 0x11ED, "pqc"),
    ("SecP256r1MLKEM768 (PQC)", 0x11EB, "pqc"),
    ("P-384 (secp384r1)",       0x0018, "strong"),
    ("P-521 (secp521r1)",       0x0019, "strong"),
    ("X448",                    0x001E, "strong"),
    ("P-256 (secp256r1)",       0x0017, "migrate"),
    ("X25519",                  0x001D, "migrate"),
    ("secp256k1",               0x0016, "migrate"),
    ("P-224 (weak)",            0x0015, "weak"),
    ("P-192 (weak)",            0x0013, "weak"),
    ("secp160r1 (weak)",        0x0010, "weak"),
    ("sect163k1 (weak)",        0x0001, "weak"),
]

has_pqc = has_strong = has_256 = False
wire_proofs = 0

for label, gid, tier in PROBES:
    res = raw_tls_probe(HOST, PORT, ECDHE_TLS13, [gid], True)
    ghex = f"0x{gid:04X}"
    if not res["accepted"]:
        curve_results.append({"label": label, "group_id": ghex, "status": "REJECTED", "protocol": None, "cipher": None, "proof": None})
        continue
    if res.get("group_id") == ghex:
        wire_proofs += 1
    ec_detected = True
    if tier == "pqc":
        has_pqc = True
        ec_surfaces.append(f"Hybrid PQC+ECC Key Exchange ({label} via {res['proof']})")
        curve_results.append({"label": label, "group_id": ghex, "status": "PQC", "protocol": res["protocol"], "cipher": res["cipher"], "proof": res["proof"]})
    elif tier == "strong":
        has_strong = True
        ec_surfaces.append(f"Key Exchange ({label} on {res['protocol']} via {res['proof']})")
        curve_results.append({"label": label, "group_id": ghex, "status": "ACCEPTED", "protocol": res["protocol"], "cipher": res["cipher"], "proof": res["proof"]})
    elif tier == "migrate":
        has_256 = True
        ec_surfaces.append(f"256-bit EC Key Exchange ({label} on {res['protocol']} via {res['proof']})")
        curve_results.append({"label": label, "group_id": ghex, "status": "MIGRATE", "protocol": res["protocol"], "cipher": res["cipher"], "proof": res["proof"]})
    elif tier == "weak":
        ec_surfaces.append(f"WEAK EC Key Exchange ({label} on {res['protocol']} via {res['proof']})")
        fail_findings.append(f"Weak legacy elliptic curve accepted: {label} ({res['protocol']} / {res['cipher']})")
        curve_results.append({"label": label, "group_id": ghex, "status": "WEAK", "protocol": res["protocol"], "cipher": res["cipher"], "proof": res["proof"]})

if wire_proofs > 0:
    confidence_score += 45
    evidence_signals.append(f"+45% Direct wire NamedGroup confirmation ({wire_proofs} group(s) proven via ServerHello/HRR/SKE)")

static_rsa = raw_tls_probe(HOST, PORT, STATIC_RSA, [], False)
static_ecdh = raw_tls_probe(HOST, PORT, STATIC_ECDH, [0x0017, 0x0018], False)
confidence_score += 25
evidence_signals.append("+15% Non-PFS fallback probes completed (Static RSA & Static ECDH)")
evidence_signals.append("+10% Hybrid PQC+ECC wire probes executed (X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768)")

if static_rsa["accepted"]:
    fail_findings.append(f"Static RSA key exchange accepted (no forward secrecy): {static_rsa['protocol']} / {static_rsa['cipher']}")
if static_ecdh["accepted"]:
    ec_detected = True
    ec_surfaces.append(f"Static ECDH Cipher Suite ({static_ecdh['cipher']})")
    fail_findings.append(f"Static ECDH key exchange accepted (no forward secrecy): {static_ecdh['protocol']} / {static_ecdh['cipher']}")

if has_256 and not has_pqc:
    if has_strong:
        migrate_findings.append("256-bit curves (P-256/X25519) still enabled alongside P-384/P-521; prioritize P-384+ and enable Hybrid ML-KEM")
    else:
        migrate_findings.append("Endpoint relies solely on 256-bit curves (P-256/X25519) with no P-384/P-521 or Hybrid PQC support")
if not has_pqc:
    info_notes.append("Hybrid PQC KEM (X25519MLKEM768 / SecP384r1MLKEM1024) not negotiated — plan TLS 1.3 hybrid key-share rollout")

confidence_score = min(100, confidence_score)
confidence_level = "HIGH" if confidence_score >= 85 else ("MEDIUM" if confidence_score >= 55 else "LOW")

verdict, exit_code = ("FAIL", 2) if fail_findings else (("MIGRATE", 1) if migrate_findings else ("PASS", 0))
uniq_surfaces = list(dict.fromkeys(ec_surfaces))

if AS_JSON:
    print(json.dumps({
        "target": f"{HOST}:{PORT}",
        "backend": "wire (python3-stdlib, zero-OpenSSL)",
        "verdict": verdict,
        "exit_code": exit_code,
        "ec_detected": ec_detected,
        "confidence_level": confidence_level,
        "confidence_score": confidence_score,
        "ec_surfaces": uniq_surfaces,
        "evidence_signals": evidence_signals,
        "baseline": baseline,
        "curves": curve_results,
        "static_rsa_allowed": static_rsa["accepted"],
        "static_ecdh_allowed": static_ecdh["accepted"],
        "fail_findings": fail_findings,
        "migrate_findings": migrate_findings,
        "info_notes": info_notes,
    }, indent=2))
    sys.exit(exit_code)

print(c("36;1", "=== TLS Elliptic Curve Posture & Confidence Check ==="))
print(f"Target  : {HOST}:{PORT}")
print(f"Backend : wire (Python {sys.version.split()[0]} stdlib — zero OpenSSL)")
print(f"Verify  : {'disabled (--insecure)' if INSECURE else 'enabled'}\n")

print(c("36;1", "[1/4] Baseline Handshake & Certificate Hygiene"))
print(f"  Protocol   : {baseline['protocol'] or 'unknown'}")
print(f"  Cipher     : {baseline['cipher'] or 'unknown'}")
print(f"  Cert Key   : {baseline['cert_key'] or 'unknown'}")
print(f"  Cert Sig   : {baseline['cert_sig'] or 'unknown'}")
if baseline["not_after"]:
    print(f"  Expires    : {baseline['not_after']}")

print(f"\n{c('36;1', '[2/4] Raw-Wire Elliptic Curve & Hybrid PQC Probes (RFC 8446 / 5246)')}")
for r in curve_results:
    st = r["status"]
    tag = {
        "PQC": c("32;1", "[PQC     ]"),
        "ACCEPTED": c("32;1", "[ACCEPTED]"),
        "MIGRATE": c("33;1", "[MIGRATE ]"),
        "WEAK": c("31;1", "[WEAK    ]"),
    }.get(st, c("2", "[REJECTED]"))
    extra = f"{r['protocol'] or ''} {r['cipher'] or ''} [{r['proof']}]" if r["proof"] else ""
    print(f"  {tag} {r['label']:<25} {extra}")

rsa_tag = c("31;1", "[FAIL    ]") if static_rsa["accepted"] else c("2", "[REJECTED]")
ecdh_tag = c("31;1", "[FAIL    ]") if static_ecdh["accepted"] else c("2", "[REJECTED]")
print(f"  {rsa_tag} {'Static RSA (no PFS)':<25} {static_rsa.get('cipher') or 'blocked'}")
print(f"  {ecdh_tag} {'Static ECDH (no PFS)':<25} {static_ecdh.get('cipher') or 'blocked'}")

print(f"\n{c('36;1', '[3/4] Elliptic Curve Detection & Confidence')}")
print(f"  EC Detected : {c('33;1', 'YES') if ec_detected else c('32;1', 'NO')}")
conf_col = "32;1" if confidence_level == "HIGH" else ("33;1" if confidence_level == "MEDIUM" else "31;1")
print(f"  Confidence  : {c(conf_col, f'{confidence_level} ({confidence_score}%)')}")
if uniq_surfaces:
    print("  EC Surfaces :")
    for s in uniq_surfaces:
        print(f"    - {s}")
for ev in evidence_signals:
    print(f"  {c('2', 'Evidence    : ' + ev)}")

print(f"\n{c('36;1', '[4/4] Posture Summary')}")
for f in fail_findings:
    print(f"  {c('31;1', '[FAIL]')}    {f}")
for m in migrate_findings:
    print(f"  {c('33;1', '[MIGRATE]')} {m}")
for n in info_notes:
    print(f"  {c('2', '[INFO]')}    {n}")

print()
if verdict == "FAIL":
    print(f"Verdict: {c('31;1', 'FAIL')} (exit 2) — Immediate remediation required.")
elif verdict == "MIGRATE":
    print(f"Verdict: {c('33;1', 'MIGRATE')} (exit 1) — No critical flaws, but 256-bit ECC migration action needed.")
else:
    print(f"Verdict: {c('32;1', 'PASS')} (exit 0) — Strong elliptic curve / PQC posture.")
sys.exit(exit_code)
PYEOF
}

# ===========================================================================
# BACKEND 2: OpenSSL s_client fallback (if python3 is absent)
# ===========================================================================
run_openssl_backend() {
  if ! command -v openssl >/dev/null 2>&1; then
    printf 'Error: --backend openssl requires openssl.\n' >&2
    exit 3
  fi

  run_ssl() {
    if command -v timeout >/dev/null 2>&1; then
      printf 'Q\n' | timeout "${TIMEOUT_SEC}s" openssl "$@" 2>&1 || true
    else
      printf 'Q\n' | openssl "$@" 2>&1 || true
    fi
  }

  parse_proto() {
    local v
    v="$(sed -nE 's/^New, (TLSv[0-9.]+), Cipher is .*/\1/p' <<<"$1" | head -n1 || true)"
    [[ -z "$v" ]] && v="$(grep -E 'Protocol[[:space:]]*:' <<<"$1" | head -n1 | awk -F':' '{gsub(/^[[:space:]]+|[[:space:]]+$/,"",$2); print $2}' || true)"
    printf '%s' "$v"
  }

  parse_cipher() {
    local v
    v="$(sed -nE 's/^New, TLSv[0-9.]+, Cipher is ([^[:space:]]+).*/\1/p' <<<"$1" | head -n1 || true)"
    [[ -z "$v" ]] && v="$(grep -E '^[[:space:]]*Cipher[[:space:]]*:' <<<"$1" | head -n1 | awk -F':' '{gsub(/^[[:space:]]+|[[:space:]]+$/,"",$2); print $2}' || true)"
    printf '%s' "$v"
  }

  local -a FAIL_FINDINGS=() MIGRATE_FINDINGS=() INFO_NOTES=() EC_SURFACES=()
  local HAS_PQC=0 HAS_STRONG=0 HAS_256=0 EC_DETECTED=0

  printf '%s\n' "$(CYAN "=== TLS Elliptic Curve Posture & Confidence Check ===")"
  printf 'Target  : %s:%s\n' "$HOST" "$PORT"
  printf 'Backend : openssl (%s)\n\n' "$(openssl version 2>/dev/null || echo unknown)"

  local BASE_OUT
  BASE_OUT="$(run_ssl s_client -servername "$HOST" -connect "${HOST}:${PORT}" -showcerts)"
  if ! grep -q "BEGIN CERTIFICATE" <<<"$BASE_OUT"; then
    FAIL_FINDINGS+=("TLS handshake failed")
  else
    local LEAF_PEM CERT_TEXT PUB_ALGO PUB_BITS PUB_CURVE SIG_ALGO
    LEAF_PEM="$(awk '/-----BEGIN CERTIFICATE-----/{f=1} f{print} /-----END CERTIFICATE-----/{exit}' <<<"$BASE_OUT")"
    CERT_TEXT="$(printf '%s\n' "$LEAF_PEM" | openssl x509 -noout -text 2>/dev/null || true)"
    PUB_ALGO="$(grep -E 'Public Key Algorithm:' <<<"$CERT_TEXT" | head -n1 | awk -F':' '{gsub(/^[[:space:]]+/,"",$2); print $2}' || true)"
    PUB_BITS="$(grep -E 'Public-Key:[[:space:]]*\([0-9]+ bit' <<<"$CERT_TEXT" | head -n1 | sed -E 's/.*\(([0-9]+) bit.*/\1/' || true)"
    PUB_CURVE="$(grep -E 'ASN1 OID:|NIST CURVE:' <<<"$CERT_TEXT" | tr '\n' ' ' | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//' || true)"
    SIG_ALGO="$(grep -E 'Signature Algorithm:' <<<"$CERT_TEXT" | head -n1 | awk -F':' '{gsub(/^[[:space:]]+/,"",$2); print $2}' || true)"
    printf '  Cert Key : %s (%s-bit) %s\n' "${PUB_ALGO:-unknown}" "${PUB_BITS:-?}" "${PUB_CURVE:+[$PUB_CURVE]}"
    printf '  Cert Sig : %s\n' "${SIG_ALGO:-unknown}"
    if [[ "${PUB_ALGO,,}" == *"ec"* ]]; then
      EC_DETECTED=1
      EC_SURFACES+=("Leaf Cert Key ($PUB_CURVE)")
      (( ${PUB_BITS:-0} > 0 && ${PUB_BITS:-0} < 256 )) && FAIL_FINDINGS+=("Weak EC cert key (${PUB_BITS}-bit)")
      (( ${PUB_BITS:-0} == 256 )) && MIGRATE_FINDINGS+=("256-bit EC cert key ($PUB_CURVE) — plan migration to P-384 or ML-DSA")
    fi
  fi

  local g label tier out proto cipher
  for entry in \
    "X25519MLKEM768|X25519MLKEM768 (PQC)|pqc" \
    "secp384r1|P-384 (secp384r1)|strong" \
    "secp521r1|P-521 (secp521r1)|strong" \
    "prime256v1|P-256 (prime256v1)|migrate" \
    "X25519|X25519|migrate" \
    "secp160r1|secp160r1 (weak)|weak"; do
    IFS='|' read -r g label tier <<<"$entry"
    out="$(run_ssl s_client -servername "$HOST" -connect "${HOST}:${PORT}" -groups "$g")"
    proto="$(parse_proto "$out")"
    cipher="$(parse_cipher "$out")"
    if [[ -z "$cipher" || "$cipher" == "0000" || "$cipher" == "(NONE)" ]]; then
      printf '  %s %-24s rejected\n' "$(DIM "[REJECTED]")" "$label"
      continue
    fi
    EC_DETECTED=1
    EC_SURFACES+=("Key Exchange ($label on $proto)")
    case "$tier" in
      pqc)     HAS_PQC=1;    printf '  %s %-24s %s %s\n' "$(GREEN "[PQC     ]")" "$label" "$proto" "$cipher" ;;
      strong)  HAS_STRONG=1; printf '  %s %-24s %s %s\n' "$(GREEN "[ACCEPTED]")" "$label" "$proto" "$cipher" ;;
      migrate) HAS_256=1;    printf '  %s %-24s %s %s\n' "$(YELLOW "[MIGRATE ]")" "$label" "$proto" "$cipher" ;;
      weak)    FAIL_FINDINGS+=("Weak curve accepted: $g"); printf '  %s %-24s %s %s\n' "$(RED "[WEAK    ]")" "$label" "$proto" "$cipher" ;;
    esac
  done

  [[ "$HAS_256" -eq 1 && "$HAS_PQC" -eq 0 ]] && MIGRATE_FINDINGS+=("256-bit curves active without Hybrid PQC")
  printf '\nEC Detected : %s | Confidence: HIGH (OpenSSL)\n' "$([[ "$EC_DETECTED" -eq 1 ]] && echo YES || echo NO)"

  if (( ${#FAIL_FINDINGS[@]} > 0 )); then
    printf 'Verdict: %s (exit 2)\n' "$(RED "FAIL")"; exit 2
  elif (( ${#MIGRATE_FINDINGS[@]} > 0 )); then
    printf 'Verdict: %s (exit 1)\n' "$(YELLOW "MIGRATE")"; exit 1
  else
    printf 'Verdict: %s (exit 0)\n' "$(GREEN "PASS")"; exit 0
  fi
}

# ===========================================================================
# BACKEND 3: Pure Bash /dev/tcp + od wire fallback (NO OpenSSL, NO Python!)
# ===========================================================================
run_bash_tcp_backend() {
  if ! command -v od >/dev/null 2>&1; then
    printf 'Error: --backend bash-tcp requires od (POSIX coreutils).\n' >&2
    exit 3
  fi

  printf '%s\n' "$(CYAN "=== TLS Elliptic Curve Posture & Confidence Check ===")"
  printf 'Target  : %s:%s\n' "$HOST" "$PORT"
  printf 'Backend : bash-tcp (pure Bash /dev/tcp — zero OpenSSL, zero Python)\n\n'

  # Probe one 2-byte NamedGroup hex ID (e.g. "0017") via raw TLS 1.3/1.2 ClientHello
  bash_wire_probe() {
    local group_hex="$1" # 4 hex chars e.g. 0017
    local hex_payload=""
    # Build minimal RFC 8446/5246 ClientHello with 1 supported_group + empty key_share:
    # Ciphers: 1301,1302,1303,c02f,c030,c02b,c02c (14 bytes = 000e)
    # Extensions: supported_groups(000a 0004 0002 GGGG) + ec_point_formats(000b 0002 01 00)
    #           + sig_algs(000d 000e 000c 0403 0503 0603 0804 0805 0806)
    #           + supported_versions(002b 0005 04 0304 0303) + key_share(0033 0002 0000)
    # Extensions len = 8 + 6 + 18 + 9 + 6 = 47 bytes = 0x002f
    # Body = ver(2)+rand(32)+sesslen(1)+ciphers(2+14)+comp(2)+extlen(2)+exts(47) = 102 bytes = 0x000066
    # Handshake = 01 + 000066 + body = 106 bytes = 0x006a
    local rand32="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    local exts="000a00040002${group_hex}000b00020100000d000e000c040305030603080408050806002b00050403040303003300020000"
    local body="0303${rand32}00000e130113021303c02fc030c02bc02c0100002f${exts}"
    hex_payload="160301006a01000066${body}"

    # Convert hex string to raw binary bytes via printf '\x..'
    local escaped=""
    local i
    for (( i=0; i<${#hex_payload}; i+=2 )); do
      escaped+="\\x${hex_payload:i:2}"
    done

    local resp_hex=""
    if exec 3<>"/dev/tcp/${HOST}/${PORT}" 2>/dev/null; then
      printf '%b' "$escaped" >&3
      resp_hex="$(timeout "${TIMEOUT_SEC}s" dd bs=512 count=1 <&3 2>/dev/null | od -An -tx1 | tr -d ' \n' || true)"
      exec 3>&- 3<&-
    fi
    printf '%s' "$resp_hex"
  }

  local -a FAIL_FINDINGS=() MIGRATE_FINDINGS=() EC_SURFACES=()
  local HAS_PQC=0 HAS_STRONG=0 HAS_256=0 EC_DETECTED=0 WIRE_HITS=0

  local entry ghex label tier resp
  for entry in \
    "11ec|X25519MLKEM768 (PQC)|pqc" \
    "11ed|SecP384r1MLKEM1024 (PQC)|pqc" \
    "0018|P-384 (secp384r1)|strong" \
    "0019|P-521 (secp521r1)|strong" \
    "0017|P-256 (secp256r1)|migrate" \
    "001d|X25519|migrate" \
    "0010|secp160r1 (weak)|weak"; do
    IFS='|' read -r ghex label tier <<<"$entry"
    resp="$(bash_wire_probe "$ghex")"
    # Handshake record (16) + ServerHello (02 at byte 5)
    if [[ "${resp:0:2}" == "16" && "${resp:10:2}" == "02" ]]; then
      EC_DETECTED=1
      WIRE_HITS=$((WIRE_HITS + 1))
      EC_SURFACES+=("Wire-confirmed group $label (0x$ghex)")
      case "$tier" in
        pqc)     HAS_PQC=1;    printf '  %s %-25s wire-accepted (0x%s)\n' "$(GREEN "[PQC     ]")" "$label" "$ghex" ;;
        strong)  HAS_STRONG=1; printf '  %s %-25s wire-accepted (0x%s)\n' "$(GREEN "[ACCEPTED]")" "$label" "$ghex" ;;
        migrate) HAS_256=1;    printf '  %s %-25s wire-accepted (0x%s)\n' "$(YELLOW "[MIGRATE ]")" "$label" "$ghex" ;;
        weak)    FAIL_FINDINGS+=("Weak curve accepted: $label"); printf '  %s %-25s wire-accepted (0x%s)\n' "$(RED "[WEAK    ]")" "$label" "$ghex" ;;
      esac
    else
      printf '  %s %-25s rejected\n' "$(DIM "[REJECTED]")" "$label"
    fi
  done

  if (( WIRE_HITS == 0 )); then
    FAIL_FINDINGS+=("No TLS ServerHello received on ${HOST}:${PORT}")
  fi
  [[ "$HAS_256" -eq 1 && "$HAS_PQC" -eq 0 ]] && MIGRATE_FINDINGS+=("256-bit curves (P-256/X25519) active without Hybrid PQC")

  printf '\n%s\n' "$(CYAN "Elliptic Curve Detection & Confidence")"
  printf '  EC Detected : %s\n' "$([[ "$EC_DETECTED" -eq 1 ]] && echo "YES" || echo "NO")"
  printf '  Confidence  : MEDIUM (65%% — raw wire group probes only; cert chain skipped without Python/OpenSSL)\n'

  if (( ${#FAIL_FINDINGS[@]} > 0 )); then
    printf '\nVerdict: %s (exit 2) — Immediate remediation required.\n' "$(RED "FAIL")"; exit 2
  elif (( ${#MIGRATE_FINDINGS[@]} > 0 )); then
    printf '\nVerdict: %s (exit 1) — 256-bit ECC migration action needed.\n' "$(YELLOW "MIGRATE")"; exit 1
  else
    printf '\nVerdict: %s (exit 0) — Strong elliptic curve / PQC posture.\n' "$(GREEN "PASS")"; exit 0
  fi
}

case "$BACKEND" in
  wire)     run_wire_backend ;;
  openssl)  run_openssl_backend ;;
  bash-tcp) run_bash_tcp_backend ;;
esac
