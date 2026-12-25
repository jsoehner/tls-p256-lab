#!/usr/bin/env python3
"""
lan_tls_scanner.py — LAN HTTPS / TLS-establishment weakness scanner (v2).

Discovers hosts with open HTTPS ports on a CIDR, audits TLS establishment
weaknesses, writes a per-host Markdown report, and prints a console summary.

Check modules (pluggable via --checks):
  curve     — ECDH curve negotiation audit: per-curve handshake, weak-curve
              acceptance, static-RSA (no forward secrecy) detection.
  protocol  — protocol-version support matrix (TLS 1.0/1.1/1.2/1.3) via
              nmap ssl-enum-ciphers (this client build cannot offer 1.0/1.1),
              with Python fallback for 1.2/1.3. Flags deprecated protocols.
  cipher    — weak cipher-family acceptance (RC4, 3DES, DES, NULL, EXPORT,
              anon, MD5, SEED, IDEA), static-RSA/no-PFS detection, and
              TLS compression (CRIME) via nmap enumeration.
  cert      — certificate hygiene: expiry, SHA-1 signatures, key size
              (RSA-1024 = CRITICAL per DeepMind AI-attack research; RSA-2048
              = LOW stopgap note per NIST draft deprecation), self-signed
              detection; flags hosts whose TLS handshake fails entirely.
  pqc       — Dec-2026 NSA advisory (PP-26-4956) bad-outcome tests:
              * 256-bit curves in use (P-256/X25519) flagged for migration
              * finite-field DH group size audit (Logjam-class < 2048-bit)
              * hybrid PQC KEM (X25519MLKEM768) support probe

Usage:
  python3 lan_tls_scanner.py 192.168.100.0/24 --checks all
  python3 lan_tls_scanner.py 192.168.100.0/24 --checks curve,cert --outdir reports/x
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import re
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HTTPS_PORTS = [443, 8443, 9443]
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

WEAK_CURVE_NAMES = {"secp160r1", "secp128r1", "secp160k1", "secp112r1",
                    "secp112r2", "sect163k1", "sect163r2"}

# Cipher-suite name fragments considered weak (matched against nmap names).
WEAK_CIPHER_PATTERNS = {
    "RC4": ["RC4"],
    "3DES": ["3DES", "DES-CBC3"],
    "DES (single)": ["DES-CBC-SHA", "DES-CBC3-SHA".replace("3", "")],  # refined below
    "NULL encryption": ["WITH_NULL"],
    "EXPORT grade": ["EXPORT"],
    "anonymous": ["aNULL", "eNULL", "_anon", "ADH", "AECDH"],
    "MD5 MAC": ["_MD5"],
    "SEED": ["SEED"],
    "IDEA": ["IDEA"],
    "KRB5": ["KRB5"],
}
# Single-DES matches "DES-CBC-SHA"/"DES-CBC" but NOT 3DES ("DES-CBC3").
def _is_single_des(name: str) -> bool:
    return "DES" in name and "3DES" not in name and "DES-CBC3" not in name


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------

def discover_nmap(cidr: str, ports: list[int], timeout: int = 300) -> list[dict]:
    portspec = ",".join(str(p) for p in ports)
    cmd = ["nmap", "-p", f"T:{portspec}", "--open", "-T4", "-oG", "-", cidr]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []
    hosts: dict[str, dict] = {}
    for line in out.splitlines():
        if not line.startswith("Host:"):
            continue
        parts = line.split("\t")
        m = re.match(r"Host: (\S+)(?: \(([^)]*)\))?", parts[0])
        if not m:
            continue
        ip, name = m.group(1), (m.group(2) or "").strip()
        entry = hosts.setdefault(ip, {"ip": ip, "name": name, "ports": []})
        if name and not entry["name"]:
            entry["name"] = name
        for seg in parts[1:]:
            if seg.startswith("Ports:"):
                for p in seg.split(":", 1)[1].split(","):
                    pm = re.match(r"(\d+)/open/", p.strip())
                    if pm:
                        entry["ports"].append(int(pm.group(1)))
    return sorted(hosts.values(), key=lambda h: tuple(int(x) for x in h["ip"].split(".")))


def discover_python(cidr: str, ports: list[int], workers: int = 128) -> list[dict]:
    network = ipaddress.ip_network(cidr, strict=False)
    targets = [(str(ip), p) for ip in network.hosts() for p in ports]

    def probe(ip_port):
        ip, port = ip_port
        try:
            with socket.create_connection((ip, port), timeout=0.75):
                return ip, port, True
        except OSError:
            return ip, port, False

    found: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for ip, port, ok in ex.map(probe, targets):
            if ok:
                found.setdefault(ip, {"ip": ip, "name": "", "ports": []})["ports"].append(port)
    return sorted(found.values(), key=lambda h: tuple(int(x) for x in h["ip"].split(".")))


def discover(cidr: str, ports: list[int]) -> list[dict]:
    hosts = discover_nmap(cidr, ports)
    if hosts:
        return hosts
    print("[!] nmap unavailable/failed — falling back to Python connect scan")
    return discover_python(cidr, ports)


# --------------------------------------------------------------------------
# nmap ssl-enum-ciphers backend (shared by protocol + cipher checks)
# --------------------------------------------------------------------------

def nmap_enum(host: str, port: int, timeout: int = 180) -> dict | None:
    """Run nmap ssl-enum-ciphers for one host:port; parse into
    {version: {ciphers: [...], compressors: [...], strength: str}}."""
    cmd = ["nmap", "-p", str(port), "--script", "ssl-enum-ciphers", "-oN", "-", host]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None
    if "ssl-enum-ciphers" not in out:
        return None
    protocols: dict[str, dict] = {}
    cur = None
    section = None
    for raw in out.splitlines():
        line = raw.lstrip("|_ ").rstrip()
        m = re.match(r"^(TLSv[\d.]+):\s*$", line)
        if m:
            cur = m.group(1)
            protocols[cur] = {"ciphers": [], "compressors": [], "strength": ""}
            section = None
            continue
        if cur is None:
            continue
        if line.startswith("ciphers:"):
            section = "ciphers"
            continue
        if line.startswith("compressors:"):
            section = "compressors"
            continue
        if line.startswith("cipher preference"):
            section = None
            continue
        ms = re.match(r"least strength:\s*(\S+)", line)
        if ms:
            protocols[cur]["strength"] = ms.group(1)
            continue
        if section == "ciphers" and re.match(r"^[A-Z0-9_]+ \(", line):
            protocols[cur]["ciphers"].append(line)
        elif section == "compressors" and line and line not in ("NULL",):
            protocols[cur]["compressors"].append(line)
    return protocols or None


# --------------------------------------------------------------------------
# Check: curve (fixed v1 bugs: weak-curve only on success; DHE != static RSA)
# --------------------------------------------------------------------------

PROBE_CURVES = [
    ("X25519", "X25519"),
    ("P-256", "prime256v1"),
    ("P-384", "secp384r1"),
    ("P-521", "secp521r1"),
    ("SECP160R1 (weak)", "secp160r1"),
    ("SECP128R1 (weak)", "secp128r1"),
]


def _probe_curve(host, port, curve_name, insecure):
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
                return {"curve": curve_name, "tls_version": ssock.version(),
                        "cipher": ssock.cipher()[0] if ssock.cipher() else None}
    except ssl.SSLError as exc:
        return {"curve": curve_name, "error": f"handshake failed: {exc.reason}"}
    except (socket.error, OSError) as exc:
        return {"curve": curve_name, "error": f"connection error: {exc}"}


def check_curve(host: str, port: int, insecure: bool) -> dict:
    accepted, rejected, findings = [], [], []
    for label, curve in PROBE_CURVES:
        res = _probe_curve(host, port, curve, insecure)
        if res is None:
            continue
        if "error" in res:
            rejected.append((label, res["error"]))
            continue  # rejected curves are NOT a weakness of the server
        accepted.append((label, res.get("tls_version"), res.get("cipher")))
        if curve in WEAK_CURVE_NAMES:
            findings.append(("HIGH", f"WEAK CURVE ACCEPTED: server accepts {curve}"))
        ver = res.get("tls_version", "")
        cipher = res.get("cipher") or ""
        # TLS 1.3 always uses ephemeral key agreement; for <=1.2, a suite with
        # neither ECDHE nor DHE is static RSA (no forward secrecy).
        if ver != "TLSv1.3" and "ECDHE" not in cipher and "DHE" not in cipher:
            findings.append(("HIGH", f"NO FORWARD SECRECY: static RSA key exchange "
                                     f"negotiated ({cipher}) when probing {label}"))
    # de-duplicate findings (same suite can appear under several curve probes)
    seen, uniq = set(), []
    for f in findings:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return {"accepted": accepted, "rejected": rejected, "findings": uniq}


# --------------------------------------------------------------------------
# Check: protocol versions
# --------------------------------------------------------------------------

def check_protocol(host: str, port: int, insecure: bool, enum: dict | None) -> dict:
    findings = []
    if enum:
        versions = list(enum.keys())
        for v in versions:
            if v in ("TLSv1.0", "TLSv1.1"):
                findings.append(("HIGH", f"LEGACY PROTOCOL ENABLED: {v} accepted "
                                         f"(deprecated by RFC 8996 / PCI-DSS)"))
            for comp in enum[v].get("compressors", []):
                if "DEFLATE" in comp:
                    findings.append(("MEDIUM", f"TLS COMPRESSION (CRIME) ENABLED on {v}: {comp}"))
        if not any(v in ("TLSv1.2", "TLSv1.3") for v in versions):
            findings.append(("CRITICAL", "ONLY LEGACY PROTOCOLS: no TLS 1.2+ supported"))
        if "TLSv1.3" not in versions:
            findings.append(("LOW", "TLS 1.3 not supported (modernization gap)"))
        return {"source": "nmap ssl-enum-ciphers", "versions": enum, "findings": findings}

    # Fallback: Python can only offer 1.2/1.3 on this build.
    supported = {}
    for label, ver in [("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ver
        ctx.maximum_version = ver
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    supported[label] = ssock.cipher()[0]
        except (ssl.SSLError, OSError):
            supported[label] = False
    if not any(supported.values()):
        findings.append(("MEDIUM", "TLS HANDSHAKE FAILED on all client-offerable protocols "
                                   "(1.2/1.3): service may not be TLS or may require client "
                                   "certificate/SNI"))
    return {"source": "python (1.2/1.3 only; this client cannot offer 1.0/1.1)",
            "versions": supported, "findings": findings}


# --------------------------------------------------------------------------
# Check: weak ciphers + forward secrecy + compression
# --------------------------------------------------------------------------

def check_ciphers(host: str, port: int, insecure: bool, enum: dict | None) -> dict:
    findings = []
    accepted_weak: dict[str, list[str]] = {}

    if enum:
        for ver, data in enum.items():
            for suite in data.get("ciphers", []):
                for fam, pats in WEAK_CIPHER_PATTERNS.items():
                    if fam == "DES (single)":
                        if _is_single_des(suite):
                            accepted_weak.setdefault(fam, []).append(f"{ver}: {suite}")
                        continue
                    if any(p in suite for p in pats):
                        accepted_weak.setdefault(fam, []).append(f"{ver}: {suite}")

    # Direct Python probe: static RSA key exchange (no forward secrecy).
    # RSA kx exists only in TLS <=1.2, so pin the version — otherwise a
    # TLS 1.3 server would "pass" this probe via its (inherently ECDHE)
    # 1.3 suites, which ignore the kRSA cipher filter. False positive fixed.
    static_rsa = False
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("kRSA:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                static_rsa = True
                findings.append(("HIGH", f"STATIC RSA KEY EXCHANGE ACCEPTED (no forward "
                                         f"secrecy): {ssock.cipher()[0]}"))
    except (ssl.SSLError, ValueError, OSError):
        pass

    for fam, suites in accepted_weak.items():
        sev = "CRITICAL" if fam in ("NULL encryption", "EXPORT grade", "anonymous") else "HIGH"
        findings.append((sev, f"WEAK CIPHER FAMILY ACCEPTED: {fam} ({len(suites)} suite(s), "
                              f"e.g. {suites[0]})"))

    return {"accepted_weak": accepted_weak, "static_rsa": static_rsa, "findings": findings}


# --------------------------------------------------------------------------
# Check: certificate hygiene
# --------------------------------------------------------------------------

def check_cert(host: str, port: int, insecure: bool) -> dict:
    findings = []
    info: dict = {}
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(True)
    except (ssl.SSLError, OSError) as exc:
        return {"error": f"handshake failed: {exc}", "findings":
                [("MEDIUM", "TLS HANDSHAKE FAILED — certificate could not be retrieved "
                            "(service may not be TLS or may require client certificate/SNI)")]}

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec as cec
    from cryptography.hazmat.primitives.asymmetric import rsa as crsa

    cert = x509.load_der_x509_certificate(der)
    now = dt.datetime.now(dt.timezone.utc)
    info["subject"] = cert.subject.rfc4514_string()
    info["issuer"] = cert.issuer.rfc4514_string()
    info["not_before"] = cert.not_valid_before_utc.isoformat()
    info["not_after"] = cert.not_valid_after_utc.isoformat()
    info["signature_algorithm"] = cert.signature_algorithm_oid._name
    info["self_signed"] = cert.subject == cert.issuer

    key = cert.public_key()
    if isinstance(key, cec.EllipticCurvePublicKey):
        info["public_key"] = f"EC {key.curve.name} ({key.curve.key_size}-bit)"
        if key.curve.key_size < 256:
            findings.append(("HIGH", f"WEAK CERTIFICATE KEY: EC only {key.curve.key_size}-bit"))
    elif isinstance(key, crsa.RSAPublicKey):
        info["public_key"] = f"RSA {key.key_size}-bit"
        if key.key_size < 2048:
            findings.append(("CRITICAL", f"WEAK CERTIFICATE KEY: RSA {key.key_size}-bit — "
                                         f"below NIST minimum since 2013; AI agents have "
                                         f"demonstrated cheaper 1024-bit attacks (DeepMind, "
                                         f"Nov 2026); replace immediately"))
        elif key.key_size == 2048:
            findings.append(("LOW", f"RSA-2048 certificate (112-bit security): NIST draft "
                                    f"deprecates after 2030, disallows all RSA after 2035 — "
                                    f"stopgap only (RSA-3072 is the sanctioned interim); "
                                    f"plan rotation"))
    else:
        info["public_key"] = type(key).__name__

    if "sha1" in info["signature_algorithm"].lower() or "SHA1" in info["signature_algorithm"]:
        findings.append(("HIGH", f"WEAK SIGNATURE ALGORITHM: {info['signature_algorithm']}"))

    if cert.not_valid_after_utc < now:
        findings.append(("CRITICAL", f"EXPIRED CERTIFICATE: expired {info['not_after']}"))
    if cert.not_valid_before_utc > now:
        findings.append(("HIGH", f"CERTIFICATE NOT YET VALID: starts {info['not_before']}"))
    if info["self_signed"]:
        findings.append(("INFO", "self-signed certificate (expected on LAN management interfaces)"))

    return {**info, "findings": findings}


# --------------------------------------------------------------------------
# Check: pqc — Dec-2026 NSA advisory bad-outcome tests
# --------------------------------------------------------------------------

HYBRID_KEM_GROUP = "X25519MLKEM768"


def _dh_group_probe(host: str, port: int) -> int | None:
    """Negotiate a DHE-only cipher and parse the finite-field group size.
    Returns bits, or None if the server offers no DHE suites."""
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-cipher", "DHE"]
    try:
        proc = subprocess.run(cmd, input="Q\n", capture_output=True, text=True, timeout=15)
        out = proc.stdout + proc.stderr
    except (subprocess.TimeoutExpired, OSError):
        return None
    m = re.search(r"(?:Peer|Server) Temp Key: DH, (\d+) bits", out)
    return int(m.group(1)) if m else None


def _hybrid_kem_probe(host: str, port: int) -> str:
    """Probe hybrid PQC KEM support. Returns 'supported',
    'not-supported-by-server', or 'unsupported-client'."""
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}",
           "-groups", HYBRID_KEM_GROUP]
    try:
        proc = subprocess.run(cmd, input="Q\n", capture_output=True, text=True, timeout=15)
    except (subprocess.TimeoutExpired, OSError):
        return "unsupported-client"
    blob = (proc.stdout + proc.stderr).lower()
    if "unknown" in blob:  # client-side "unknown (elliptic) curve/group name"
        return "unsupported-client"
    m = re.search(r"New, (TLSv[\d.]+), Cipher is (\S+)", proc.stdout)
    if not m:
        return "not-supported-by-server"
    ver, cipher = m.group(1), m.group(2)
    if ver == "TLSv1.3":
        # TLS 1.3 cannot complete without a mutually supported key-share
        # group; only the hybrid group was offered, so success = supported.
        return "supported"
    if "ECDHE" in cipher:
        # TLS 1.2: the server must pick its ECDH group from the client's
        # (hybrid-only) supported_groups list → hybrid was negotiated.
        return "supported"
    # Server fell back to RSA/DHE kx — it ignored the group extension.
    return "not-supported-by-server"


def check_pqc(host: str, port: int, insecure: bool, curve_data: dict) -> dict:
    findings = []
    info = {}

    # 1. 256-bit curve migration flag (advisory inventory step)
    curves_256 = [label for label, _, _ in curve_data.get("accepted", [])
                  if label in ("X25519", "P-256")]
    info["curves_256_in_use"] = curves_256
    if curves_256:
        findings.append(("MEDIUM", f"256-BIT CURVE IN USE ({', '.join(curves_256)}): flagged "
                                   f"by NSA advisory PP-26-4956 (Dec 2026) inventory step — "
                                   f"plan migration to P-384/P-521 (interim) or hybrid PQC "
                                   f"(X25519/P-384 + ML-KEM); EO 14412 PQC-kex deadline 2030"))

    # 2. Finite-field DH group size (advisory step 2: strip old DH groups)
    dh_bits = _dh_group_probe(host, port)
    info["dhe_group_bits"] = dh_bits
    if dh_bits is None:
        info["dhe_note"] = "server offers no DHE suites (ECDHE-only or RSA-kx)"
    elif dh_bits < 2048:
        findings.append(("HIGH", f"WEAK DHE GROUP: finite-field DH group only {dh_bits}-bit "
                                 f"(Logjam-class; advisory step 2 says strip old DH groups)"))

    # 3. Hybrid PQC KEM support
    hk = _hybrid_kem_probe(host, port)
    info["hybrid_kem"] = hk
    if hk == "supported":
        findings.append(("INFO", f"server supports hybrid PQC key exchange ({HYBRID_KEM_GROUP}) "
                                 f"— good outcome"))
    elif hk == "unsupported-client":
        findings.append(("INFO", f"hybrid PQC KEM ({HYBRID_KEM_GROUP}) support UNTESTABLE: "
                                 f"local OpenSSL lacks PQC group names — scanner tooling gap; "
                                 f"install a PQC-capable OpenSSL to test"))

    return {**info, "findings": findings}


# --------------------------------------------------------------------------
# Report rendering
# --------------------------------------------------------------------------

def render_report(host_entry: dict, results: dict, checks: list[str]) -> str:
    ip = host_entry["ip"]
    name = host_entry.get("name") or "(no PTR)"
    now = dt.datetime.now().isoformat(timespec="seconds")
    lines = [
        f"# TLS Audit Report — {ip}",
        "",
        f"- **Host:** {ip} ({name})",
        f"- **Ports scanned:** {', '.join(str(p) for p in host_entry['ports'])}",
        f"- **Checks run:** {', '.join(checks)}",
        f"- **Generated:** {now}",
        "",
    ]
    all_findings: list[tuple[str, str]] = []
    for port in host_entry["ports"]:
        lines.append(f"## Port {port}")
        lines.append("")
        res = results.get(port, {})
        for check in checks:
            data = res.get(check)
            if data is None:
                continue
            lines.append(f"### {check}")
            lines.append("")
            if check == "curve":
                for label, ver, cipher in data["accepted"]:
                    lines.append(f"- supported: {label} → {ver} {cipher}")
                for label, err in data["rejected"]:
                    lines.append(f"- rejected: {label} ({err})")
            elif check == "protocol":
                lines.append(f"- source: {data['source']}")
                for ver, detail in data["versions"].items():
                    if isinstance(detail, dict):
                        ciph = ", ".join(detail.get("ciphers", [])) or "(none)"
                        lines.append(f"- {ver}: SUPPORTED ({len(detail.get('ciphers', []))} suites)")
                    else:
                        lines.append(f"- {ver}: {'SUPPORTED' if detail else 'not offered/refused'}")
            elif check == "cipher":
                if data["accepted_weak"]:
                    for fam, suites in data["accepted_weak"].items():
                        lines.append(f"- WEAK FAMILY {fam}: {suites[0]} (+{len(suites)-1} more)")
                else:
                    lines.append("- no weak cipher families detected")
                lines.append(f"- static RSA kx accepted: {data['static_rsa']}")
            elif check == "cert":
                for k, v in data.items():
                    if k != "findings":
                        lines.append(f"- {k}: {v}")
            elif check == "pqc":
                for k, v in data.items():
                    if k != "findings":
                        lines.append(f"- {k}: {v}")
            lines.append("")
            all_findings.extend(data.get("findings", []))
        lines.append("")
    lines.append("## Findings")
    lines.append("")
    if all_findings:
        uniq = sorted(set(all_findings), key=lambda f: SEV_ORDER.get(f[0], 9))
        for sev, msg in uniq:
            lines.append(f"- **[{sev}]** {msg}")
    else:
        lines.append("- No weaknesses detected by the enabled checks.")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def audit_host(h: dict, checks: list[str], insecure: bool) -> tuple[dict, int]:
    results = {}
    need_curve = "curve" in checks or "pqc" in checks
    for port in h["ports"]:
        enum = nmap_enum(h["ip"], port) if ("protocol" in checks or "cipher" in checks) else None
        results[port] = {}
        if need_curve:
            results[port]["curve"] = check_curve(h["ip"], port, insecure)
        if "pqc" in checks:
            results[port]["pqc"] = check_pqc(h["ip"], port, insecure,
                                             results[port].get("curve", {"accepted": []}))
        if "protocol" in checks:
            results[port]["protocol"] = check_protocol(h["ip"], port, insecure, enum)
        if "cipher" in checks:
            results[port]["cipher"] = check_ciphers(h["ip"], port, insecure, enum)
        if "cert" in checks:
            results[port]["cert"] = check_cert(h["ip"], port, insecure)
    all_findings = set()
    for p in results:
        for c in results[p]:
            all_findings.update(results[p][c].get("findings", []))
    return results, len(all_findings)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cidr", help="target CIDR, e.g. 192.168.100.0/24")
    ap.add_argument("--checks", default="all",
                    help="comma list: curve,pqc,protocol,cipher,cert,all (default: all)")
    ap.add_argument("--ports", default=",".join(map(str, HTTPS_PORTS)))
    ap.add_argument("--outdir", default=None)
    ap.add_argument("--insecure", action="store_true", default=True)
    ap.add_argument("--secure", dest="insecure", action="store_false")
    args = ap.parse_args()

    checks = (["curve", "pqc", "protocol", "cipher", "cert"] if args.checks == "all"
              else [c.strip() for c in args.checks.split(",") if c.strip()])
    ports = [int(p) for p in args.ports.split(",")]
    stamp = dt.date.today().isoformat()
    outdir = args.outdir or f"reports/lan-scan-v2-{stamp}"
    os.makedirs(outdir, exist_ok=True)

    print(f"[*] Discovering HTTPS hosts on {args.cidr} (ports {ports}) ...")
    hosts = discover(args.cidr, ports)
    print(f"[*] {len(hosts)} host(s) with open HTTPS ports:")
    for h in hosts:
        print(f"    {h['ip']:<16} {h.get('name') or '(no PTR)':<30} {h['ports']}")

    print(f"[*] Auditing with checks: {checks} ...")
    summary = []
    for h in hosts:
        results, n = audit_host(h, checks, args.insecure)
        report = render_report(h, results, checks)
        path = os.path.join(outdir, f"{h['ip']}.md")
        with open(path, "w") as fh:
            fh.write(report)
        top = ""
        for p in results:
            for c in results[p]:
                fl = results[p][c].get("findings", [])
                if fl:
                    best = min(fl, key=lambda f: SEV_ORDER.get(f[0], 9))
                    top = best[1]
                    break
            if top:
                break
        summary.append((h, n, path, top))
        print(f"    audited {h['ip']} → {path} ({n} finding(s))")

    print("\n" + "=" * 72)
    print("CONSOLE SUMMARY — TLS establishment audit")
    print("=" * 72)
    print(f"{'IP':<16} {'NAME':<30} {'FINDINGS':<9} TOP")
    for h, n, path, top in summary:
        flag = "⚠" if n else "✓"
        print(f" {flag} {h['ip']:<16} {h.get('name') or '(no PTR)':<30} {n:<9} {top[:60]}")
    total = sum(n for _, n, _, _ in summary)
    print(f"\n{len(hosts)} hosts scanned, {total} total findings.")
    print(f"Reports: {os.path.abspath(outdir)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())