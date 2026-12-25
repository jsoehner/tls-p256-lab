# Frequently Asked Questions — TLS Elliptic Curve Posture

Answers for engineers, architects, and security teams auditing `P-256`, `X25519`, and elliptic-curve TLS configurations.

---

## 1. Is P-256 broken right now? Did the NSA crack it?

**No public break exists.** No published paper or challenge demonstrates a practical key recovery against `P-256` (`secp256r1`) today.

However, the NSA retired `P-256` from its own systems in 2015 without public explanation, and its December 2, 2026 advisory (**PP-26-4956**) flagged every elliptic curve except `P-384` and `P-521` after frontier AI cryptography disclosures. Treat `P-256` and `X25519` as **migration-priority assets**—especially for sensitive traffic vulnerable to *Harvest-Now-Decrypt-Later*—while prioritizing immediate fixes for broken implementations, static RSA, and weak/expired certificates.

---

## 2. What is the difference between an invalid-curve attack, a small-subgroup attack, and a quantum/AI break?

| Threat Class | What Fails | Applies to P-256? | Primary Defense |
| :--- | :--- | :--- | :--- |
| **Invalid-Curve Attack** | Implementation skips checking that peer point $(x, y)$ satisfies $y^2 = x^3 + ax + b \pmod p$. | **Yes**, if the TLS library fails to validate peer public keys. | Keep OpenSSL / Schannel / BoringSSL patched; test with [tools/p256_keycheck.py](../tools/p256_keycheck.py). |
| **Small-Subgroup Confinement** | Curve has cofactor $h > 1$, allowing confinement to a tiny subgroup. | **No** (`P-256` has cofactor $1$; every valid point has prime order $n$). | Curve choice + validation. |
| **Quantum / AI Cryptanalysis** | Mathematical or quantum reduction in discrete-log security margin of 256-bit curves. | **Yes (strategic risk)** — drives 2027–2030 migration timelines. | Move to `P-384`/`P-521` interim and **Hybrid `X25519MLKEM768`** / `ML-KEM-1024`. |

---

## 3. Why does the script flag `P-256` and `X25519` when browsers still negotiate them?

Browsers maintain broad compatibility with legacy servers, so negotiating `P-256` or `X25519` does not mean an endpoint is offline or broken today. That is why the starter scripts return **`MIGRATE` (exit code `1`)** rather than **`FAIL` (exit code `2`)**.

Flagging 256-bit curves gives your team an accurate cryptographic bill of materials (CBOM) so you can enable `X25519MLKEM768` and `P-384` ahead of 2027–2030 compliance deadlines.

---

## 4. What should we migrate to right now?

Follow the three-step progression shown in the [Problem Statement](PROBLEM_STATEMENT.md):

1. **Eliminate `FAIL` items first:** Disable `TLS 1.0`/`1.1`, strip `secp128r1`/`secp160r1`, disable static RSA (`TLS_RSA_*`) cipher suites, and replace expired, SHA-1, or RSA-1024 certificates.
2. **Raise the classical floor:** Enable `TLS 1.3` and prioritize `P-384` (`secp384r1`) and `P-521` (`secp521r1`) over `P-256`. Use `RSA-3072` or `ECDSA P-384` for interim server certificates.
3. **Deploy Hybrid Post-Quantum KEM:** Enable `X25519MLKEM768` (or `SecP384r1MLKEM1024` where supported) on TLS 1.3 load balancers, reverse proxies, and OpenSSL 3.5+/4.0 servers.

---

## 5. Why does static RSA key exchange appear in an Elliptic Curve audit?

When a TLS 1.2 server accepts static RSA cipher suites (such as `AES256-GCM-SHA384` without `ECDHE` or `DHE`), it can silently fall back to static RSA during curve probes—eliminating **Perfect Forward Secrecy (PFS)**.

Without PFS, any adversary recording traffic today can decrypt past sessions later. Both starter scripts explicitly detect TLS 1.2 static RSA fallbacks and flag them as **`FAIL`**.

---

## 6. How do I interpret the starter script verdicts and exit codes?

Both [check-tls-ec.sh](../check-tls-ec.sh) and [Check-TlsEc.ps1](../Check-TlsEc.ps1) use identical exit codes for CI/CD pipelines and scheduled audits:

| Verdict | Exit Code | Meaning | Recommended Action |
| :--- | :---: | :--- | :--- |
| **`PASS`** | `0` | Supports Hybrid PQC (`X25519MLKEM768`) or `P-384`/`P-521` with no weak curves, no static RSA, and a healthy certificate. | Monitor and maintain. |
| **`MIGRATE`** | `1` | No critical flaws, but relies on 256-bit ECC (`P-256` / `X25519`) for key exchange or certificate signing. | Add to PQC / `P-384` migration backlog. |
| **`FAIL`** | `2` | Weak legacy curve accepted, static RSA (no PFS), weak/expired/SHA-1 cert, untrusted cert (without `--insecure`), or handshake failure. | Remediate immediately. |
| **`USAGE`** | `3` | Invalid CLI arguments or missing `openssl` (Bash). | Fix invocation or install OpenSSL. |

---

## 7. Do the starter scripts require OpenSSL? How do they achieve high confidence without it?

**No.** Both starter scripts now perform **direct RFC 8446 / RFC 5246 raw-socket TLS wire probing** with zero OpenSSL dependency:

- **PowerShell ([Check-TlsEc.ps1](../Check-TlsEc.ps1)):** Uses pure `.NET TcpClient` + `NetworkStream` to send pinned `ClientHello` frames and read exact 2-byte `NamedGroup` IDs directly from the server's `HelloRetryRequest`/`ServerHello` `key_share` (`0x0033`) in TLS 1.3 or `ServerKeyExchange` (`ECParameters`) in TLS 1.2, plus native `.NET SslStream` + `X509Chain` inspection of every certificate in the chain. Works out of the box on Windows PowerShell 5.1, PowerShell 7+, Linux, and macOS.
- **Bash ([check-tls-ec.sh](../check-tls-ec.sh)):** Automatically cascades across three backends (or select manually with `--backend`):
  1. `wire` *(default when `python3` is installed)* — Python 3 standard library only (no `openssl`, no `pip` packages): raw-socket TLS 1.3/1.2 wire prober + stdlib DER OID certificate inspector.
  2. `openssl` — Falls back to `openssl s_client` + `openssl x509` if `python3` is absent.
  3. `bash-tcp` — Pure Bash `/dev/tcp` + `od` raw `ClientHello` prober for minimal containers that have **neither** `openssl` **nor** `python3`.

### How the EC Detection Confidence Score Works

Each run reports `EC Detected` (`YES`/`NO`), an explicit **Confidence Score (0–100%)**, and every surface where Elliptic Curve cryptography appeared:

| Signal | Weight | What It Proves |
| :--- | :---: | :--- |
| **Direct Wire `NamedGroup` Confirmation** | `+45%` | Server returned an explicit EC/Hybrid group ID in TLS 1.3 `key_share` (`0x0033`) or TLS 1.2 `ServerKeyExchange`. |
| **X.509 Certificate / Chain Inspection** | `+30%` | Leaf (and intermediate CAs in PowerShell) inspected for EC/EdDSA public keys (`P-256`, `P-384`, `P-521`, `Ed25519`, `<256-bit`) and ECDSA/EdDSA signatures. |
| **Non-PFS Fallback Probes** | `+15%` | Dedicated TLS 1.2 `TLS_RSA_*` and `TLS_ECDH_*` wire probes checked for static RSA and static ECDH. |
| **Hybrid PQC+ECC Wire Probes** | `+10%` | Tested `X25519MLKEM768` (`0x11ec`), `SecP384r1MLKEM1024` (`0x11ed`), and `SecP256r1MLKEM768` (`0x11eb`) directly on the wire. |

Scores $\ge 85\%$ report **`HIGH`**, $55\text{–}84\%$ report **`MEDIUM`** (for example, `bash-tcp` wire-only mode without cert parsing), and $<55\%$ report **`LOW`**.

---

## 8. Can I run these scripts safely against production servers?

**Yes.** The starter scripts perform standard, read-only TLS `ClientHello` handshakes and immediately close each connection. They do not send malformed packets, do not exploit vulnerabilities, and do not modify server state.

Use `--insecure` (Bash) or `-Insecure` (PowerShell) only for internal lab or management hosts with self-signed certificates.

---

## 9. Which tool in this repository should I use?

| Goal | Tool | Runtime |
| :--- | :--- | :--- |
| Quick single-host posture check on Linux/macOS | [check-tls-ec.sh](../check-tls-ec.sh) | Bash (zero OpenSSL) |
| Quick single-host posture check on Windows/Cross-platform | [Check-TlsEc.ps1](../Check-TlsEc.ps1) | PowerShell 5.1 / 7+ (zero OpenSSL) |
| Python single-host curve + cert probe | [tools/tls_p256_probe.py](../tools/tls_p256_probe.py) | Python 3 + `cryptography` |
| Verify local crypto library rejects invalid-curve / infinity points | [tools/p256_keycheck.py](../tools/p256_keycheck.py) | Python 3 + `cryptography` |
| Discover and audit an entire LAN subnet (`/24`) with Markdown reports | [tools/lan_tls_scanner.py](../tools/lan_tls_scanner.py) | Python 3 + `nmap` + OpenSSL |
| Automated Domain-wide (e.g. *.scotiabank.com) Audit | [tools/scotiabank_orchestrator.py](../tools/scotiabank_orchestrator.py) | Python 3 + `dnspython` + `requests` |

---

## 10. What are the key deprecation and PQC timelines?

```mermaid
flowchart LR
    M1["Dec 2026\nNSA PP-26-4956\nFlags P-256 & X25519"] --> M2["Jan-Mar 2027\nCNSA 2.0 Buying Mandate\n& P-256 Distrust Begins"]
    M2 --> M3["Dec 2030\nEO 14412 PQC Key\nEstablishment & RSA-2048 Deprecation"]
    M3 --> M4["Dec 2031\nEO 14412 PQC\nSignatures Mandate"]
    M4 --> M5["2035\nNIST Classical RSA/ECC\nFull Sunset"]

    style M1 fill:#1e293b,stroke:#f59e0b,color:#ffffff
    style M2 fill:#1e293b,stroke:#ef4444,color:#ffffff
    style M3 fill:#1e293b,stroke:#38bdf8,color:#ffffff
    style M4 fill:#1e293b,stroke:#0ea5e9,color:#ffffff
    style M5 fill:#1e293b,stroke:#10b981,color:#ffffff
```

---

## 11. How do I perform a domain-wide audit (e.g., *.scotiabank.com)?

Use the [scotiabank_orchestrator.py](../tools/scotiabank_orchestrator.py) tool. 

This tool automates the transition from "passive discovery" to "active audit" by:
1. Finding all subdomains via Certificate Transparency (CT) logs.
2. Filtering out Akamai-protected hosts (which are generally hardened and outside the immediate scope of manual remediation).
3. Running the active `tls_p256_probe.py` on all remaining "direct" hosts.

This allows security teams to quickly identify misconfigured internal app-tiers, legacy IIS servers, or unhardened load balancers that may still be supporting weak curves or non-PFS key exchange.
