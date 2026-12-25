# Problem Statement: TLS Elliptic Curve Weakness & Posture Evaluation

![TLS Elliptic Curve Risk: Three Layers of Weakness](images/tls-ec-problem-statement.png)

## Executive Summary

Most production HTTPS endpoints negotiate 256-bit elliptic curves (`P-256` / `secp256r1` and `X25519`). Those curves face three distinct risk classes: **implementation flaws**, **legacy downgrade configurations**, and **accelerated 256-bit deprecation** triggered by December 2026 cryptographic disclosures and post-quantum transition mandates.

Security teams need a fast, repeatable way to separate immediate failures from planned migrations. This lab documents the threat model and ships zero-friction starter scripts in Bash ([check-tls-ec.sh](../check-tls-ec.sh)) and PowerShell ([Check-TlsEc.ps1](../Check-TlsEc.ps1)) alongside deep Python audit harnesses in `tools/`.

---

## The Three Layers of Elliptic Curve Risk

### 1. Implementation Flaws (Immediate Exploitation Risk)

Elliptic Curve Diffie-Hellman (ECDH) security depends on strict public-key validation. When a TLS library accepts a peer key without verifying it lies on the negotiated curve, an attacker can mount an **invalid-curve attack**:

- The attacker sends a public key $(x, y)$ that lies on a weak *twisted* curve ($y^2 = x^3 + ax + b' \pmod p$ where $b' \neq b$).
- Because standard scalar multiplication formulas omit $b$, an unvalidated implementation computes the shared secret on the attacker's curve.
- The attacker confines the result to small subgroups and recovers private key bits across repeated handshakes.

P-256 itself has cofactor $h = 1$, so every valid on-curve point has prime order $n$ ($n \cdot P = \mathcal{O}$). Small-subgroup confinement does not apply to valid P-256 points; the real-world failure mode is **skipping on-curve or point-at-infinity validation**. Run `python3 tools/p256_keycheck.py` to test a local cryptographic library against these malformed inputs.

```mermaid
sequenceDiagram
    participant Attacker
    participant VulnerableTLS as "Unvalidated TLS Server"
    participant HardenedTLS as "Validated TLS Server"

    Note over Attacker,HardenedTLS: Invalid-Curve Attack vs. Proper Point Validation
    Attacker->>VulnerableTLS: ClientKeyExchange (point on twisted curve b' != b)
    VulnerableTLS--xVulnerableTLS: Skips y^2 = x^3 + ax + b check
    VulnerableTLS->>Attacker: Computes ECDH on attacker's weak curve (key leak)

    Attacker->>HardenedTLS: ClientKeyExchange (point on twisted curve b' != b)
    HardenedTLS->>HardenedTLS: Verifies on-curve equation & non-infinity
    HardenedTLS->>Attacker: TLS Alert: illegal_parameter (handshake aborted)
```

### 2. Legacy Configurations & Harvest-Now-Decrypt-Later

Before worrying about advanced cryptanalysis, audit the configuration flaws attackers exploit first:

- **Static RSA key exchange (`TLS_RSA_*`)**: Offers no Perfect Forward Secrecy (PFS). If an adversary records encrypted traffic today and obtains or breaks the server's private key later, every recorded session decrypts.
- **Weak legacy curves (`secp128r1`, `secp160r1`)**: Fall below modern classical security margins. Servers must reject them.
- **Deprecated protocols (`TLS 1.0`, `TLS 1.1`) & weak certificates**: Expired certificates, SHA-1 signatures, and RSA-1024 keys (where AI-assisted attacks lowered factoring costs in late 2026) break trust immediately.

### 3. 256-Bit Curve Deprecation & Post-Quantum Transition

On December 2, 2026, NSA Advisory **PP-26-4956** (*Immediate Actions to Push Toward Post-Quantum*) directed National Security Systems to accelerate migration away from 256-bit elliptic curves following frontier AI cryptography disclosures:

- The advisory's inventory flags **every elliptic curve except `P-384` and `P-521`**, placing `P-256` and `X25519` on the replacement list.
- Browser and OS distrust schedules for `ECDSA-P256` begin in early 2027 (Windows Feb 2027; Chrome/Edge Mar 2027), alongside CNSA 2.0 procurement mandates (Jan 2027) and EO 14412 deadlines (2030 for key establishment, 2031 for signatures).
- Per organizational policy (`ADR-015` / `okf:enterprise_production_security_hardening_standard`), new deployments enforce a **$\ge$384-bit classical ECC floor** (`P-384` / `P-521`) strictly as an interim bridge while adopting **Hybrid Post-Quantum KEM (`X25519MLKEM768` / `ML-KEM-1024`)** and **ML-DSA**.

![TLS Elliptic Curve Posture Spectrum & Migration Path](images/ec-curve-posture-spectrum.png)

---

## What Is *Not* Broken (Avoid Panic Rotations)

Panic-driven rotations cause outages and human error. Keep these facts straight:

| Technology | Status | Guidance |
| :--- | :--- | :--- |
| **`P-384` / `P-521`** | Sanctioned interim classical curves | Keep enabled as the transitional classical floor alongside TLS 1.3. |
| **NIST PQC (`ML-KEM`, `ML-DSA`)** | Not broken (quantum lattice attacks remain theoretical) | Roll out **hybrid** key shares (`X25519MLKEM768`) with algorithm agility. |
| **`AES-256` / `SHA-384`** | Out of scope of asymmetric disclosures | Continue using `AES-256-GCM` and `SHA-384`/`SHA-512`. |
| **`RSA-2048`** | Scheduled deprecation (post-2030), not broken today | Treat as a stopgap; rotate to `RSA-3072`, `P-384`, or `ML-DSA` on planned cycles. |

---

## How the Starter Scripts Evaluate Posture (Zero OpenSSL Required)

![Starter Script TLS Elliptic Curve Evaluation Flow](images/tls-ec-audit-workflow.png)

Both [check-tls-ec.sh](../check-tls-ec.sh) (Bash) and [Check-TlsEc.ps1](../Check-TlsEc.ps1) (PowerShell) run **without OpenSSL** by sending pinned RFC 8446 / RFC 5246 raw-socket `ClientHello` frames and reading the server's exact 2-byte `NamedGroup` ID directly from TLS 1.3 `HelloRetryRequest`/`ServerHello` `key_share` (`0x0033`) or TLS 1.2 `ServerKeyExchange`. They combine wire proof with certificate-chain key/signature inspection and dedicated Static RSA (`TLS_RSA_*`) / Static ECDH (`TLS_ECDH_*`) probes to produce an **EC Detection Confidence Score (0–100%)** alongside three deterministic verdicts:

```mermaid
flowchart TD
    Start["Target Endpoint (host:port)"] --> Handshake{"TLS Handshake\nSucceeds?"}
    Handshake -- No --> Fail["FAIL (Exit 2)\nImmediate Remediation"]
    Handshake -- Yes --> HardChecks{"Weak Curve, Static RSA,\nExpired/Weak Cert, or SHA-1?"}
    HardChecks -- Yes --> Fail
    HardChecks -- No --> PqcCheck{"Hybrid PQC (X25519MLKEM768)\nor P-384/P-521 Only?"}
    PqcCheck -- "Yes (No 256-bit fallback)" --> Pass["PASS (Exit 0)\nStrong / Target Posture"]
    PqcCheck -- "No (256-bit ECC P-256/X25519 active)" --> Migrate["MIGRATE (Exit 1)\nPlan P-384 / Hybrid ML-KEM Upgrade"]

    style Fail fill:#7f1d1d,stroke:#ef4444,color:#ffffff
    style Migrate fill:#78350f,stroke:#f59e0b,color:#ffffff
    style Pass fill:#064e3b,stroke:#10b981,color:#ffffff
```

## Next Steps

1. Run the [Bash starter script](../check-tls-ec.sh) or [PowerShell starter script](../Check-TlsEc.ps1) against your endpoints.
2. Read the [FAQ](FAQ.md) for practical remediation answers and exit-code integration.
3. For subnet-wide discovery and protocol/cipher enumeration, use [tools/lan_tls_scanner.py](../tools/lan_tls_scanner.py).
