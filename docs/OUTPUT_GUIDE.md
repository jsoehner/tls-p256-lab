# Output & Verdict Guide — How to Read Every Section

![Understanding the Output & EC Confidence Score](images/ec-confidence-and-output-guide.png)

Both [check-tls-ec.sh](../check-tls-ec.sh) and [Check-TlsEc.ps1](../Check-TlsEc.ps1) print the same four-section report (plus optional `--json` / `-AsJson` output for automation) and return identical exit codes.

---

## Annotated Sample Output

```text
=== TLS Elliptic Curve Posture & Confidence Check ===
Target  : 127.0.0.1:8443
Backend : wire (Python 3.15.3 stdlib — zero OpenSSL)
Verify  : disabled (--insecure)

[1/4] Baseline Handshake & Certificate Hygiene
  Protocol   : TLSv1.3
  Cipher     : TLS_AES_256_GCM_SHA384
  Cert Key   : EC P-256 (secp256r1) (256-bit)
  Cert Sig   : ecdsa-with-SHA256

[2/4] Raw-Wire Elliptic Curve & Hybrid PQC Probes (RFC 8446 / 5246)
  [PQC     ] X25519MLKEM768 (PQC)      TLSv1.3 TLS_AES_128_GCM_SHA256 [wire:TLS1.3-HRR-key_share]
  [PQC     ] SecP384r1MLKEM1024 (PQC)  TLSv1.3 TLS_AES_128_GCM_SHA256 [wire:TLS1.3-HRR-key_share]
  [ACCEPTED] P-384 (secp384r1)         TLSv1.3 TLS_AES_128_GCM_SHA256 [wire:TLS1.3-HRR-key_share]
  [ACCEPTED] P-521 (secp521r1)         TLSv1.3 TLS_AES_128_GCM_SHA256 [wire:TLS1.3-HRR-key_share]
  [MIGRATE ] P-256 (secp256r1)         TLSv1.3 TLS_AES_128_GCM_SHA256 [wire:TLS1.3-HRR-key_share]
  [MIGRATE ] X25519                    TLSv1.3 TLS_AES_128_GCM_SHA256 [wire:TLS1.3-HRR-key_share]
  [REJECTED] secp160r1 (weak)
  [REJECTED] Static RSA (no PFS)       blocked
  [REJECTED] Static ECDH (no PFS)      blocked

[3/4] Elliptic Curve Detection & Confidence
  EC Detected : YES
  Confidence  : HIGH (100%)
  EC Surfaces :
    - Leaf Cert Signature (ecdsa-with-SHA256)
    - Leaf Cert Key (EC P-256 (secp256r1) (256-bit))
    - Hybrid PQC+ECC Key Exchange (X25519MLKEM768 (PQC) via wire:TLS1.3-HRR-key_share)
    - 256-bit EC Key Exchange (P-256 (secp256r1) on TLSv1.3 via wire:TLS1.3-HRR-key_share)
  Evidence    : +30% X.509 DER certificate inspected via stdlib OID parser
  Evidence    : +45% Direct wire NamedGroup confirmation (8 group(s) proven via ServerHello/HRR/SKE)
  Evidence    : +15% Non-PFS fallback probes completed (Static RSA & Static ECDH)
  Evidence    : +10% Hybrid PQC+ECC wire probes executed (X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768)

[4/4] Posture Summary
  [MIGRATE] Certificate uses 256-bit EC key (P-256 (secp256r1)) — plan migration to P-384 or ML-DSA

Verdict: MIGRATE (exit 1) — No critical flaws, but 256-bit ECC migration action needed.
```

---

## Section-by-Section Reference

### `[1/4]` Baseline Handshake & Certificate Hygiene
Shows what a normal TLS client negotiates by default and inspects the presented X.509 certificate (and intermediate CA chain in PowerShell):
- **Protocol & Cipher:** Flags TLS $\le 1.2$ ciphers lacking `ECDHE` or `DHE` as `FAIL` (no forward secrecy).
- **Cert Key:** Flags EC keys $<256$-bit and RSA keys $<2048$-bit as `FAIL`; flags 256-bit EC keys (`P-256`, `secp256k1`) as `MIGRATE`; notes `RSA-2048` as an interim stopgap.
- **Cert Sig & Expires:** Flags `SHA-1`/`MD5` signatures and expired certificates as `FAIL`.

### `[2/4]` Raw-Wire Elliptic Curve & Hybrid PQC Probes
Each line reports a single pinned RFC 8446 / RFC 5246 raw-socket `ClientHello` probe:

| Tag | Meaning |
| :--- | :--- |
| **`[PQC]`** | Server accepted a Hybrid Post-Quantum + ECC key-share group (`X25519MLKEM768`, `SecP384r1MLKEM1024`, or `SecP256r1MLKEM768`). |
| **`[ACCEPTED]`** | Server accepted a strong interim curve (`P-384`, `P-521`, or `X448`). |
| **`[MIGRATE]`** | Server accepted a 256-bit curve (`P-256`, `X25519`, or `secp256k1`) flagged for replacement under NSA PP-26-4956 / `ADR-015`. |
| **`[WEAK]`** | Server accepted a weak legacy curve (`P-224`, `P-192`, `secp160r1`, or `sect163k1`) — triggers `FAIL`. |
| **`[REJECTED]`** | Server declined the group (expected and healthy for weak curves, Static RSA, and Static ECDH). |

#### Wire Proof Badges
- **`[wire:TLS1.3-HRR-key_share]`** — Server echoed the exact 2-byte `NamedGroup` ID in a TLS 1.3 `HelloRetryRequest` `key_share` (`0x0033`) extension.
- **`[wire:TLS1.2-ServerKeyExchange]`** — Server sent an explicit `ECCurveType.named_curve (0x03)` + 2-byte `NamedCurve` ID inside its TLS 1.2 `ServerKeyExchange` message.

### `[3/4]` Elliptic Curve Detection & Confidence
Answers the question: *"Is this host using elliptic curve cryptography anywhere in its TLS handshake or certificate chain, and how sure are we?"*

- **`EC Detected`:** `YES` if any elliptic-curve primitive appeared in key exchange, hybrid KEM, static ECDH, leaf cert key/signature, or intermediate CA chain; `NO` otherwise.
- **`Confidence`:** Weighted 0–100% score (`HIGH` $\ge 85\%$, `MEDIUM` $55\text{–}84\%$, `LOW` $<55\%$).
- **`EC Surfaces`:** Concrete list of every layer where elliptic curve cryptography was observed.

### `[4/4]` Posture Summary & Exit Codes

| Verdict | Exit Code | CI/CD Policy Recommendation |
| :--- | :---: | :--- |
| **`PASS`** | `0` | Allow deployment. |
| **`MIGRATE`** | `1` | Warn and log to your PQC / `P-384` migration backlog. |
| **`FAIL`** | `2` | Block deployment or open a high-priority remediation ticket. |
| **`USAGE`** | `3` | Fix CLI arguments or runtime prerequisites. |

---

## Automation & JSON Output

Use `--json` (Bash) or `-AsJson` (PowerShell) to feed CBOM inventories or CI/CD gates:

```bash
# Bash: extract verdict, EC detection, and confidence score with jq
./check-tls-ec.sh example.com --json | jq '{target, verdict, ec_detected, confidence_level, confidence_score}'
```

```powershell
# PowerShell: parse structured report object directly
$r = ./Check-TlsEc.ps1 -HostName example.com -AsJson | ConvertFrom-Json
"$($r.Target): $($r.Verdict) | EC=$($r.EcDetected) | Confidence=$($r.ConfidenceLevel) ($($r.ConfidenceScore)%)"
```
