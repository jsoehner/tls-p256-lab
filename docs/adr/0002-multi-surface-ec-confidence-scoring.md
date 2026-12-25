# ADR-0002: Multi-Surface EC Detection & Confidence Scoring

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Checking only a single baseline TLS handshake can miss Elliptic Curve cryptography—for example, a server with an RSA certificate that negotiates ECDHE key exchange, or a server with an ECDSA intermediate CA in its chain. Conversely, a wire-only fallback without certificate inspection cannot prove whether the certificate uses ECDSA.

## Decision

Evaluate Elliptic Curve exposure across **four weighted evidence surfaces** and emit an explicit `EC Detected` boolean, a `Confidence` rating (`HIGH` $\ge 85\%$, `MEDIUM` $55\text{–}84\%$, `LOW` $< 55\%$), and an itemized `EC Surfaces` list:

| Evidence Signal | Weight |
| :--- | :---: |
| Direct wire `NamedGroup` confirmation (`ServerHello`/`HRR`/`SKE`) | `+45%` |
| X.509 certificate / chain key & signature inspection | `+30%` |
| Dedicated non-PFS fallback probes (`TLS_RSA_*` & `TLS_ECDH_*`) | `+15%` |
| Hybrid PQC+ECC wire probes (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`) | `+10%` |

Standardize exit codes across Bash and PowerShell: `0 = PASS`, `1 = MIGRATE`, `2 = FAIL`, `3 = USAGE`.

## Consequences

- Operators and CI/CD pipelines can distinguish high-confidence wire proof from partial fallback scans.
- JSON output (`--json` / `-AsJson`) exposes every surface and evidence signal for automated CBOM aggregation.
