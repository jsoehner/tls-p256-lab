# Architecture Decision Records (ADRs)

This directory captures the key architectural and security design decisions behind `tls-p256-lab`.

## Index of Architectural Decisions

| ADR | Title | Status | Date | Summary |
| :--- | :--- | :--- | :--- | :--- |
| [ADR-0003](0003-256-bit-ecc-migration-policy-and-pqc-baseline.md) | 256-Bit ECC Migration Policy & Hybrid PQC Baseline | Accepted | 2026-12-25 | Classifies P-256/X25519 as `MIGRATE` (exit 1), P-384/P-521 as the interim floor, and Hybrid ML-KEM as target state per NSA PP-26-4956 and `ADR-015`. |
| [ADR-0002](0002-multi-surface-ec-confidence-scoring.md) | Multi-Surface EC Detection & Confidence Scoring | Accepted | 2026-12-25 | Introduces a 0–100% confidence score across 4 cryptographic surfaces and a deterministic exit-code contract (`0/1/2/3`). |
| [ADR-0001](0001-zero-openssl-raw-wire-tls-probing.md) | Zero-OpenSSL Raw-Wire TLS Probing | Accepted | 2026-12-25 | Replaces mandatory OpenSSL CLI dependency with native RFC 8446/5246 raw-socket `ClientHello`/`HelloRetryRequest`/`ServerKeyExchange` probing in both PowerShell and Bash. |
