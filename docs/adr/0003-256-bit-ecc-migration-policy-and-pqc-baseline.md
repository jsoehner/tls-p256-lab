# ADR-0003: 256-Bit ECC Migration Policy & Hybrid PQC Baseline

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Following NSA Advisory **PP-26-4956** (Dec 2, 2026), EO 14412, NISTIR 8547, and organizational policy (`ADR-015` / `okf:enterprise_production_security_hardening_standard`), 256-bit elliptic curves (`P-256`, `X25519`, `secp256k1`) are flagged for replacement, while `P-384` and `P-521` remain sanctioned interim curves alongside Hybrid Post-Quantum KEM (`X25519MLKEM768`, `SecP384r1MLKEM1024`). However, flagging `P-256` with the same severity as broken `secp160r1` or static RSA causes alert fatigue and panic rotations.

## Decision

Adopt a three-tier posture classification:

- **`FAIL` (exit `2`):** Immediate remediation items—weak legacy curves (`P-224`, `P-192`, `secp160r1`, `sect163k1`), Static RSA or Static ECDH (no PFS), expired/untrusted certs, SHA-1/MD5 signatures, or RSA < 2048-bit / EC < 256-bit keys.
- **`MIGRATE` (exit `1`):** No critical flaws, but the endpoint uses 256-bit ECC (`P-256`, `X25519`, `secp256k1`) for key exchange or certificate signing without completing migration to Hybrid PQC + $\ge$384-bit ECC.
- **`PASS` (exit `0`):** Strong interim (`P-384`/`P-521`/`X448`) or Hybrid PQC (`X25519MLKEM768`/`SecP384r1MLKEM1024`) with no weak curves, no non-PFS fallbacks, and a healthy certificate.

## Consequences

- Teams can immediately block `FAIL` findings in CI/CD while tracking `MIGRATE` endpoints in a structured PQC migration backlog.
