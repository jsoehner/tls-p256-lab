# ADR 0004: Scotiabank TLS Posture Orchestration Workflow

## Status
Proposed

## Context
The project previously contained individual tools for TLS auditing (`tls_p256_probe.py`) and LAN scanning (`lan_tls_scanner.py`). However, it lacked an integrated workflow to perform targeted, automated audits of specific external domains (e.g., `scotiabank.com`) following the pattern of:
1. Discovery (Subdomains)
2. Classification (Akamai/Non-Akamai)
3. Focused Auditing (TLS/EC posture)

The previous `scotiabank-public-tls-scan` report was a manual/one-off observation. There was a need for a repeatable, programmatic orchestrator to perform "active" enumeration that was previously deemed out of scope.

## Decision
We will implement `tools/scotiabank_orchestrator.py`. This tool will integrate `crt.sh` discovery, `dnspython` for Akamai-based CNAME filtering, and the existing `tls_p256_probe.py` for the actual cryptographic audit.

## Consequences

### Positive
- **Repeatability**: Security teams can run the same audit periodically to detect configuration drift.
- **Focus**: Automates the filtering of Akamai-protected hosts, ensuring engineering resources are focused on "unprotected" or direct-IP infrastructure.
- **Automation**: Reduces the manual effort required to translate "passive discovery" into "active verification".

### Negative
- **Dependency on Third-party APIs**: Relies on `crt.sh` availability and `requests` for web access.
- **Rate Limiting**: Automated scanning of large domains may trigger rate limits on CT log providers or target infrastructure.

## Compliance
This tool adheres to the `okf:enterprise_production_security_hardening_standard` by providing a mechanism to validate the transition from 256-bit ECC to P-384/Hybrid PQC.
