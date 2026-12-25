# ADR-0001: Zero-OpenSSL Raw-Wire TLS Probing

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Starter scripts that shell out to `openssl s_client` fail on Windows workstations, minimal Linux containers, and hardened servers where OpenSSL is absent. Furthermore, modern OS OpenSSL builds (such as OpenSSL 4.0 or RHEL/Fedora crypto-policies) often block client-side offers of weak legacy curves (`secp160r1`, `P-192`, `P-224`) or newer hybrid PQC groups, producing false negatives.

## Decision

Implement direct **RFC 8446 / RFC 5246 raw-socket TLS wire probing** in both starter scripts:

1. **PowerShell (`Check-TlsEc.ps1`):** Uses pure `.NET TcpClient` + `NetworkStream` for pinned `ClientHello` probes (with empty TLS 1.3 `key_share` to elicit exact `NamedGroup` IDs via `HelloRetryRequest`, and TLS 1.2 `ServerKeyExchange` parsing) alongside native `.NET SslStream` + `X509Chain` inspection. Zero OpenSSL required.
2. **Bash (`check-tls-ec.sh`):** Uses a 3-tier automatic backend cascade:
   - `wire` *(default)*: Python 3 standard library raw-socket wire prober + stdlib DER OID cert inspector (zero OpenSSL, zero `pip` packages).
   - `openssl`: OpenSSL fallback when `python3` is unavailable.
   - `bash-tcp`: Pure Bash `/dev/tcp` + `od` raw `ClientHello` prober for minimal environments without OpenSSL or Python.

## Consequences

- Both scripts run out of the box on Windows PowerShell 5.1+, PowerShell 7+, Linux, macOS, and minimal containers.
- Probing produces direct wire proof (`wire:TLS1.3-HRR-key_share` or `wire:TLS1.2-ServerKeyExchange`) rather than inferring group support from client-library handshakes.
