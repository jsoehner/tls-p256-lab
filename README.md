# tls-p256-lab — Zero-OpenSSL TLS Elliptic Curve Posture & Confidence Auditor

Cross-platform starter kit and research harness for auditing Elliptic Curve key exchange (`P-256`, `X25519`, `P-384`, `P-521`, `X448`), weak legacy curves (`P-224`, `P-192`, `secp160r1`, `sect163k1`), non-PFS fallbacks (`Static RSA` / `Static ECDH`), certificate chains, and Hybrid Post-Quantum KEM (`X25519MLKEM768`, `SecP384r1MLKEM1024`) across TLS 1.2 and TLS 1.3 endpoints.

Both root runners ([check-tls-ec.sh](check-tls-ec.sh) and [Check-TlsEc.ps1](Check-TlsEc.ps1)) run **without OpenSSL** by sending direct RFC 8446 / RFC 5246 raw-socket `ClientHello` frames and combining wire-level `NamedGroup` proof with certificate-chain inspection to report an explicit **Elliptic Curve Detection & Confidence Score (0–100%)**.

![TLS Elliptic Curve Posture Spectrum & Migration Path](docs/images/ec-curve-posture-spectrum.png)

---

## Where to Use This Project

| Environment | Runner | Dependencies | Typical Confidence |
| :--- | :--- | :--- | :---: |
| **Windows 10/11 & Server (PS 5.1 / 7+)** | [`Check-TlsEc.ps1`](Check-TlsEc.ps1) | None (native `.NET TcpClient` + `SslStream`) | `HIGH (100%)` |
| **Linux / macOS / WSL** | [`check-tls-ec.sh`](check-tls-ec.sh) | Python 3 stdlib (`wire` backend — no OpenSSL, no `pip`) | `HIGH (100%)` |
| **Minimal Containers / Air-Gapped Bastions** | [`check-tls-ec.sh`](check-tls-ec.sh) `--backend bash-tcp` | Pure Bash `/dev/tcp` + `od` (no OpenSSL, no Python) | `MEDIUM (65%)` |
| **CI/CD Pipelines & CBOM Audits** | Either runner with `--json` / `-AsJson` | Deterministic exit codes (`0`/`1`/`2`) | `HIGH (100%)` |
| **Subnet-Wide LAN Audits (`/24`)** | [`tools/lan_tls_scanner.py`](tools/lan_tls_scanner.py) | Python 3 + `nmap` + OpenSSL | Full Markdown reports |

---

## Quickstart

### Bash (Linux / macOS / WSL / Minimal Containers)

```bash
# Audit a public HTTPS endpoint (auto-selects zero-OpenSSL wire backend)
./check-tls-ec.sh example.com

# Audit an internal or self-signed server and emit JSON
./check-tls-ec.sh localhost 8443 --insecure --json

# Force pure Bash /dev/tcp mode (zero OpenSSL, zero Python)
./check-tls-ec.sh localhost 8443 --insecure --backend bash-tcp
```

### TLS Orchestration (Domain-wide Audit)

```bash
# Run the Scotiabank orchestrator to automate discovery, Akamai filtering, and TLS auditing
python3 tools/scotiabank_orchestrator.py scotiabank.com --out reports/scotiabank_full_audit.md
```

### PowerShell (Windows 5.1 / PowerShell 7+ / Cross-Platform)

```powershell
# Audit a public HTTPS endpoint (native .NET wire prober — zero OpenSSL)
./Check-TlsEc.ps1 -HostName example.com

# Audit an internal or self-signed server and output structured JSON
./Check-TlsEc.ps1 -HostName localhost -Port 8443 -Insecure -AsJson
```

---

## What the Output Means

![Starter Script TLS Elliptic Curve Evaluation Flow](docs/images/tls-ec-audit-workflow.png)

Every run prints four sections—**Baseline & Certificate Hygiene**, **Raw-Wire Curve & Hybrid PQC Probes**, **Elliptic Curve Detection & Confidence (`0–100%`)**, and **Posture Summary**—and returns a deterministic exit code:

| Verdict | Exit Code | Meaning | Next Step |
| :--- | :---: | :--- | :--- |
| **`PASS`** | `0` | Supports Hybrid PQC (`X25519MLKEM768`/`SecP384r1MLKEM1024`) or `P-384`/`P-521` with zero weak curves, strict PFS, and a healthy cert. | Monitor and maintain. |
| **`MIGRATE`** | `1` | No critical flaws, but relies on 256-bit ECC (`P-256` / `X25519`) for key exchange or certificate signing. | Plan `P-384` / Hybrid ML-KEM rollout. |
| **`FAIL`** | `2` | Weak legacy curve (`P-224`/`P-192`/`secp160r1`), Static RSA or Static ECDH (no PFS), weak/expired/SHA-1 cert, or handshake failure. | Remediate immediately. |
| **`USAGE`** | `3` | Invalid CLI arguments or missing runtime prerequisites. | Fix invocation. |

Read the complete annotated walkthrough, wire-proof tags, JSON schema, and confidence scoring breakdown in **[docs/OUTPUT_GUIDE.md](docs/OUTPUT_GUIDE.md)**.

---

## Documentation & Visual Guides

- **[Problem Statement & Threat Model](docs/PROBLEM_STATEMENT.md)** — The three layers of TLS elliptic-curve risk (invalid-curve implementation flaws, legacy configs/HNDL, and Dec 2026 NSA PP-26-4956 / PQC migration), Mermaid sequence & decision diagrams, and what *not* to panic-rotate.
- **[Output & Verdict Guide](docs/OUTPUT_GUIDE.md)** — Annotated sample reports, `[PQC]`/`[ACCEPTED]`/`[MIGRATE]`/`[WEAK]` tag meanings, 4-surface confidence math, and CI/CD `jq`/PowerShell recipes.
- **[Frequently Asked Questions (FAQ)](docs/FAQ.md)** — Direct answers on P-256 risk, invalid-curve vs. small-subgroup attacks, zero-OpenSSL probing, and 2026–2035 compliance timelines.

---

## Repository Layout

```text
tls-p256-lab/
├── check-tls-ec.sh             # Bash starter runner (zero-OpenSSL wire / openssl / bash-tcp)
├── Check-TlsEc.ps1             # PowerShell starter runner (zero-OpenSSL native .NET wire prober)
├── README.md                   # Project overview & quickstart
├── docs/
│   ├── PROBLEM_STATEMENT.md    # Threat model, Mermaid diagrams & migration path
│   ├── OUTPUT_GUIDE.md         # Annotated output walkthrough, confidence model & JSON guide
│   ├── FAQ.md                  # Frequently asked questions & 2026-2035 timelines
│   ├── adr/                    # Architecture Decision Records
│   └── images/                 # High-resolution dark-slate technical infographics
└── tools/
    ├── p256_keycheck.py        # Local ECDH public-key validation battery (invalid-curve / infinity)
    ├── tls_p256_probe.py       # Single-host Python curve & certificate probe
    └── lan_tls_scanner.py      # Subnet-wide (/24) HTTPS discovery & 5-module auditor
```

---

## Local End-to-End Test

Test both starter scripts safely offline against an ephemeral local P-256 TLS server:

```bash
mkdir -p testcerts
openssl ecparam -name prime256v1 -genkey -noout -out testcerts/p256.key
openssl req -new -x509 -key testcerts/p256.key -out testcerts/p256.crt \
  -days 7 -subj "/CN=localhost"

openssl s_server -accept 127.0.0.1:8443 -cert testcerts/p256.crt -key testcerts/p256.key -www &
SERVER_PID=$!

./check-tls-ec.sh 127.0.0.1 8443 --insecure
pwsh -File ./Check-TlsEc.ps1 -HostName 127.0.0.1 -Port 8443 -Insecure
python3 tools/p256_keycheck.py

kill "$SERVER_PID"
```

---

## Architecture Decisions (ADRs)

- **[ADR-0003: 256-Bit ECC Migration Policy & Hybrid PQC Baseline](docs/adr/0003-256-bit-ecc-migration-policy-and-pqc-baseline.md)** — Classifies `P-256`/`X25519` as `MIGRATE` (exit 1), `P-384`/`P-521` as the interim floor, and Hybrid ML-KEM as target state.
- **[ADR-0002: Multi-Surface EC Detection & Confidence Scoring](docs/adr/0002-multi-surface-ec-confidence-scoring.md)** — Defines the 4-surface 0–100% EC confidence rating and deterministic exit-code contract (`0`/`1`/`2`/`3`).
- **[ADR-0001: Zero-OpenSSL Raw-Wire TLS Probing](docs/adr/0001-zero-openssl-raw-wire-tls-probing.md)** — Replaces mandatory OpenSSL CLI dependency with native RFC 8446/5246 raw-socket `ClientHello`/`HRR`/`SKE` probing.

Browse the full architectural decision log in [docs/adr/README.md](docs/adr/README.md).

---

## License

Licensed under the [MIT License](LICENSE).
