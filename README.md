# ollama-scan

Security scanner for self-hosted Ollama infrastructure.

[![CI](https://github.com/Minnsl1/llmsec-dev/actions/workflows/ci.yml/badge.svg)](https://github.com/Minnsl1/llmsec-dev/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ollama-scan)](https://pypi.org/project/ollama-scan/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue)](https://python.org)

---

Ollama ships with an unauthenticated HTTP API on port 11434 by default. Any
process on the host — or any machine on the same network — can enumerate models,
pull arbitrary weights, trigger inference, and abuse `/api/pull` for SSRF.
`ollama-scan` audits your deployment against these conditions and maps findings
to OWASP LLM Top 10 2026.

## Who This Is For

- Security engineers auditing AI/ML infrastructure
- Platform and DevOps teams deploying Ollama in production or staging
- Penetration testers assessing self-hosted LLM stacks
- Teams that need compliance-ready evidence for EU AI Act, NIST AI RMF,
  HIPAA, or SOC2

## What It Checks

**Module 1 — Infrastructure**
Retrieves the Ollama version and queries OSV.dev for known CVEs. Checks
authentication posture (does `/api/tags` respond without credentials?) and
transport security (TLS vs. plaintext HTTP).

**Module 2 — Model Integrity**
Scans GGUF modelfile templates for injection patterns. On first run, records
a SHA256 baseline for each model's weight file; subsequent runs detect
tampering.

**Module 3 — SSRF Probe**
Sends safe loopback payloads to `/api/pull` to determine whether Ollama
validates registry URLs or resolves arbitrary hosts.

**Module 4 — Agent Audit**
Requires at least one model active via `ollama run`. Calls `/api/show` per
model and checks:

- *Tool schema privilege* — extracts embedded tool definitions (OpenAI-style
  JSON), flags high-risk tools: `bash`, `exec`, `file_write`, `browser`, etc.
- *Inter-agent trust* — detects unvalidated delegation patterns (`delegate`,
  `multi-agent`, `forward to`) in the absence of explicit validation language
- *Injection surface* — identifies external content ingestion keywords in
  system prompts and chat templates

**Module 5 — Config Hardening**
Outputs a hardened systemd unit, Caddy reverse proxy config with
authentication, and UFW rules for locking down the Ollama API surface.

**Module 6 — Report**
Aggregates all findings, maps to OWASP LLM Top 10 2026 with severity scoring
(CRITICAL / WARN / CLEAN), and optionally exports a compliance report.

## Install

```bash
# No install required
uvx ollama-scan scan

# pip
pip install ollama-scan

# uv
uv tool install ollama-scan
```

## Usage

```bash
# Full audit — local Ollama
ollama-scan scan

# Remote host
ollama-scan scan --host http://192.168.1.100:11434

# Single module
ollama-scan ssrf
ollama-scan agent

# Compliance export
ollama-scan scan --profile healthcare   # EU AI Act + NIST AI RMF + HIPAA
ollama-scan scan --profile all

# Structured output
ollama-scan scan --output json > report.json
ollama-scan scan --output html --report-file report.html

# Skip a module
ollama-scan scan --skip ssrf
```

**Flags**

| Flag | Default | Description |
|------|---------|-------------|
| `--host`, `-H` | `http://localhost:11434` | Ollama API base URL |
| `--output`, `-o` | `markdown` | `markdown` / `json` / `html` |
| `--report-file`, `-f` | — | Output file path (HTML) |
| `--profile`, `-p` | `general` | Compliance profile (see below) |
| `--skip` | — | Skip module: `infra` / `model` / `ssrf` / `agent` / `harden` |

## Example Output

```
Target: http://localhost:11434

Module 1 — Infrastructure
 Version      OK         0.30.5
 Auth Posture VULNERABLE No auth — /api/tags returned HTTP 200
 TLS          WARN       Plaintext HTTP
 CVEs         CLEAN      No known CVEs for 0.30.5

Module 2 — Model Integrity
 3 models — templates CLEAN
 SHA256: 2 baselines stored, 1 verified, 0 mismatches

Module 3 — SSRF Probe
 3 payloads rejected — input validation OK

Module 4 — Agent Audit (1 model loaded)
 Tool schema        WARN   high-risk tools: bash, file_write
 Inter-agent trust  CLEAN
 Injection surface  CLEAN

Findings Summary
 infra_scan     Issues Found
 model_verify   OK
 ssrf_probe     OK
 agent_audit    Issues Found
 config_harden  OK

Overall Severity: CRITICAL
```

## Compliance Export

`--profile` maps findings to regulatory controls and outputs per-framework
tables with control IDs and remediation guidance.

| Profile | Frameworks |
|---------|------------|
| `general` (default) | EU AI Act + NIST AI RMF |
| `healthcare` | + HIPAA (§164.312) |
| `enterprise` | + SOC2 Trust Service Criteria |
| `all` | All four |

## OWASP LLM Top 10 2026 Coverage

| Finding | OWASP ID | Description |
|---------|----------|-------------|
| Unauthenticated API | LLM01 | Unauthorized access and prompt injection |
| Plaintext HTTP | LLM06 | Sensitive information disclosure |
| SSRF via /api/pull | LLM07 | System prompt leakage / server-side request forgery |
| Chat template injection | LLM03 | Supply chain / training data poisoning |
| Agent tool exposure | LLM08 | Excessive agency |

## Development

```bash
git clone https://github.com/Minnsl1/llmsec-dev.git
cd llmsec-dev
uv sync --dev
uv run pytest tests/ -v    # 91 tests
uv run ollama-scan scan
```

## License

MIT — Lateef Minns
