# ollama-scan 🔐

> **Security scanner for self-hosted LLM infrastructure.**  
> Scan your Ollama stack. Know what's exposed. Fix it.

[![CI](https://github.com/Minnsl1/llmsec-dev/actions/workflows/ci.yml/badge.svg)](https://github.com/Minnsl1/llmsec-dev/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ollama-scan)](https://pypi.org/project/ollama-scan/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue)](https://python.org)

---

## What is this?

Most Ollama installs expose an **unauthenticated HTTP API** on port 11434 — open to anyone on the network. `ollama-scan` checks your self-hosted LLM stack for security misconfigurations and maps findings to the **OWASP LLM Top 10 2026**.

**What it checks:**
- 🔓 Auth posture — is your Ollama API exposed without authentication?
- 🔒 TLS — is inference traffic encrypted or plaintext?
- 🧬 Model integrity — chat template injection patterns in GGUF models
- 🕳️ SSRF exposure — can `/api/pull` be abused for internal network scanning?
- 🤖 Agentic risk — running models and tool exposure audit
- 🛡️ Config hardening — generates hardened systemd unit, Caddy proxy, and UFW rules

---

## Install

**Recommended (no install required):**
```bash
uvx ollama-scan scan
```

**Via pip:**
```bash
pip install ollama-scan
```

**Via uv:**
```bash
uv tool install ollama-scan
```

---

## Quick Start

```bash
# Full scan — local Ollama (default: http://localhost:11434)
ollama-scan scan

# Scan a remote host
ollama-scan scan --host http://192.168.1.100:11434

# JSON output (pipe to jq, save to file)
ollama-scan scan --output json

# Skip a module
ollama-scan scan --skip ssrf
```

---

## Commands

| Command | Description |
|---------|-------------|
| `ollama-scan scan` | Run all 6 modules — full security audit |
| `ollama-scan infra` | Infrastructure & config audit only |
| `ollama-scan model` | Model integrity check only |
| `ollama-scan ssrf` | SSRF exposure probe only |
| `ollama-scan agent` | Agentic workflow audit only |
| `ollama-scan harden` | Print hardened config templates |

**Global flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--host`, `-H` | `http://localhost:11434` | Ollama API base URL |
| `--output`, `-o` | `markdown` | Report format: `markdown` / `json` |
| `--skip` | (none) | Skip module: `infra` / `model` / `ssrf` / `agent` / `harden` |
| `--profile`, `-p` | `general` | Compliance profile: `general` / `healthcare` / `enterprise` / `all` |

---

## Example Output

```
╭─────────────────────────────────────────╮
│  ollama-scan  v1.0.2                    │
│  LLM Infrastructure Security Scanner   │
╰─────────────────────────────────────────╯

Target: http://localhost:11434

─────────────────── Module 1 — Infrastructure Scan ───────────────────
                     Infra Scan Results
 Check              Status    Detail
 ──────────────────────────────────────────────────────────────────────
 Version            OK        0.30.5
 Auth Posture       VULNERABLE  No auth required — /api/tags returned HTTP 200
 TLS                WARN      API is on plaintext HTTP — no TLS
 CVEs               CLEAN     No known CVEs

─────────────────── Module 2 — Model Verify ──────────────────────────
  Scanned 3 models — all templates CLEAN
  SHA256 integrity: 2 baselines stored, 1 verified (no tampering detected)

─────────────────── Module 3 — SSRF Probe ────────────────────────────
  /api/pull input validation: OK (rejected non-registry URL)

─────────────────── Module 4 — Agent Audit ───────────────────────────
  Running models: llama3.1:latest
  Tool schema:        WARN  — high-risk tools detected: bash, file_write
  Inter-agent trust:  CLEAN — no unvalidated delegation found
  Injection surface:  CLEAN — no external content ingestion patterns detected

─────────────────── Module 6 — Compliance Report ─────────────────────

  Findings Summary
  Module          Status
  infra_scan      ⚠ Issues Found
  model_verify    ✅ OK
  ssrf_probe      ✅ OK
  agent_audit     ⚠ Issues Found
  config_harden   ✅ OK

╭─────────────────────────────────────╮
│  Overall Severity: CRITICAL         │
╰─────────────────────────────────────╯
```

---

## OWASP LLM Top 10 2026 Coverage

| Finding | OWASP ID | Name |
|---------|----------|------|
| Unauthenticated API | LLM01 | Prompt Injection / Unauthorized Access |
| Plaintext HTTP | LLM06 | Sensitive Information Disclosure |
| SSRF via /api/pull | LLM07 | System Prompt Leakage / SSRF |
| Chat template injection | LLM03 | Training Data Poisoning / Supply Chain |
| Agent tool exposure | LLM08 | Excessive Agency |

---

## Requirements

- Python 3.14+
- Ollama running locally or accessible via network
- `uv` (optional — for `uvx` usage)

---

## Development

```bash
# Clone
git clone https://github.com/Minnsl1/llmsec-dev.git
cd llmsec-dev

# Install with dev dependencies
uv sync --dev

# Run tests
uv run pytest tests/ -v

# Run scanner against local Ollama
uv run ollama-scan scan
```

---

## Roadmap

- **v0.1** — Core scanner: infra, model, SSRF, agent, harden, report ✅
- **v0.2** — CVE lookup (OSV API), SHA256 model integrity, HTML report ✅
- **v0.3** — Agent tool schema audit, inter-agent trust check, prompt injection surface detection ✅
- **v1.0** — Compliance export: EU AI Act, NIST AI RMF, HIPAA, SOC2 ✅
- **v1.0.1** — Bug fixes: findings summary accuracy, stale message removal ✅
- **v1.0.2** — Bug fix: injection surface false positive on modelfile LICENSE text ✅

---

## License

MIT © Lateef Minns — see [LICENSE](LICENSE)
