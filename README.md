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
authentication posture (does `/api/tags` respond without credentials, and how
far beyond loopback is the port reachable?) and transport security (TLS vs.
plaintext HTTP, rated by target scope: plaintext is a warning whenever the
port is reachable beyond loopback). A 401/403 is reported as a protected
(*challenged*) endpoint, not an error. A 200 whose body is not recognisably
Ollama (empty, HTML, non-JSON, or JSON without `models`/`version`) is reported
as *unexpected* — never as an unauthenticated Ollama — and the target is
**Not assessed**. A CVE check without a readable version is **Not assessed**,
not clean.

**Module 2 — Model Integrity**
Scans GGUF modelfile templates for injection patterns. On first run, records
a SHA256 baseline for each model's weight file; subsequent runs detect
tampering.

**Module 3 — SSRF Probe**
Sends safe loopback payloads to `/api/pull` to determine whether Ollama
validates registry URLs or resolves arbitrary hosts. Only an Ollama-shaped
JSON error counts as evidence (a real Ollama answers `400 {"error": "invalid
model name"}`); an HTML page, empty body or other non-Ollama answer is
inconclusive. Reported as **Not assessed** (never PASS) when the target
challenges the request or no probe gave a usable answer.

**Module 4 — Agent Audit**
Requires at least one model active via `ollama run`. Calls `/api/show` per
model and checks (reported as **Not assessed** if the target requires credentials):

- *Tool schema privilege* — extracts embedded tool definitions (OpenAI-style
  JSON), flags high-risk tools: `bash`, `exec`, `file_write`, `browser`, etc.
- *Inter-agent trust* — detects unvalidated delegation patterns (`delegate`,
  `multi-agent`, `forward to`) in the absence of explicit validation language
- *Injection surface* — identifies external content ingestion keywords in
  system prompts and chat templates

**Module 5 — Config Hardening**
Reports the observed bind scope (an upper bound, not proof of external
reachability). Remediation is printed only when a finding triggered it (port
reachable beyond loopback, binding unconfirmed, open or plaintext posture);
otherwise it says no hardening actions are required for the assessed checks.
When printed: a hardened systemd unit, a Caddy bearer-auth reverse proxy
config fronting a loopback-only Ollama (the proxy itself is bound to
`127.0.0.1 ::1`; a bare `:11434` site would listen on every interface), UFW
rules, and Windows/macOS notes. Guidance follows the OS of a loopback target (Linux, Windows or macOS
blocks only); for a remote target the OS is unknown, so Linux and Windows
guidance are both shown. Ports come from the observed target: the proxy uses
the scanned port and the upstream example is the next port up — any free
loopback port works.

**Module 6 — Report**
Aggregates all findings, maps triggered or unassessed checks to OWASP LLM Top 10 2026
(entries that did not apply are omitted) with severity scoring
(CRITICAL / HIGH / MEDIUM / LOW) with the reasons behind it, reports scan
`coverage` (`full` / `partial`), and optionally exports a compliance report.
An idle Ollama with no models or no running models therefore reports
coverage `partial` (and exits 3 under `--require-full-coverage`): there was
nothing to assess, which is not the same as clean. A module that had nothing to assess (no models loaded) or got no usable data
shows as *Not assessed* / *Not applicable* — never OK — and makes coverage
`partial`; the summary table, coverage, compliance and JSON all share one
decision. Compliance output lists unassessed checks explicitly so an empty "triggered
controls" list is never read as compliant.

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

# Target behind a bearer-auth reverse proxy (e.g. Caddy in front of a loopback Ollama)
export OLLAMA_SCAN_BEARER_TOKEN=...        # preferred: keeps the token out of shell history
ollama-scan scan --host http://127.0.0.1:11434
ollama-scan scan --header "X-Api-Key: ..."  # repeatable; any header your proxy checks
```

Ollama itself has no API-key auth; `--bearer-token` / `--header` are credentials for a fronting
reverse proxy. They are sent only to the target (never to OSV), never over cleartext `http://` to a
non-loopback host unless `--allow-insecure-token`, with redirects disabled, and are never printed or
written to reports (`Credentials: supplied` only). Without a credential, a protected target is
reported as *challenged* and modules 2-4 show **Not assessed** (coverage `partial`) rather than a
false all-clear.

**Auth posture by scope**

| Observation | Result |
|-------------|--------|
| Open, reachable beyond loopback | `VULNERABLE` — CRITICAL |
| Open, loopback only | `INFO` (`unauthenticated_loopback_only`) — no severity; local processes can bypass any proxy |
| Open, scope undeterminable | `WARN` — MEDIUM |
| 401 / 403 | `ok` — protected endpoint (verified with a credential: `auth_enforced_verified`) |
| No response | unreachable — exit 2 |

Scope comes from TCP-connecting (no HTTP) to every non-loopback local address on the target port. It is
an upper bound on the bind address, not proof of external reachability (a firewall may still block it).

**Flags**

| Flag | Default | Description |
|------|---------|-------------|
| `--host`, `-H` | `http://localhost:11434` | Ollama API base URL |
| `--output`, `-o` | `markdown` | `markdown` / `json` / `html` |
| `--report-file`, `-f` | — | Output file path (HTML) |
| `--profile`, `-p` | `general` | Compliance profile (see below) |
| `--skip` | — | Skip module: `infra` / `model` / `ssrf` / `agent` / `harden` |
| `--fail-on` | `high` | Exit 1 at/above `low` / `medium` / `high` / `critical`, or `never` |
| `--header` | — | `"Name: value"` request header for a fronting proxy (repeatable) |
| `--bearer-token` | `$OLLAMA_SCAN_BEARER_TOKEN` | Bearer token for a fronting proxy |
| `--bearer-token-env` | — | Name of an env var holding the bearer token |
| `--allow-insecure-token` | off | Permit a credential over `http://` to a non-loopback host |
| `--require-full-coverage` | off | Exit 3 if any module was skipped or not assessed |

**Exit codes:** `0` ok · `1` findings at/above `--fail-on` · `2` target unreachable · `3` partial coverage (only with `--require-full-coverage`).

## Example Output

```
Target: http://192.168.1.100:11434

Module 1 — Infrastructure
 Version      OK         0.30.5
 Auth Posture VULNERABLE No auth — /api/tags returned HTTP 200 (reachable beyond loopback)
 TLS          WARN       Plaintext HTTP to a non-loopback target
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

JSON output (`--output json`) also carries `overall_severity`, `reasons`,
`coverage` / `coverage_reasons`, a per-module `module_status`
(`issues`, `assessment`: `full` | `partial` | `none` | `na`, `reason`), and a `scan` block (`target`, `credentials`:
`supplied` | `none`). stdout is pure JSON; decoration goes to stderr.

## Compliance Export

`--profile` maps findings to regulatory controls and outputs per-framework
tables with control IDs and remediation guidance.

| Profile | Frameworks |
|---------|------------|
| `general` (default) | EU AI Act + NIST AI RMF |
| `healthcare` | + HIPAA (§164.312) |
| `enterprise` | + SOC2 Trust Service Criteria |
| `all` | All four |

Findings include `auth_posture`, `tls`, `ssrf`, `template_injection`, the agent
checks, and `network_exposure` (reachable beyond loopback without verified access
control; EU AI Act Art. 15, SOC2 CC6.6). A static bearer token at a proxy is
single-factor and does not satisfy an MFA expectation (HIPAA note).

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
uv run pytest tests/ -v    # 201 tests
uv run ollama-scan scan
```

## License

MIT — Lateef Minns
