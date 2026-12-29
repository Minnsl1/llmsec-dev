# ollama-scan

Security scanner for self-hosted Ollama infrastructure.

[![CI](https://github.com/Minnsl1/llmsec-dev/actions/workflows/ci.yml/badge.svg)](https://github.com/Minnsl1/llmsec-dev/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ollama-scan)](https://pypi.org/project/ollama-scan/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Minnsl1/llmsec-dev/blob/main/LICENSE)
[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue)](https://python.org)

---

Ollama ships with an unauthenticated HTTP API on port 11434 by default. Any
process on the host — or any machine on the same network — can enumerate models,
pull arbitrary weights, trigger inference, and abuse `/api/pull` for SSRF.
`ollama-scan` audits your deployment against these conditions and maps findings
to OWASP LLM Top 10 2026.

**Scope: Ollama only.** llama.cpp, LM Studio, vLLM and other OpenAI-compatible
servers are not supported; pointed at one, the scanner reports "not an Ollama
API" and marks the checks **Not assessed**.

## Who This Is For

- Security engineers auditing AI/ML infrastructure
- Platform and DevOps teams deploying Ollama in production or staging
- Penetration testers assessing self-hosted LLM stacks
- Teams that need compliance-ready evidence for EU AI Act, NIST AI RMF,
  HIPAA, or SOC2

## What It Checks

**Module 1 — Infrastructure**
Retrieves the Ollama version and queries OSV.dev for advisories (see
[CVE advisories](#cve-advisories)). Sends the same anonymous request to
`localhost`, `127.0.0.1` and `::1` and warns if the answers differ, which
usually means auth applies to only some host names. Checks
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
Scans GGUF modelfile templates for injection patterns. The scanner does not
hash weight files. It records the digest Ollama reports for each model
(`/api/tags`) the first time it sees the model, and later runs compare against
it, so a model that was replaced or re-pulled shows as `CHANGED` and an
unchanged one as `BASELINE_MATCH`. A match only means the digest is the same as
on the first scan (trust on first use); it is not a registry or provenance check.

The baseline is written by the scanner to `~/.ollama-scan/model-baselines.json`
(model name to digest, created by the first scan). A
`CHANGED` result does not update it: after a legitimate update, delete that
model's entry, or the whole file, to start a new baseline on the next scan.

A baseline file that cannot be read is never treated as empty or modified: models
read `BASELINE_UNREADABLE` (as does a single model whose entry is not a digest),
a baseline that cannot be saved reads `BASELINE_NOT_SAVED`, and coverage is
`partial`. To repair it, fix the JSON or the entry, or delete the file, which
trusts the current digests again.

A model for which Ollama reports no digest (`NO_DIGEST`) was not checked, so the
module reads *Partially assessed* rather than OK.

**Module 3 — SSRF Probe**
Sends five internal-address payloads to `POST /api/pull` (loopback, the cloud
metadata address `169.254.169.254` and an RFC1918 address, all on closed port 1)
to determine whether Ollama validates registry URLs or resolves arbitrary hosts.
Each probe records the endpoint, HTTP status, `Server` header and whether the
body was an Ollama-shaped error (`response_body`: `ollama_error` or `other`); a
proxy can imitate either, so they do not prove who answered. Only an Ollama-shaped
JSON error counts as evidence (a real Ollama answers `400 {"error": "invalid
model name"}`); an HTML page, empty body or other non-Ollama answer is
inconclusive. Reported as **Not assessed** (never PASS) when the target
challenges the request or no probe gave a usable answer, and as *Partially
assessed* when only some probes did.

**Module 4 — Agent Audit**
Requires at least one model active via `ollama run`. Calls `/api/show` per
model and checks (reported as **Not assessed** if the target requires credentials):

- *Tool schema privilege* — extracts embedded tool definitions (OpenAI-style
  JSON), flags high-risk tools: `bash`, `exec`, `file_write`, `browser`, etc.
  A tool list that cannot be parsed, nests more than 100 levels, or sits in text
  over 1,000,000 characters makes the model **Not assessed** (unless a high-risk
  tool was already found), never clean.
- *Inter-agent trust* — detects unvalidated delegation patterns (`delegate`,
  `multi-agent`, `forward to`) in the absence of explicit validation language
- *Injection surface* — identifies external content ingestion keywords in
  system prompts and chat templates

**Scope limit:** the agent audit inspects Ollama-visible model config only
(modelfile, system prompt, template). Agent frameworks outside Ollama — their
tool permissions and the external content they feed the model — are not
assessed, so a clean result says nothing about them. Reports say so: the module
reads `OK (Ollama-visible config only)`, the OWASP LLM03 entry stays as
*assessed within Ollama-visible scope only*, and JSON carries `coverage_notes`
and `module_status.agent_audit.scope_limit`. The note does not by itself make
`coverage` `partial`.

**Module 5 — Config Hardening**
Reports the observed bind scope (an upper bound, not proof of external
reachability). Remediation is printed only when a finding triggered it (port
reachable beyond loopback, binding unconfirmed, open or plaintext posture);
otherwise it says no hardening actions are required for the assessed checks.
When printed: a hardened systemd unit, reverse proxy configs for Caddy and
nginx (bearer token) and Traefik (basic auth, as it has no built-in bearer
check) fronting a loopback-only Ollama, with the proxy itself bound to loopback
(a bare `:11434` Caddy site would listen on every interface), UFW rules, and
Windows/macOS notes. Only the Caddy template is validated against its own
binary in the test suite; check the nginx and Traefik ones before use. Guidance follows the OS of a loopback target (Linux, Windows or macOS
blocks only); for a remote target the OS is unknown, so Linux and Windows
guidance are both shown. Ports come from the observed target: the proxy uses
the scanned port and the upstream example is the next port up — any free
loopback port works.

**Limits of OS detection.** For a loopback target the guidance follows the OS the
scanner runs on. It cannot see whether Ollama actually runs in Docker, WSL2 or
on the far end of an SSH tunnel:

- Docker: `-p 11434:11434` publishes on all interfaces, and published ports
  bypass UFW. Publish with `-p 127.0.0.1:<port>:11434`.
- WSL2: apply Linux settings inside the distribution, and check Windows
  `netsh interface portproxy` rules and the networking mode (mirrored mode is
  reachable from the LAN).
- SSH tunnel: the result describes the local end. Harden the remote host.
- Tailscale and Hyper-V adapters count as "beyond loopback". Addresses in
  `100.64.0.0/10` are labelled as such in the scope evidence.

**What coverage means**
`coverage: full` says every module ran and got a usable answer from the target.
It does not say the target is secure. Each check has limits, printed as *scope
limits* (`coverage_notes` and `module_status.<module>.scope_limit` in JSON):
SSRF probes `POST /api/pull` only; model integrity compares digests with the
first scan, not a registry, and matches keywords in templates; the agent audit
sees Ollama-visible config only.

**Module 6 — Report**
Aggregates all findings, maps triggered or unassessed checks to OWASP LLM Top 10 2026
(entries that did not apply are omitted, except LLM03 after a clean agent audit; see Module 4) with severity scoring
(CRITICAL / HIGH / MEDIUM / LOW / INFO) with the reasons behind it (a module with
any warning is at least LOW, with an error at least MEDIUM), reports scan
`coverage` (`full` / `partial`), and optionally exports a compliance report.
An idle Ollama with no models or no running models therefore reports
coverage `partial` (and exits 3 under `--require-full-coverage`): there was
nothing to assess, which is not the same as clean. A module that had nothing to assess (no models loaded) or got no usable data
shows as *Not assessed* / *Not applicable* — never OK — and makes coverage
`partial`; the summary table, coverage, compliance and JSON all share one
decision. Compliance output lists unassessed checks explicitly so an empty "triggered
controls" list is never read as compliant.

## Install

Requires Python 3.14 or newer. `uvx` and `uv tool install` fetch it automatically; `pip` does not.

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
ollama-scan scan > report.md               # markdown (the default); progress stays on stderr
ollama-scan scan --output html --report-file report.html

# Skip a module
ollama-scan scan --skip ssrf

# Target behind a bearer-auth reverse proxy (e.g. Caddy in front of a loopback Ollama)
export OLLAMA_SCAN_BEARER_TOKEN=...        # preferred: keeps the token out of shell history
ollama-scan scan --host http://127.0.0.1:11434
ollama-scan scan --bearer-token-env MY_TOKEN_VAR   # or name your own variable

# No third-party requests
ollama-scan scan --offline

# Version
ollama-scan --version                      # or -V

# Plain ASCII output (global option: goes before the command)
ollama-scan --ascii scan
ollama-scan scan --header "X-Api-Key: ..."  # repeatable; any header your proxy checks
```

Ollama itself has no API-key auth; `--bearer-token` / `--header` are credentials for a fronting
reverse proxy. They are sent only to the target (never to OSV), never over cleartext `http://` to a
non-loopback host unless `--allow-insecure-token`, with redirects disabled, and are never printed or
written to reports (`Credentials: supplied` only). Without a credential, a protected target is
reported as *challenged* and modules 2-4 show **Not assessed** (coverage `partial`) rather than a
false all-clear.

### Privacy: what leaves your machine

| Sent to | What | When |
|---------|------|------|
| The target you scan | The probes described above, plus your credential if you supply one | Always |
| `api.osv.dev` | The Ollama version string and the package name `github.com/ollama/ollama` | `scan` and `infra`, unless `--offline` |

Nothing else is sent to third parties: no model names, host names, credentials
or results. Redirects from the target are not followed. With `--offline` the CVE
check reports **Not assessed** ("offline mode").

**netrc and proxies**

- `~/.netrc` (and `$NETRC`) is never applied to any request. Credentials come only
  from `--bearer-token`, `--header` or `user:password@` in `--host`. The URL form is
  sent as Basic auth and, like the others, is refused over cleartext `http://` to a
  non-loopback host unless `--allow-insecure-token`.
- A loopback target (`localhost`, `127.0.0.0/8`, `::1`) is always contacted
  directly, whatever `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` say.
- Remote targets and `api.osv.dev` use the proxy environment variables. A proxy
  sees cleartext `http://` requests, credential included.
- `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE` still apply to target requests.

### Windows: garbled box characters when piping

Windows PowerShell 5.1 decodes piped output with the console code page. When
output is piped or redirected on a Windows console that is not UTF-8, the
scanner switches to ASCII on its own. To keep the Unicode output, run
`[Console]::OutputEncoding = [Text.Encoding]::UTF8` first. `--ascii` /
`--no-ascii` (or `OLLAMA_SCAN_ASCII=1` / `0`) force the choice.

### CVE advisories

| Status | Meaning | Severity |
|--------|---------|----------|
| `AFFECTED` | The advisory has a fixed or last-affected version and yours is inside the range | From the advisory, at least MEDIUM |
| `UNVERIFIED` | No fixed version is recorded, a range has no events, or a version in a range cannot be compared, so the database cannot say whether your version is affected | LOW |
| `NOT_ASSESSED` | No parseable `X.Y.Z` release version (including the `0.0.0` placeholder), OSV unreachable or answering with an incomplete or malformed result, or `--offline` | none |

In JSON, each advisory's `severity` is the one the scan counts it as (the table
above; `null` for a single advisory that could not be read), and
`database_severity` is what the advisory itself records (`LOW` to `CRITICAL`, or
`null` when it records nothing readable).

Advisories of either kind show as **⚠ Advisories**, never OK. Many Go
vulnerability database entries for Ollama record no fixed version, so check the
linked advisory upstream before acting on an `UNVERIFIED` one.

### What is assessed in each posture

| Check | Open | Challenged (401/403), no valid credential | Unexpected (not Ollama) or redirect | Unreachable |
|-------|------|------------------------------------------|-------------------------------------|-------------|
| Auth posture | rated by scope | protected | not assessed | exit 2, nothing scanned |
| Scope, TLS, port exposure | yes | yes | yes | — |
| Hostname consistency | loopback targets | loopback targets | loopback targets | — |
| CVE advisories | yes | not assessed (no version), unless the version endpoint is open | not assessed | — |
| Model integrity, SSRF, agent audit | yes | not assessed | not assessed | — |

With a credential the proxy accepts, a protected target is assessed like an open
one.

A model that `/api/show` will not describe (refused, timed out, error or unreadable
answer) is **Not assessed**, never clean. If only some models fail, the module is
partially assessed and findings from the others are still reported.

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
| `--host`, `-H` | `http://localhost:11434` | Ollama API base URL (`http://` is assumed when there is no scheme; an invalid value exits 2) |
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
| `--offline` | off | No third-party requests (`scan`, `infra`) |
| `--ascii` / `--no-ascii` | auto | Global option, before the command |
| `--version`, `-V` | — | Print the version and exit |

**Exit codes:** `0` ok · `1` findings at/above `--fail-on` · `2` target unreachable · `3` partial coverage (only with `--require-full-coverage`).

## Example Output

Abridged and illustrative, not literal output.

```
Target: http://192.168.1.100:11434

Module 1 — Infrastructure
 Version      OK         0.30.5
 Auth Posture VULNERABLE No auth — /api/tags returned HTTP 200 (reachable beyond loopback)
 TLS          WARN       Plaintext HTTP to a non-loopback target
 CVEs         UNVERIFIED 9 with applicability unverified (no fixed version recorded)

Module 2 — Model Integrity
 3 models — templates CLEAN
 SHA256: 2 baselines stored, 1 BASELINE_MATCH, 0 CHANGED

Module 3 — SSRF Probe
 5 payloads rejected — input validation OK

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
`supplied` | `none`). With `scan`, stdout is pure JSON (or, by default, only the
markdown report); module tables and banners go to stderr.

`INFO` means nothing above informational level fired (1.1.x reported `LOW`
here), so `--fail-on low` no longer fails a clean scan.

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
control; EU AI Act Art. 15, SOC2 CC6.6) and `known_vulnerabilities` (advisories
that affect your version; unverified ones are listed as not assessed). HIPAA has
no mapping for template injection, injection surface or known vulnerabilities;
triggered findings a framework does not map are listed as such.
Control IDs were checked against published framework text for 1.2.0 (NIST AI
RMF 1.0); which finding falls under which control is this tool's
interpretation, not a compliance determination. A static bearer token at a proxy is
single-factor and does not satisfy an MFA expectation (HIPAA note).

## OWASP LLM Top 10 2026 Coverage

| Finding | OWASP ID | OWASP title |
|---------|----------|-------------|
| Unauthenticated API | — | No OWASP mapping |
| Plaintext HTTP | LLM02 | Sensitive Information Disclosure |
| SSRF via /api/pull | — | No OWASP mapping |
| Chat template injection | LLM04 | Supply Chain |
| Agent tool exposure | LLM03 | Excessive Agency |

IDs and titles are from the
[published 2026 list](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/README.md);
which finding falls under which entry is this tool's interpretation.

## Development

```bash
git clone https://github.com/Minnsl1/llmsec-dev.git
cd llmsec-dev
uv sync --dev
uv run pytest tests/ -v
uv run ollama-scan scan
```

## License

MIT — llmsec contributors
