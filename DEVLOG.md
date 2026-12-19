# 🛠 DEVLOG — ollama-scan

> Developer log for `ollama-scan` — LLM infrastructure security scanner.
> Updated per session. Format: `## YYYY-MM-DD — Summary`

---

## 2026-12-19 — v1.0.0 Published

**Status:** ✅ v1.0.0 live on PyPI — tool complete

### What was done

**Module 7 — Compliance Export (`compliance_export.py`, 310 lines)**
- Profile-based framework mapping: `general` (EU AI Act + NIST AI RMF), `healthcare` (+ HIPAA), `enterprise` (+ SOC2), `all` (all 4)
- `FRAMEWORK_MAPS` — 7 findings × 4 frameworks = 28 fully specified control mappings with descriptions and remediations
- `run_compliance_export(findings, profile)` — stateless, maps flat findings dict to per-framework control hits
- `render_compliance_markdown()` / `render_compliance_json()` — output renderers for both report formats
- `SKIPPED`/`CLEAN`/`PASS` statuses correctly produce zero hits

**CLI update**
- `--profile` / `-p` flag added to `scan` command (default: `general`)

**Tests: 80 passing** (was 54, +26 new module 7 tests) in ~0.5s

**Version bumped:** `1.0.0` across `compliance_export.py`, `__init__.py`, `pyproject.toml`, `cli.py`

**CI:** Green ✅ — push + tag `v1.0.0`

**PyPI:** Published `ollama-scan 1.0.0` via twine

**README:** Roadmap fully marked complete ✅

### Housekeeping
- pytest artifact files (`.openclaw/tmp/`) included in commit accidentally — add to `.gitignore` before next release

### Environment
- OS: Windows NT 10.0 x64 (MinnsWorkstation)
- Python: 3.14.6 | uv: 0.13.14 | pytest: 9.2.0

---

## 2026-12-19 — v0.3.0 Published

**Status:** ✅ v0.3.0 live on PyPI

### What was done

**Module 4 — Agent Tool Schema Audit (full implementation)**
- `_audit_tool_schema` — calls `/api/show` per running model, parses embedded OpenAI-style tool schemas via regex + `json.loads`, flags high-risk tool names (`bash`, `exec`, `file_write`, `browser`, etc.)
- `_audit_inter_agent_trust` — scans system + modelfile text for delegation keywords (`delegate`, `multi-agent`, `forward to`, `call agent`, etc.) without validation guards → `WARN`
- `_audit_injection_surface` — detects external content ingestion keywords (`search`, `fetch`, `rag`, `http`, `url`, `browse`) → `WARN`
- All three checks return `SKIPPED` (not `NOT CHECKED`) when no models are loaded

**Edge case fix**
- Removed bare `"agent"` from `DELEGATION_KEYWORDS` — was false-positiving on `"You are an AI agent"` in nearly every default system prompt. Specific phrases (`call agent`, `multi-agent`) already covered the real signal.

**Tests: 54 passing** (was 37, +17 new module 4 tests) in 0.44s

**Version bumped:** `agent_audit.py`, `__init__.py`, `pyproject.toml`, `cli.py` → `0.3.0`

**CI:** Green ✅ — push + tag `v0.3.0` on SHA-1 repo

**PyPI:** Published `ollama-scan 0.3.0` via twine

### Environment
- OS: Windows NT 10.0 x64 (MinnsWorkstation)
- Python: 3.14.6 | uv: 0.13.14 | pytest: 9.2.0

---

## 2026-12-18 — v0.2.0 Published

**Status:** ✅ v0.2.0 live on PyPI

### What was done

**CI root cause fix**
- Repo was SHA-256 hashed (GitHub Actions incompatible). Migrated to SHA-1, force-pushed. CI went green ✅

**Module 1 — CVE lookup**
- Implemented `_check_cves()` — queries OSV.dev API with Ollama version string
- Returns list of CVE IDs + severities; maps to OWASP LLM01

**Module 2 — SHA256 model integrity**
- Implemented `_check_integrity()` — hashes model weights file at first run, stores baseline in `~/.ollama-scan/model-baselines.json`
- Subsequent runs compare against baseline; flags tamper detection on mismatch

**Module 6 — HTML report**
- Added HTML output format (`--report-file report.html`)
- Styled table output with severity color-coding

**Tests: 37 passing** (was 22, +15 new tests) in 0.38s

**Version bumped:** `0.2.0` across all files

**PyPI:** Published `ollama-scan 0.2.0` via twine

### Environment
- OS: Windows NT 10.0 x64 (MinnsWorkstation)
- Python: 3.14.6 | uv: 0.13.14 | pytest: 9.2.0

---

## 2026-12-18 — Phase 1 Completion

**Status:** ✅ Phase 1 MVP Build complete (PyPI registration pending)

### What was done

**Tests — full coverage across all modules**
- Added `tests/test_agent_audit.py` (3 tests): `_get_running_models` happy path, ConnectionError, empty list
- Added `tests/test_config_harden.py` (4 tests): `_check_binding` localhost/loopback/0.0.0.0/remote
- Added `tests/test_report.py` (5 tests): `_severity` CRITICAL/MEDIUM/LOW, `_render_markdown` headers
- **Full suite: 22/22 tests passing** (0.23s, Python 3.14.6, pytest 9.2.0)

**README rewrite**
- Replaced placeholder skeleton with production-ready README
- Sections: what it does, install (pip/uv/uvx), quick start, commands table, example output, OWASP coverage table, requirements, dev setup, roadmap, license
- Badges: CI status, PyPI version, license, Python version

**Checklist updated**
- Phase 0: PyPI name verified ✅
- Phase 1: README ✅, pytest suite ✅, CI workflow ✅

### Remaining Phase 1 items
- [ ] Register PyPI account + claim `ollama-scan` package name ⚠️ **MANUAL — Lateef must do this**
- [ ] Publish to PyPI (after registration)

### Environment
- OS: Windows NT 10.0 x64 (MinnsWorkstation)
- Python: 3.14.6 | uv: 0.13.14 | pytest: 9.2.0

---

---

## 2026-12-10 — Phase 1 Scaffold

**Status:** ✅ Initial scaffold complete

### What was done
- Cloned repo (`llmsec-dev`) into local workspace
- Installed `uv` 0.13.14 via winget (`astral-sh.uv`)
- Initialized Python package: `uv init --name ollama-scan` inside repo root
- Added core dependencies: `typer`, `rich`, `requests`
- Created package entry point: `ollama-scan = "ollama_scan.cli:app"`
- Updated `pyproject.toml`:
  - Description: `Security scanner for self-hosted LLM infrastructure`
  - Build backend: `uv_build>=0.13.14`
  - Requires Python >=3.14

### Module structure created

| File | Module | Status |
|------|--------|--------|
| `cli.py` | CLI entry point (Typer) | ✅ Working |
| `modules/infra_scan.py` | Infra & Config Audit | ✅ Core checks done |
| `modules/model_verify.py` | Model Integrity | ✅ Template scan done |
| `modules/ssrf_probe.py` | SSRF Probe | ✅ Safe loopback probes done |
| `modules/agent_audit.py` | Agentic Workflow Audit | ✅ Stubs + running model check |
| `modules/config_harden.py` | Hardening Templates | ✅ systemd + Caddy + UFW |
| `modules/report.py` | Compliance Report | ✅ Markdown/JSON + OWASP map |

### Module implementation status

**infra_scan.py** — Fully functional core:
- `/api/version` → version detection
- `/api/tags` unauthenticated check → auth posture
- TLS/HTTP flag
- CVE lookup via OSV API → **STUB** (Phase 1.1)

**model_verify.py** — Partial:
- Lists local models via `/api/tags`
- Gets model info via `/api/show`
- Scans `template` field for injection patterns
- SHA256 + provenance check → **TODO Phase 1.1**

**ssrf_probe.py** — Functional:
- Sends safe loopback payloads to `/api/pull`
- Detects if Ollama resolves non-registry URLs
- CVE-2026-5530 formal check → **TODO Phase 1.1**

**agent_audit.py** — Stubs:
- Fetches running models via `/api/ps`
- Tool permission audit → **TODO Phase 1.1**
- Inter-agent trust check → **TODO Phase 1.1**

**config_harden.py** — Functional:
- Infers binding from host URL
- Prints hardened systemd unit template
- Prints Caddy reverse proxy + auth template
- Prints UFW rules

**report.py** — Functional:
- OWASP LLM Top 10 2026 mapping (5 of 10 covered)
- Severity scoring: CRITICAL / HIGH / MEDIUM / LOW
- Markdown + JSON output (HTML: TODO)
- HIPAA + SOC2 mapping → **TODO Phase 1.1**

### CLI commands
```bash
uv run ollama-scan scan              # Full scan
uv run ollama-scan scan --skip ssrf  # Skip SSRF probe
uv run ollama-scan infra             # Infra only
uv run ollama-scan model             # Model integrity only
uv run ollama-scan ssrf              # SSRF probe only
uv run ollama-scan agent             # Agent audit only
uv run ollama-scan harden            # Config hardening only
uv run ollama-scan scan --output json
```

### Next session (Phase 1.1)
- [ ] Implement OSV API + NVD CVE lookup in `infra_scan.py`
- [ ] Implement SHA256 manifest verification in `model_verify.py`
- [ ] Add provenance check (official registry vs unknown)
- [ ] Extract tool schemas from `/api/show` for `agent_audit.py`
- [ ] HTML report generation in `report.py`
- [ ] Add HIPAA + SOC2 compliance mapping
- [ ] Write tests (pytest) for each module
- [ ] Register PyPI account + claim `ollama-scan` package name
- [ ] Add `.gitignore` and GitHub Actions CI workflow

### Environment
- OS: Windows NT 10.0 x64 (MinnsWorkstation)
- Python: 3.14.6
- uv: 0.13.14
- ollama running locally at: `http://localhost:11434`

---

_Log format: one entry per dev session. Keep it honest — stubs are stubs, TODO is TODO._
