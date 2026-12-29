# 🛠 DEVLOG — ollama-scan

> Developer log for `ollama-scan` — LLM infrastructure security scanner.
> Updated per session. Format: `## YYYY-MM-DD — Summary`

---

## 2026-12-28 — v1.2.5

**Status:** v1.2.5 is live. PyPI upload 2026-12-28 23:31 CST (2026-12-29T05:31Z); GitHub Release 2026-12-29T05:44Z (https://github.com/Minnsl1/llmsec-dev/releases/tag/v1.2.5); tag `v1.2.5` at `e884cd4`. 780 tests passing on Windows (716 in v1.2.4); CI passed on `e884cd4`

Theme: stop reading as clean what was not checked. No new features, no new network behaviour.

**Changed**
- A baseline file that exists but cannot be read (invalid JSON, not an object, OS error) was read as empty: a replaced model showed `NEW` instead of `CHANGED`, and the file was overwritten, losing every stored baseline. It is now `BASELINE_UNREADABLE` and the file is not touched. A single bad entry affects only its model
- Baselines are saved atomically. A failed save is `BASELINE_NOT_SAVED`; before, an unwritable file ended the run with a traceback and exit 1
- A model with no digest (`NO_DIGEST`) makes model integrity partially assessed; it read `OK`
- SSRF is partially assessed when only some probes gave a usable answer; it read `OK` while the compliance section said `NOT_ASSESSED`
- **Exit codes:** each of the three cases above (no digest, unreadable or unsaved baseline, mixed SSRF answers) now makes coverage `partial`, so `--require-full-coverage` exits 3 where it could exit 0
- Markdown and HTML say what `Coverage: full` does not mean. SSRF and model integrity have scope limits (`coverage_notes`, `module_status.<module>.scope_limit`) and their clean labels name them. JSON keys and `coverage` values are unchanged
- The auth detail says when the bogus-token control could not run (`auth_enforced_verified` and `status` unchanged)
- `--report-file` with markdown or JSON output prints a warning on stderr instead of being silently ignored
- The HTML report has the SSRF probe table
- The SSRF probe no longer describes itself as read-only: it sends a POST
- README: Python 3.14 requirement, what coverage means, the new baseline statuses
- Tests: the linear-time guard uses a ceiling, a wider size span and one re-measure, after a false failure on a shared runner

**Known gaps**
- An unassessed integrity check does not raise severity or add an LLM04 entry to the OWASP section: with the default `--fail-on`, a scan with an unreadable baseline still exits 0. Only coverage (and `--require-full-coverage`) shows it
- The rewritten baseline file is readable by its owner only on POSIX (mode 0600), where it previously followed the umask
- The growth-ratio test only bites when the large sample exceeds about 0.64 s; the 2.0 s ceiling is what catches a regression in practice
- Port-check timeouts count as closed
- `--report-file` still writes HTML only
- SSRF probes only `POST /api/pull`
- `server_header` and `response_body` can be imitated by a proxy
- Agent audit residual gaps from v1.2.3 (stray quote plus unbalanced brace in one definition; an object with `name` and `parameters` read as a tool), not re-verified for this release
- `requires-python` stays `>=3.14`, so `pip install` on 3.10-3.13 fails

**Not changed**
- Endpoints, payloads and third-party requests (OSV only, `--offline` honoured); dependencies
- A changed digest is still `CHANGED` / CRITICAL and does not update the baseline
- `template_injection` compliance mapping

---

## 2026-12-26 — v1.2.4

**Status:** ✅ v1.2.4 is live on PyPI, tagged `v1.2.4` at `b5992f0`, 716 tests passing. [GitHub Release](https://github.com/Minnsl1/llmsec-dev/releases/tag/v1.2.4) published 2026-12-28 20:51 CST (2026-12-29T02:51Z)

Findings from a live-scan audit of v1.2.3.

**Changed**
- A matching model digest is `BASELINE_MATCH`, not `VERIFIED`: it detects change since the first scan, not provenance
- The agent audit states that it sees Ollama-visible config only, and LLM03 stays in the report after a clean audit
- JSON advisory `severity` is now the severity the scan counts (`UNVERIFIED` is `LOW`, was `MEDIUM`); the advisory's own rating is `database_severity`
- SSRF probes record endpoint, HTTP status, `Server` header and response shape; the markdown report lists them. Added cloud-metadata and RFC1918 payloads (closed port 1)
- `scan` with markdown output (the default) puts only the report on stdout; tables and banners go to stderr

**Checked, no change**
- README dashes are valid UTF-8; the `?"` seen in PowerShell 5.1 was a display artifact

**Known gaps**
- `--report-file` still applies to HTML only
- `server_header` and `response_body` can be imitated by a proxy, so they do not prove who answered a probe
- The HTML report has no SSRF probe table

---

## 2026-12-21 — v1.2.3

**Status:** ✅ live on PyPI (2026-12-22 UTC), tagged `v1.2.3` at `3fd13ec`, 695 tests passing on Windows (528 in v1.2.2), CI green

**A hostile model could hide a tool from the agent audit in every earlier version (1.2.2 and before).** A tool list whose schema had arrays nested more than three levels deep (counting the `tools` array), or one with `[` or `]` inside a description string, was not matched at all, so a `bash` or `exec` tool in it was never seen and the model read as clean. The agent audit now parses the list as JSON from its opening bracket, so nesting depth and brackets in strings no longer matter. If you scan models you do not control, re-run the agent audit with 1.2.3.

Theme: never trust the target. No new features.

**Fixed**
- Tool extraction (`agent_audit`): `"tools"` / `"functions"` values are read with `raw_decode`, any nesting. The 100-level limit (`MAX_SCHEMA_DEPTH`) and the `RecursionError` handling are kept: both are `NOT_ASSESSED` ("schema exceeds recursion limit"), still unless a high-risk tool was found
- **Unparseable tool list decision:** a `"tools": [` / `"functions": [` value that is not valid JSON is reported (`NOT_ASSESSED`, "tool list could not be parsed") rather than treated as prose. Skipping it is the same false-clean as the evasion above. Cost: a prompt that merely contains a broken JSON-looking `"tools": [` now reads Not assessed (coverage `partial`) instead of clean. Text with `"tools"` not followed by `[` is still ordinary prose. After 10 failed parses the scan of that text stops and says so
- Standalone definitions (`"name"` next to `"parameters"`) were missed when the object held a nested object or a brace inside a string. They are now found by a one-pass scan that skips strings and tracks object depth
- A stray `"` before a standalone definition shifted every later string by one in the string-aware scan, so the definition (and its `bash`) was not seen and the model read clean. v1.2.2 did not have this gap; it was introduced by the one-pass scan during this release and found in audit before it shipped. Standalone definitions are now also read by a second pass that never pairs quotes (it matches `"name": "..."` and `"parameters":` directly), and the results are merged. Tool lists (`"tools": [...]`) were never affected
- Scan time: 100 KB of `{` followed by repeated `"name":"a",` took 2.4 s and grew with the square of the size (a 176 KB prompt measured 7.5 s). The cause was the standalone-definition regex, not the tools-list one. It is now linear (0.01 s at 100 KB, under 2 s at 1 MB in every shape tried). Text longer than `MAX_SCAN_CHARS` (1,000,000 characters) is read up to that point and the model is `NOT_ASSESSED` ("text too large to scan fully") unless a high-risk tool was already found. The cap is a precaution; nothing measured needs it to stay fast. A second slowdown was found in audit and fixed before release: a string that never closes (text ending in a lone backslash, for example `"a\"a\"a\` repeated) made the string tokenizer retry from every later quote, quadratic again (12 s at 60 KB, over 60 s at 200 KB in the real CLI). The string pattern now lets a lone trailing backslash end the string at the end of the text; under 2 s at 1 MB for every shape tried.
- Error messages: any `ValueError` from a request was reported as "malformed redirect". A header or token with a character outside Latin-1 (a pasted curly quote) is now refused up front as a usage error (exit 2) without echoing it, and an invalid `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` is reported as a proxy problem. A hostile `Location` header still says "malformed redirect"
- `--host`: validated once for every command. A malformed value (`http://[bad`, port `99999` or `abc`, empty, spaces, over 2048 characters, a non-http scheme) is a usage error (exit 2, no traceback, the value is never printed because it may hold a password). Empty, blank and spaced values were not checked before: `scan` and `infra` reported `error` rows and exited 1, and `model`, `harden`, `ssrf` and `agent` exited 0 without assessing anything. A host name is also refused (exit 2, saying what to change) when it has an empty label, a label over 63 characters, a second trailing dot, or non-ASCII characters (use the IP address or a Punycode name); one trailing dot is accepted and removed
- A `--host` without a scheme (`localhost`, `localhost:11434`, `[::1]:11434`) was not scanned: the Version and Auth rows read `error` and the run exited 0. `http://` is now added, and a trailing `/` removed
- Stale text: the `model_verify` docstring listed SHA256 verification against a manifest, a provenance check and a trailing-bytes check that the code does not do, and a comment said the baseline is updated on a changed digest. The code compares the digest Ollama reports with a stored baseline and does not update it on `CHANGED` (as the README says). Comments only, no behaviour change
- Tests added for: OSV redirects are not followed. The netrc and proxy tests for anonymous probes already existed (`tests/test_v121.py`) and were not duplicated

**Not changed**
- The "Known gaps" list of v1.2.1 (SSRF partial assessment, corrupt baseline file, `NO_DIGEST`, port-check timeouts, bogus-token control) is untouched
- An object that holds both a `name` and a `parameters` key is read as a tool definition even if it is not one (a JSON schema property literally called `name` with a string value, next to `parameters`); a property whose value is an object is not
- A standalone definition that has both a stray quote and an unbalanced brace inside one of its own strings can still be missed: each pass covers what the other cannot, but not both in the same definition. A `"tools": [...]` list does not have this limit
- Not run against a real Ollama in this environment (none was running); templates of real tool-capable models were not checked for a literal `"tools": [` that would now read Not assessed

---

## 2026-12-21 — v1.2.2

**Status:** ✅ live on PyPI (2026-12-21), tagged `v1.2.2` at `a9352fd`, 528 tests passing on Windows, CI green. GitHub Releases published for v1.2.0, v1.2.1 and v1.2.2 (latest)

No new features. The PyPI project page was empty for every release so far (no description, links, license or classifiers); this release fixes the package metadata, the docs and one advisory gap.

**Package metadata**
- `pyproject.toml` now sets `readme`, `license = "MIT"` with `license-files`, keywords, classifiers and project URLs (Source, Issues, Changelog). The description now says Ollama: "Security scanner for local Ollama deployments"
- No `License ::` classifier, because the SPDX `license` expression replaces it

**Fixed**
- An OSV range whose `fixed`, `last_affected` or `introduced` value is not a version (`"abc"`, `""`, `" 9.0.0"`) was dropped silently: the value compared as 0.0.0, so the range never matched and the scan could read "No known CVEs". It is now listed as `UNVERIFIED` ("range has an unparseable version"), unless another range of the same advisory shows the version as affected. This was fixed in code, not documented as a gap; the note in the v1.2.1 entry that malformed OSV answers are `NOT_ASSESSED` was too broad for this case

**Docs**
- README: model integrity records the digest Ollama reports (not a hash of weight files), and says where the baseline file is and how to reset it. The licence line and the licence badge link no longer use a personal name or a relative path
- `SECURITY.md` added. It points to GitHub's private vulnerability reporting, which must be switched on in the repository settings for the link to work
- DEVLOG: the development host name and a personal name were removed from old entries (history is not rewritten)

**Not addressed**
- Arrays nested more than three levels inside a tool list (listed as a known gap in v1.2.1, which said it would be fixed here) were not fixed in this release; it was not part of this release's brief. **Fixed in v1.2.3.**

---

## 2026-12-21 — v1.2.1

**Status:** ✅ live on PyPI (2026-12-21), tagged `v1.2.1` at `a05280f`, 504 tests passing on Windows, CI green

> **Security note:** v1.2.0 and earlier could send netrc credentials to `api.osv.dev` and to the scanned target on every request, not only the anonymous probes. A matching netrc entry also replaced a supplied `--bearer-token`. If your netrc has a `default` entry, treat that credential as disclosed to any host you scanned that you do not control, and rotate it. This is fixed in v1.2.1.

**Audit fixes (brief #6)**
- A `Location` header that cannot be parsed crashed the scan; the target is now unreachable, "malformed redirect" (exit 2)
- A tool schema with objects nested more than 100 levels is `NOT_ASSESSED` for that model (a high-risk tool found in it still warns). Known gap, to be fixed in v1.2.2: arrays nested more than three levels, counting the `tools` array itself, are not caught, so a tool in such a list can be missed and read as clean (moved to v1.2.3)
- An `/api/show` reply with no `modelfile`, `template` or `system` text is `NOT_ASSESSED`; it had read as CLEAN with full coverage
- An advisory with a non-object `package`, a non-ASCII version or a surrogate in its id is listed as `NOT_ASSESSED` instead of crashing the scan
- An affected range with no events is `UNVERIFIED`; the advisory had been dropped
- Long target text can no longer wrap into a forged severity line in console output

**Security fix — upgrade from 1.2.0 and earlier**
In 1.2.0 and earlier, `--output html` wrote target-supplied text (the `Server` header, model names) into the report unescaped, so a hostile target could run script when the report was opened. Treat HTML reports of untrusted hosts made with those versions as unsafe to open.

**Release notes: results and exit codes can change**
- A scan that read CLEAN may now read `NOT_ASSESSED` when a model cannot be read with `/api/show`. Coverage becomes `partial`, so `--require-full-coverage` exits 3
- Cloud and remote models whose `/api/show` reply omits `modelfile`, `template` and `system` (such as `gpt-oss:120b`) now read `NOT_ASSESSED` instead of CLEAN, so `--require-full-coverage` exits 3 for them. This is the correct result: nothing about them was inspected
- `model_verify` shows Issues Found (not OK) for a template hit or changed digest
- netrc is no longer applied, and a loopback target no longer goes through a proxy
- `user:password@` in `--host` is now a supplied credential: not used by anonymous probes, and refused over cleartext to a non-loopback host without `--allow-insecure-token`
- The generated Caddy snippet reads `PROXY_TOKEN` (was `OLLAMA_PROXY_TOKEN`); rename the variable if you regenerate the file

**Also fixed**
- A target string such as `[/x]` crashed the scan; terminal escape sequences are stripped; Markdown output neutralises HTML, pipes, newlines and links
- A very long version string crashed the CVE check; OSV pagination is followed (10 pages), and a malformed or truncated answer is `NOT_ASSESSED`
- Compliance text says "relevant to", not "violates" / "fails"; HTML shows severity drivers and advisory aliases; unverified Windows Firewall claim removed

**Known gaps (found while fixing, not addressed)**
- SSRF probe: if some payloads get an unusable answer and others are rejected, the module still counts as fully assessed (compliance already says not assessed)
- A corrupt model baseline file is treated as empty, so every model reads as NEW
- A model with no digest is `NO_DIGEST` and the module can still read OK
- A port that times out in the port check counts as closed
- If the bogus-token control request fails, `auth_enforced_verified` stays true (`negative_control: skipped`)

---

## 2026-12-20 — v1.2.0

**Status:** ✅ live on PyPI (2026-12-21), tagged `v1.2.0` at `23c8336`, 407 tests passing on Windows (289 in v1.1.1), CI green

Brief #3: live-scan findings C1–C7 plus the brief #2 deferrals (B7, G1–G4).

**Done**
- **C1** OSV advisories are classified `AFFECTED` / `UNVERIFIED`, shown as `⚠ Advisories` (never OK), rated (AFFECTED: advisory severity, floor MEDIUM; UNVERIFIED only: LOW) and listed with links. A failed OSV lookup is `NOT_ASSESSED`, previously CLEAN. 0.30.5 gets 9, all UNVERIFIED
- **C2** Model CVE lookup removed; the version string to api.osv.dev is now the only third-party request
- **C3** `--offline`. **C4** `INFO` severity. **C5** no `— —` rows. **C6** ASCII fallback, `--ascii`. **C7** `--version` / `-V`, one version source
- **B7** hostname consistency warning (MEDIUM)
- **G1** `tests/test_v120_matrix.py`: real servers, CLI and scope detection. **G2** nginx and Traefik snippets. **G3** Docker / WSL2 / SSH limits, Tailscale-range label. **G4** README posture matrix
- **Found by G1:** anonymous requests followed redirects (so the v1.1.1 "302 redirect" message never appeared without a credential, and probes could leave the target); non-Ollama 404s read as "No models present"
- Real `/api/pull` rejection captured as a fixture (`400 {"error":"invalid model name"}`)

**Audit fixes (brief #4, before release)**
- Unparseable versions (`unknown`, empty, `dev`, `0.0.0`) are `NOT_ASSESSED` and never sent to OSV; they had read as CLEAN or matched every advisory
- A module showing "Issues Found" now sets at least LOW (error: MEDIUM) and is named in the severity drivers, so `--fail-on low` exits 1 on agent-audit and SSRF warnings
- OWASP IDs: the first v1.2.0 commit's "verified control IDs" did **not** cover OWASP, and 4 of 5 were wrong. Now checked against the 2026 list: TLS → LLM02, templates → LLM04, agent → LLM03; auth and SSRF have no mapping
- Triggered findings without a framework control are listed (HIPAA); README example no longer says "No known CVEs"
- After the audit fixes, CI failed on one test (forced colour split `--version` in `--help`); `23c8336` fixes the test only

**Open in 1.2.0 (from the audits, not fixed)**
- HTML report does not escape target-supplied text (`Server` header, model names)
- `requests` honors `~/.netrc` and proxy environment variables, for the anonymous probes and the OSV request too

**Compliance IDs (behaviour change)**
- NIST auth/TLS/SSRF/agent/injection IDs did not match their text (GV.1.1, GV.6.2, MS.2.5, MS.2.6, MP.2.3) → `MS.2.7`; template injection → `MP.4.2`
- EU AI Act template injection Art. 10 → Art. 15; SOC2 injection surface CC7.2 → CC7.1
- HIPAA mappings for template injection and injection surface (§164.312(b), audit controls) removed
- Sources are listed above `FRAMEWORK_MAPS`. Weaker than primary: EU AI Act text from a reproduction (not EUR-Lex), HIPAA from the 2019 edition, SOC2 from a third-party-hosted 2020 AICPA copy. EU Art. 14 checked by title only

**Not done / known limits**
- nginx and Traefik snippets are not run against those servers
- G3 is documentation and labelling: platform detection still uses the local OS for loopback targets
- "Windows Firewall does not filter loopback" wording was not independently verified
- The encoding artefact (`\x1a` in docstrings) did not reproduce: sources decode as UTF-8 with no control characters
- Not re-run live against the Caddy front end
- Ollama-only

---

## 2026-12-20 — v1.1.1

**Status:** ✅ 289 tests passing (201 in v1.1.0 → 257 after the first v1.1.1 pass → 285 → 289); live (v1.1.0 never shipped)

Fixes from the live v1.1.0 test: brief #2 (B1–B7, G1–G4) plus **addendum 2a (B8–B10, B6 extension)**. The first v1.1.1 commit (`b6d23eb`) was built without the addendum — it only found brief #2 — so B8, B9, B10 and the B6 extension were missing; Borus's audit caught it. This entry covers both passes.

Incident: Caddy bound all interfaces but matched only Host `127.0.0.1`, so any other Host got **200 + empty body** and the scanner called it an unauthenticated Ollama.

**Done**
- **B1** 200 with a non-Ollama body (empty/HTML/non-JSON/JSON without `models`/`version`) → `challenge: "unexpected"`, status `unknown`, never VULNERABLE/CRITICAL
- **B2** All `.json()` calls go through `target.safe_json`; no parser text in output
- **B3** `report.module_assessment` is the single source for summary table, coverage, compliance, OWASP and JSON (`module_status`). No data → Not assessed; no models/no running models → Not applicable; both make coverage `partial` (so an idle Ollama is `partial`, by design)
- **B4** TLS consumes scope (plaintext + beyond/unknown = WARN); Scope row carries `severity`
- **B5** `cve_check` / `port_exposure_check` NOT_ASSESSED instead of CLEAN, and now also in the compliance Not-assessed list
- **B6** Remediation is OS-aware, uses observed ports, and (extension) is printed only when a finding triggered it; otherwise one line
- **B8** OWASP section lists only triggered or not-assessed entries (also in JSON as `owasp`, and HTML); severity drivers shown next to the overall severity
- **B9** Other-port wording follows that port's scope: loopback-only → INFO "expected behind a proxy"; beyond loopback → WARN
- **B10** Caddy template binds to `127.0.0.1 ::1` as a real directive, uses `admin off`, positive `@authorized` + `handle` + default 401, token from env; separate exposed variant (no `bind`, `tls internal`, firewall note). Validated with `caddy validate` (both variants); the test skips if Caddy isn't installed. Windows note no longer claims Defender filters loopback
- **SSRF (audit finding)** Keyword matching now applies only to an Ollama-shaped JSON `error`, using the Go phrase "dial tcp" (not bare "dial", which matched "dialog"); HTML containing "dialog" or a 400 from a non-Ollama server is `unknown`, not VULNERABLE/ok. Checked against a real Ollama: `/api/pull` answers `400 {"error":"invalid model name"}` → `ok`, so healthy scans are not downgraded
- Redirect (301/302/303/307/308) is reported as a likely login/auth front end, not followed
- Tests: `tests/test_v111.py` (stdlib fixture servers); three old tests updated to real Ollama response shapes

**Not done / known limits**
- B7 hostname-inconsistency check, G1 full scenario matrix (only a fixture subset exists), G2 proxy snippets for nginx/Traefik, G3 Docker/WSL research, G4 posture docs → v1.2.0
- Platform detection uses the local OS for any loopback target, so WSL/Docker/SSH-tunnelled Ollama gets the wrong OS block (G3)
- Not re-verified in this release: the pre-existing compliance control IDs (none added or changed)
- Scope: Ollama-only (llama.cpp/LM Studio/vLLM not supported)

---

## 2026-12-20 — v1.1.0

**Status:** ✅ 201 tests passing; never shipped; superseded by v1.1.1

### What was done

Auth-posture / protected-target redesign (brief: `llmsec-claude-code-brief-2026-12-20`).

**Honesty (P0)**
- 401/403 is now "challenged" (evidence: status, auth scheme, server), not error/unknown
- Unreachable message names target and failure kind (refused/timeout/TLS/DNS); ReadTimeout counts as unreachable
- Modules 2-4 return `NOT_ASSESSED` when challenged; no more `PASS` for untested ssrf/template_injection; compliance output has a "Not assessed" section
- Removed "Bound to loopback (safe)" wording

**Scope model (P1)**
- New `modules/target.py`: scope = loopback_only | beyond_loopback | unknown via TCP connect to all non-loopback local addresses
- Open + loopback-only = INFO (no severity); open + beyond = CRITICAL; open + unknown = WARN
- Binding/scope feed severity; TLS WARN only for non-loopback http://

**Credentials (P2)**
- `--header`, `--bearer-token` (env `OLLAMA_SCAN_BEARER_TOKEN`), `--bearer-token-env`, `--allow-insecure-token`
- Per-target only; never to OSV or LAN probe; no redirects; never printed
- `auth_enforced_verified` + bogus-token negative control; `coverage`, `--require-full-coverage` (exit 3), `reasons` in JSON

**P3**
- `network_exposure` compliance key (EU AI Act Art. 15, SOC2 CC6.6); HIPAA MFA caveat; Caddy bearer template with loopback upstream + Windows note
- Single-module commands set exit codes; reachability probe with `--skip infra`

### Not done
- `--front` architecture verification and real listening-socket lookup (item 13)
- NIST/HIPAA `network_exposure` mappings (citations unverified)

---

## 2026-12-20 — v1.0.3

**Status:** ✅ v1.0.3 live on PyPI, tagged `v1.0.3`, 108 tests passing, CI green

### What was done

**Accuracy audit + hallucination check (full codebase)**
- Identified 14 issues across 6 modules: 1 critical, 8 moderate, 5 minor
- All 15 fixes applied and independently verified (17/17 checks passed)

**`compliance_export.py`**
- HIPAA `template_injection`: corrected control ID `§164.312(a)(2)` → `§164.312(b)` (Audit Controls)
- EU AI Act `auth_posture` + `injection_surface`: Art. 13 (Transparency) → Art. 15 (Cybersecurity robustness)
- NIST AI RMF control IDs: all hyphens replaced with dots (`GV-1.1` → `GV.1.1`, etc.)

**`infra_scan.py`**
- OSV CVE package name: `"ollama"` → `"github.com/ollama/ollama"` (was silently returning no CVEs)
- Implemented `_check_port_exposure()` — was defined but never called (dead code)

**`config_harden.py`**
- Systemd unit: added `Environment="OLLAMA_MODELS=/var/lib/ollama/models"` (fixes silent write failure on hardened installs)
- `_check_binding()`: added live LAN-IP probe, not just URL-string heuristic

**`model_verify.py`**
- Added caveat on PyPI CVE lookup (GGUF ≠ Python packages)
- Standardized `/api/show` payload field to `model` (from `name`)

**`agent_audit.py`**
- Tightened `INGESTION_KEYWORDS`: removed broad single-word terms (`web`, `url`, `http`), added precise multi-word phrases

**`ssrf_probe.py`**
- Removed `/api/push` from docstring (was not implemented)
- Clarified CVE-2026-5530 probe is behavioral, not version-gated

**Sanity-check fixes (code review pass)**

`config_harden.py`
- `_check_binding()` now parses the host with `urlparse` instead of substring matching (`http://evil.com/localhost` no longer reads as loopback)
- LAN-IP probe runs only for loopback targets; remote targets return `unknown` (previously probed the *scanner's* LAN IP and reported on the wrong machine)
- Skips the probe when the hostname resolves to a loopback alias (e.g. `127.0.1.1`)

`infra_scan.py`
- `_check_port_exposure()` reworked: parallel probes, IPv6/hostname-safe (`socket.create_connection`), findings use `status` so the report picks them up
- Other open LLM ports are `INFO` on loopback targets, `WARN` on remote hosts (was always `WARN`, noisy on dev machines); per-port hints (llama.cpp, vLLM, LM Studio)

`cli.py` / `report.py`
- Unreachable target now stops the scan with exit code `2` (previously reported "loopback (safe)" and MEDIUM)
- New `--fail-on low|medium|high|critical|never` (default `high`): exit `1` when overall severity meets the threshold
- `--output json` writes only the JSON document to stdout (banner/tables go to stderr); adds `overall_severity`
- `--output` and `--fail-on` values validated; `report.render()` returns the severity
- Port-exposure `WARN` now contributes MEDIUM to overall severity

**Tests:** 91 → 108 (`tests/test_cli.py` added; new cases for binding, port exposure)

**Repo hygiene**
- Untracked committed pytest/uv scratch files under `.openclaw/`
- Added `.gitattributes` (`* text=auto eol=lf`) to stop CRLF churn
- Work split into logical commits

**Behaviour change:** default `--fail-on high` means scans with HIGH/CRITICAL findings now exit `1`. Use `--fail-on never` for the old always-0 behaviour.

### Known / not yet addressed
- `model_verify._lookup_model_cve` queries the OSV PyPI ecosystem (never matches Ollama models) and sends model names to a third party — candidate for removal
- SSRF probe POSTs to `/api/pull`; "read-only" wording in README/Show HN should be softened, and the `"dial"` substring signal validated against a real instance
- Systemd template: `RestrictAddressFamilies` comment claims loopback-only (it isn't); `ReadWritePaths` is redundant
- NIST AI RMF ID format (`GV.1.1`) unverified against NIST notation
- Version string duplicated in `pyproject.toml`, `__init__.py`, `cli.py`; `requires-python >=3.14` is restrictive

### Next
- Validate against a real vulnerable and a hardened Ollama instance
- Address the "Known / not yet addressed" items above (candidates for v1.0.4)

**Release:** version bumped to `1.0.3` across `pyproject.toml`, `__init__.py`, `cli.py`, `uv.lock`; pushed to `main`; published to PyPI; tagged `v1.0.3`.

---

## 2026-12-19 — v1.0.2

**Status:** ✅ v1.0.2 live on PyPI

### What was done

**`agent_audit.py` — Narrow injection surface scan to system+template fields**
- `_audit_inter_agent_trust`: replaced `modelfile` field with `template` in scan text construction — `modelfile` is a raw dump including metadata noise; `template` is the actual prompt template
- `_audit_injection_surface`: same fix — now scans `system + template` only, reducing false positives from modelfile metadata
- Added `tests/test_agent_audit.py` coverage for the corrected field scope (+58 lines)

**Version bumped:** 1.0.2 across `pyproject.toml`, `__init__.py`, `cli.py`
**CI:** Green ✅

---

## 2026-12-19 — v1.0.1

**Status:** ✅ v1.0.1 live on PyPI

### What was done

**`ssrf_probe.py` — Remove stale CVE-2026-5530 note**
- Removed `console.print("[dim]CVE-2026-5530 formal check: planned for v0.3[/dim]")` — stale placeholder from Phase 1 scaffold; the SSRF probe was fully implemented in v1.0.0

**`report.py` — Fix findings summary aggregation logic**
- Fixed bug in findings summary aggregation (+28 lines); logic was incorrectly counting/grouping findings across modules
- Added comprehensive tests in `tests/test_report.py` (+83 lines) covering aggregation edge cases

**Version bumped:** 1.0.1 across `pyproject.toml`, `__init__.py`, `cli.py`
**CI:** Green ✅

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
- OS: Windows NT 10.0 x64 (<dev-host>)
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
- OS: Windows NT 10.0 x64 (<dev-host>)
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
- OS: Windows NT 10.0 x64 (<dev-host>)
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
- [x] Register PyPI account + claim `ollama-scan` package name (done)
- [ ] Publish to PyPI (after registration)

### Environment
- OS: Windows NT 10.0 x64 (<dev-host>)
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
- OS: Windows NT 10.0 x64 (<dev-host>)
- Python: 3.14.6
- uv: 0.13.14
- ollama running locally at: `http://localhost:11434`

---

_Log format: one entry per dev session. Keep it honest — stubs are stubs, TODO is TODO._
