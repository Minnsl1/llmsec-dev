"""
Module 6 — Compliance-Mapped Report Generation

Output formats: Markdown | JSON | HTML
Compliance maps:
- OWASP LLM Top 10 2026
- HIPAA §164.312 technical safeguards
- SOC2 Trust Service Criteria (CC6, CC7)
"""
from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from ollama_scan.modules import agent_audit, model_verify, target
from ollama_scan.modules.compliance_export import (
    run_compliance_export,
    not_assessed_findings,
    unmapped_findings,
    render_compliance_markdown,
    render_compliance_json,
)

console = Console()

# OWASP LLM Top 10 2026 — IDs and titles as published 2026-08-04:
# https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/README.md
# Which finding sits under which entry is this tool's interpretation.
OWASP_MAP = {
    "auth": {
        "id": None,  # no matching 2026 entry
        "name": "Unauthenticated API",
        "relevance": "Unauthenticated API = any caller can inject prompts or extract model data.",
    },
    "tls": {
        "id": "LLM02",
        "name": "Sensitive Information Disclosure",
        "relevance": "Plaintext HTTP exposes inference traffic (prompts, completions) on the network.",
    },
    "ssrf": {
        "id": None,  # no matching 2026 entry
        "name": "SSRF via /api/pull",
        "relevance": "SSRF in /api/pull allows internal network scanning via the Ollama process.",
    },
    "model": {
        "id": "LLM04",
        "name": "Supply Chain",
        "relevance": "Tampered GGUF files or injected chat templates compromise model integrity.",
    },
    "agent": {
        "id": "LLM03",
        "name": "Excessive Agency",
        "relevance": "Agents with unrestricted tool access (shell, file write, network) = critical blast radius.",
    },
}


# Statuses that indicate a real issue in a module
_ISSUE_STATUSES = {"VULNERABLE", "WARN", "FAIL", "ERROR"}


def _has_status(data, wanted: set[str]) -> bool:
    """True if any nested status/result value is in ``wanted``."""
    if isinstance(data, dict):
        return any(
            (k in ("status", "result") and isinstance(v, str) and v.upper() in wanted) or _has_status(v, wanted)
            for k, v in data.items()
        )
    if isinstance(data, list):
        return any(_has_status(item, wanted) for item in data)
    return False


def _module_has_issues(data) -> bool:
    """True if the module reported anything in _ISSUE_STATUSES.  Clean results
    (OK, CLEAN, BASELINE_MATCH, SKIPPED, INFO, PASS, …) return False."""
    if _has_status(data, _ISSUE_STATUSES):
        return True
    if not isinstance(data, dict):
        return False
    # model_verify reports through these rather than a status field
    return bool(data.get("findings")) or any(r.get("status") == "CHANGED" for r in data.get("sha256_results") or [])


_RANK = {"INFO": -1, "LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

MODULE_KEYS = ("infra_scan", "model_verify", "ssrf_probe", "agent_audit", "config_harden")


def _severity_with_reasons(findings: dict) -> tuple[str, list[str]]:
    """Overall severity plus the reasons that set it, strongest first."""
    hits: list[tuple[str, str]] = []
    rated: dict[str, int] = {}  # module -> highest rank a specific rule gave it

    def hit(module: str, level: str, why: str) -> None:
        hits.append((level, why))
        rated[module] = max(rated.get(module, -1), _RANK.get(level, _RANK["MEDIUM"]))

    infra = findings.get("infra_scan", {})
    auth = infra.get("auth", {})
    auth_status = auth.get("status")
    binding = findings.get("config_harden", {}).get("binding", {})
    scope = auth.get("scope") or infra.get("scope", {}).get("scope")

    if auth_status == "VULNERABLE" and scope != "loopback_only":
        hit("infra_scan", "CRITICAL", "unauthenticated API reachable beyond loopback")
    elif auth_status == "WARN":
        hit("infra_scan", "MEDIUM", auth.get("detail") or "authentication posture needs review")
    # Exposure beyond loopback is only a finding when auth is not verified as enforced.
    exposed = binding.get("status") == "VULNERABLE" or scope == "beyond_loopback"
    unexpected = auth.get("challenge") == "unexpected"  # answered, but not as Ollama: nothing to rate
    if exposed and auth_status != "ok" and auth_status != "VULNERABLE" and not unexpected:
        hit(
            "config_harden" if binding.get("status") == "VULNERABLE" else "infra_scan",
            "CRITICAL" if binding.get("status") == "VULNERABLE" and not auth_status else "HIGH",
            "port is exposed beyond loopback and authentication is not verified",
        )
    if infra.get("tls", {}).get("status") == "WARN":
        hit("infra_scan", "MEDIUM", "plaintext HTTP while the port is reachable beyond loopback")
    if infra.get("hostname_consistency", {}).get("status") == "WARN":
        hit("infra_scan", "MEDIUM", "front end answers inconsistently across hostnames")
    if any(p.get("status") == "WARN" for p in infra.get("port_exposure", [])):
        hit("infra_scan", "MEDIUM", "additional LLM ports open on a non-loopback host")
    if any(p.get("result") == "VULNERABLE" for p in findings.get("ssrf_probe", {}).get("probes", [])):
        hit("ssrf_probe", "HIGH", "SSRF probe succeeded")
    if findings.get("model_verify", {}).get("findings"):
        hit("model_verify", "HIGH", "chat template injection patterns found")
    for r in findings.get("model_verify", {}).get("sha256_results") or []:
        if r.get("status") == "CHANGED":
            hit("model_verify", "CRITICAL", "model digest changed since baseline")
            break
    advisories = _advisories(infra)
    affected = [a for a in advisories if a.get("status") == "AFFECTED"]
    if affected:
        worst = max((a.get("severity", "MEDIUM") for a in affected), key=lambda s: _RANK.get(s, _RANK["MEDIUM"]))
        hit("infra_scan", worst, f"{len(affected)} advisories affect the detected Ollama version")
    unverified = sum(1 for a in advisories if a.get("status") == "UNVERIFIED")
    if unverified:
        hit(
            "infra_scan",
            "LOW",
            f"{unverified} advisories with no recorded fixed version (applicability unverified)",
        )
    # Floor: a module shown as "Issues Found" never leaves the report at INFO.
    for name, data in findings.items():
        if not _module_has_issues(data):
            continue
        level = "MEDIUM" if _has_status(data, {"ERROR"}) else "LOW"
        if rated.get(name, -1) < _RANK[level]:
            parts = [key for key, value in data.items() if _has_status(value, _ISSUE_STATUSES)]
            hits.append((level, f"{name} reported issues" + (f" ({', '.join(parts)})" if parts else "")))
    if not hits:
        return "INFO", []
    hits.sort(key=lambda h: -_RANK[h[0]])
    return hits[0][0], [f"{lvl}: {why}" for lvl, why in hits]


def _severity(findings: dict) -> str:
    """Determine overall severity from results."""
    return _severity_with_reasons(findings)[0]


def _advisories(data) -> list[dict]:
    """Advisories carried by a module result (only infra_scan has any)."""
    return (data.get("cves") or []) if isinstance(data, dict) else []


def _module_not_assessed(data) -> bool:
    """True if any status/result in the module is NOT_ASSESSED."""
    if isinstance(data, dict):
        for k, v in data.items():
            if k in ("status", "result") and isinstance(v, str) and v.upper() == "NOT_ASSESSED":
                return True
            if _module_not_assessed(v):
                return True
    elif isinstance(data, list):
        return any(_module_not_assessed(i) for i in data)
    return False


# Assessment levels, independent of whether issues were found:
#   full | partial (some sub-checks not assessed) | none | na (nothing to assess)
_UNUSABLE_AUTH = ("unknown", "unreachable", "error")
_DEFAULT_NONE_REASON = "target requires credentials"


def _guess_name(data) -> str | None:
    if isinstance(data, dict):
        if "auth" in data and "version" in data:
            return "infra_scan"
        if "probes" in data:
            return "ssrf_probe"
    return None


_INTEGRITY_GAPS = {
    "NO_DIGEST": "{n} model(s) report no digest; integrity not checked for them",
    "BASELINE_UNREADABLE": "model baseline is unreadable; integrity not assessed for {n} model(s)",
    "BASELINE_NOT_SAVED": "model baseline could not be saved for {n} model(s)",
}


def _integrity_gaps(results: list) -> list[str]:
    """Why some models' digests were not checked or recorded."""
    counts = {status: sum(r.get("status") == status for r in results) for status in _INTEGRITY_GAPS}
    return [_INTEGRITY_GAPS[status].format(n=n) for status, n in counts.items() if n]


def module_assessment(data, name: str | None = None) -> tuple[str, str]:
    """``(level, reason)`` — the one place that decides whether a module assessed the target."""
    name = name or _guess_name(data)
    if not isinstance(data, dict):
        return "full", ""
    status = str(data.get("status", "")).upper()
    if status == "NOT_APPLICABLE":
        return "na", data.get("reason") or "nothing to assess"
    if status == "NOT_ASSESSED":
        return "none", data.get("reason") or _DEFAULT_NONE_REASON
    if name == "infra_scan":
        auth = data.get("auth", {})
        if auth.get("challenge") == "unexpected" or auth.get("status") in _UNUSABLE_AUTH:
            return "none", auth.get("detail") or "target did not give a usable answer"
        if _module_not_assessed(data):
            return "partial", "some checks could not run (e.g. CVE lookup needs a readable version)"
        return "full", ""
    gaps = []
    if data.get("unreadable"):  # some models could not be read (all of them is NOT_ASSESSED above)
        gaps.append(data.get("reason") or "some models could not be read")
    gaps += _integrity_gaps(data.get("sha256_results") or [])
    if gaps:
        return "partial", "; ".join(gaps)
    if name == "ssrf_probe":
        probes = data.get("probes", [])
        unusable = sum(p.get("result") not in ("ok", "VULNERABLE", "WARN") for p in probes)
        if probes and unusable == len(probes):
            return "none", "no probe produced a usable result"
        if unusable:
            return "partial", f"{unusable} of {len(probes)} SSRF probes gave no usable answer"
    if _module_not_assessed(data):
        return "none", _DEFAULT_NONE_REASON
    return "full", ""


# What a clean result was limited to: the short form in the table, the long one in the scope limits.
_OK_LIMITS = {
    "model_verify": "baseline + template keywords",
    "ssrf_probe": "/api/pull only",
    "agent_audit": "Ollama-visible config only",
}
_SCOPE_LIMITS = {
    "model_verify": "digest is compared with the first scan, not a registry; template check is a keyword match",
    "ssrf_probe": "probes POST /api/pull only; other endpoints and Ollama versions' other URL-fetching "
                  "paths are not tested",
    "agent_audit": agent_audit.SCOPE_NOTE,
}


def _module_label(data, name: str | None = None) -> str:
    if _module_has_issues(data):
        return "⚠ Issues Found"
    if _advisories(data):
        return "⚠ Advisories"
    level, reason = module_assessment(data, name)
    if level == "none":
        return "➖ Not assessed"
    if level == "na":
        return f"➖ Not applicable — {reason}"
    if level == "partial":
        return "◐ Partially assessed"
    return f"✅ OK ({_OK_LIMITS[name]})" if name in _OK_LIMITS else "✅ OK"


def _scope_limit(data, name: str) -> str | None:
    """The standing limit on what a module that did run can see, if it has one."""
    if name in _SCOPE_LIMITS and module_assessment(data, name)[0] in ("full", "partial"):
        return _SCOPE_LIMITS[name]
    return None


def coverage(findings: dict, skipped: list[str] | None = None) -> dict:
    """
    ``{"coverage": "full"|"partial", "reasons": [...], "notes": [...]}`` — which modules
    actually assessed the target. ``notes`` are limits that hold even at "full".
    """
    reasons: list[str] = []
    for name in MODULE_KEYS:
        if name in findings:
            level, why = module_assessment(findings[name], name)
            if level == "none":
                reasons.append(f"{name}: not assessed ({why})")
            elif level == "na":
                reasons.append(f"{name}: not applicable ({why})")
            elif level == "partial":
                reasons.append(f"{name}: partially assessed ({why})")
        else:
            reasons.append(f"{name}: skipped")
    notes = [f"{name}: {note}" for name, data in findings.items() if (note := _scope_limit(data, name))]
    return {"coverage": "partial" if reasons else "full", "reasons": reasons, "notes": notes}


def module_status(findings: dict) -> dict:
    """Per-module ``{"issues", "assessment", "reason"}`` for the JSON output."""
    out = {}
    for name, data in findings.items():
        level, why = module_assessment(data, name)
        out[name] = {"issues": _module_has_issues(data), "assessment": level, "reason": why}
        if note := _scope_limit(data, name):
            out[name]["scope_limit"] = note
        if _advisories(data):
            out[name]["advisories"] = len(_advisories(data))
    return out


_OWASP_KEYS = {
    "auth": ("auth_posture",),
    "tls": ("tls",),
    "ssrf": ("ssrf",),
    "model": ("template_injection",),
    "agent": ("tool_schema", "inter_agent_trust", "injection_surface"),
}
_OWASP_TRIGGER = {"VULNERABLE", "WARN", "FAIL"}


def owasp_entries(findings: dict) -> list[dict]:
    """
    OWASP LLM Top 10 entries that apply to *this* scan: ``triggered`` when the
    mapped finding fired, ``not_assessed`` when its check had no usable data.
    Entries with a clean result are omitted, so the section never reads as a
    list of detected issues the scan did not find. The exception is the agent
    entry: a clean audit sees only part of an agent, so it stays, as
    ``assessed_limited``.
    """
    flat = _extract_compliance_findings(findings)
    sha_changed = any(r.get("status") == "CHANGED" for r in findings.get("model_verify", {}).get("sha256_results") or [])
    out: list[dict] = []
    for key, flat_keys in _OWASP_KEYS.items():
        values = [str(flat.get(k, "")).upper() for k in flat_keys]
        if any(v in _OWASP_TRIGGER for v in values) or (key == "model" and sha_changed):
            state = "triggered"
        elif any(v == "NOT_ASSESSED" for v in values):
            state = "not_assessed"
        elif key == "agent" and "CLEAN" in values:
            state = "assessed_limited"
        else:
            continue
        out.append({**OWASP_MAP[key], "state": state})
    return out


_FULL_MEANS = ("every module ran and gave a usable answer; this is not a statement that the target "
               "is secure (see scope limits)")


def _coverage_detail(cov: dict) -> str:
    """The text after ``Coverage: full|partial``."""
    if not cov["reasons"]:
        return _FULL_MEANS
    return "; ".join(cov["reasons"]) + (" (see scope limits)" if cov["notes"] else "")


def _md(value) -> str:
    """One line that cannot open HTML, a link or a new table cell."""
    text = target.clean(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|").replace("](", "]\\(")


def _render_markdown(findings: dict, cov: dict | None = None, meta: dict | None = None) -> str:
    """Generate Markdown report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev, drivers = _severity_with_reasons(findings)
    lines = [
        "# 🔐 ollama-scan Security Report",
        f"**Generated:** {now}  ",
        f"**Overall Severity:** {sev}  ",
        f"**Severity drivers:** {_md('; '.join(drivers)) if drivers else 'no findings above INFO'}  ",
        *([f"**Coverage:** {cov['coverage']} — {_md(_coverage_detail(cov))}  "] if cov else []),
        *([f"**Scope limits:** {_md('; '.join(cov['notes']))}  "] if cov and cov["notes"] else []),
        *([f"**Credentials:** {_md(meta['credentials'])}  "] if meta and meta.get("credentials") else []),
        "",
        "---",
        "",
        "## Findings Summary",
        "",
        "| Module | Status |",
        "|--------|--------|",
    ]

    for module, data in findings.items():
        lines.append(f"| {module} | {_md(_module_label(data, module))} |")

    digests = findings.get("model_verify", {}).get("sha256_results") or []
    if digests:
        lines += ["", "---", "", "## Model Integrity", "", model_verify.INTEGRITY_NOTE, "",
                  "| Model | Status |", "|-------|--------|"]
        lines += [f"| {_md(r.get('model', ''))} | {_md(r.get('status', ''))} |" for r in digests]

    probes = findings.get("ssrf_probe", {}).get("probes") or []
    if probes:
        lines += ["", "---", "", "## SSRF Probes", "",
                  "| Endpoint | Payload | Result | HTTP | Server header | Response body |",
                  "|----------|---------|--------|------|---------------|---------------|"]
        for p in probes:
            cells = (p.get(k) for k in ("endpoint", "payload", "result", "status_code", "server_header", "response_body"))
            lines.append("| " + " | ".join("—" if c is None else _md(c) for c in cells) + " |")

    found = _advisories(findings.get("infra_scan"))
    if found:
        lines += ["", "---", "", "## Known Vulnerability Advisories", ""]
        for a in found:
            aliases = f" ({', '.join(a['aliases'])})" if a.get("aliases") else ""
            lines.append(f"- {_md(a['id'] + aliases)} — {_md(a['status'])}: {_md(a.get('summary', ''))}")
            lines.append(f"  {_md(a.get('url', ''))}")
        if any(a["status"] == "UNVERIFIED" for a in found):
            lines += ["", "UNVERIFIED: the database records no fixed version, so whether this version is "
                          "affected is unknown. Check the upstream advisory."]

    lines += [
        "",
        "---",
        "",
        "## OWASP LLM Top 10 2026 Mapping",
        "",
    ]
    entries = owasp_entries(findings)
    if not entries:
        lines += ["No OWASP-mapped findings were triggered or left unassessed.", ""]
    for entry in entries:
        label = entry["id"] or "No OWASP mapping"
        if entry["state"] == "triggered":
            lines.append(f"### {label} — {entry['name']}")
            lines.append(f"> {entry['relevance']}")
        elif entry["state"] == "assessed_limited":
            lines.append(f"### {label} — {entry['name']} (assessed within Ollama-visible scope only)")
            lines.append(f"> No issue found. The agent audit {agent_audit.SCOPE_NOTE}.")
        else:
            lines.append(f"### {label} — {entry['name']} (not assessed)")
            lines.append("> No usable data for this check, so it is neither confirmed nor ruled out.")
        lines.append("")

    return "\n".join(lines)


def _render_html(findings: dict, cov: dict | None = None) -> str:
    """Generate a self-contained HTML report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev, drivers = _severity_with_reasons(findings)

    def esc(value) -> str:
        return html.escape(str(value))

    sev_color = {
        "CRITICAL": "#e74c3c",
        "HIGH": "#e67e22",
        "MEDIUM": "#f39c12",
        "LOW": "#2ecc71",
        "INFO": "#3498db",
    }.get(sev, "#95a5a6")

    # Build findings rows
    module_rows = ""
    for module, data in findings.items():
        has_issues = _module_has_issues(data)
        icon = _module_label(data, module)
        color = "#e74c3c" if has_issues else ("#2ecc71" if module_assessment(data, module)[0] == "full" else "#f39c12")
        style = f'style="color:{color}"'
        module_rows += f"<tr><td>{esc(module)}</td><td {style}>{esc(icon)}</td></tr>\n"

    # Build OWASP rows
    owasp_rows = ""
    for entry in owasp_entries(findings):
        relevance = {
            "triggered": entry["relevance"],
            "not_assessed": "Not assessed — no usable data for this check.",
            "assessed_limited": f"No issue found, assessed within Ollama-visible scope only: the agent audit {agent_audit.SCOPE_NOTE}.",
        }[entry["state"]]
        owasp_rows += (
            f"<tr>"
            f"<td><strong>{esc(entry['id'] or '—')}</strong></td>"
            f"<td>{esc(entry['name'])}{'' if entry['id'] else ' (no OWASP mapping)'}</td>"
            f"<td>{esc(relevance)}</td>"
            f"</tr>\n"
        )
    if not owasp_rows:
        owasp_rows = '<tr><td colspan="3">No OWASP-mapped findings were triggered or left unassessed.</td></tr>\n'

    # SHA256 integrity section
    sha256_rows = ""
    for r in findings.get("model_verify", {}).get("sha256_results", []):
        status = r.get("status", "")
        status_color = {
            "BASELINE_MATCH": "#2ecc71",
            "NEW": "#3498db",
            "CHANGED": "#e74c3c",
            "NO_DIGEST": "#95a5a6",
            "BASELINE_UNREADABLE": "#f39c12",
            "BASELINE_NOT_SAVED": "#f39c12",
        }.get(status, "#95a5a6")
        sha256_rows += (
            f"<tr>"
            f"<td>{esc(r.get('model', ''))}</td>"
            f"<td style='font-family:monospace;font-size:0.85em'>{esc(str(r.get('sha256', ''))[:32])}…</td>"
            f"<td style='color:{status_color};font-weight:bold'>{esc(status)}</td>"
            f"</tr>\n"
        )

    sha256_section = ""
    if sha256_rows:
        sha256_section = f"""
        <h2>SHA256 Model Integrity</h2>
        <p>{model_verify.INTEGRITY_NOTE}</p>
        <table>
          <thead><tr><th>Model</th><th>SHA256</th><th>Status</th></tr></thead>
          <tbody>{sha256_rows}</tbody>
        </table>
        """

    probe_rows = ""
    for p in findings.get("ssrf_probe", {}).get("probes") or []:
        cells = (p.get(k) for k in ("endpoint", "payload", "result", "status_code", "server_header", "response_body"))
        probe_rows += "<tr>" + "".join(f"<td>{'—' if c is None else esc(c)}</td>" for c in cells) + "</tr>\n"
    probe_section = ""
    if probe_rows:
        probe_section = f"""
        <h2>SSRF Probes</h2>
        <table>
          <thead><tr><th>Endpoint</th><th>Payload</th><th>Result</th><th>HTTP</th><th>Server header</th><th>Response body</th></tr></thead>
          <tbody>{probe_rows}</tbody>
        </table>
        """

    advisory_rows = "".join(
        f"<tr><td><a href=\"{html.escape(a.get('url', ''))}\">{html.escape(a['id'])}</a></td>"
        f"<td>{esc(a['status'])}</td><td>{esc(', '.join(a.get('aliases') or []))}</td>"
        f"<td>{esc(a.get('summary', ''))}</td></tr>\n"
        for a in _advisories(findings.get("infra_scan"))
    )
    advisory_section = ""
    if advisory_rows:
        advisory_section = f"""
        <h2>Known Vulnerability Advisories</h2>
        <table>
          <thead><tr><th>Advisory</th><th>Status</th><th>Aliases</th><th>Summary</th></tr></thead>
          <tbody>{advisory_rows}</tbody>
        </table>
        """

    coverage_html = ""
    if cov:
        coverage_html = f"<p><strong>Coverage:</strong> {esc(cov['coverage'])} — {esc(_coverage_detail(cov))}</p>"
        if cov["notes"]:
            coverage_html += f"<p><strong>Scope limits:</strong> {esc('; '.join(cov['notes']))}</p>"

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ollama-scan Security Report</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
           background:#1a1a2e; color:#e0e0e0; margin:0; padding:2rem; }}
    h1 {{ color:#00d4ff; }}
    h2 {{ color:#a0c4ff; border-bottom:1px solid #333; padding-bottom:0.3rem; }}
    .badge {{ display:inline-block; padding:0.3rem 1rem; border-radius:4px;
              color:#fff; font-weight:bold; background:{sev_color}; font-size:1.1rem; }}
    table {{ border-collapse:collapse; width:100%; margin-bottom:2rem; }}
    th {{ background:#0f3460; color:#00d4ff; padding:0.6rem 1rem; text-align:left; }}
    td {{ padding:0.5rem 1rem; border-bottom:1px solid #2a2a4a; }}
    tr:hover td {{ background:#1e1e3f; }}
    .footer {{ color:#555; font-size:0.85rem; margin-top:3rem; }}
  </style>
</head>
<body>
  <h1>🔐 ollama-scan Security Report</h1>
  <p><strong>Generated:</strong> {now}</p>
  <p><strong>Overall Severity:</strong> <span class="badge">{sev}</span></p>
  <p><strong>Severity drivers:</strong> {esc('; '.join(drivers) if drivers else 'no findings above INFO')}</p>
  {coverage_html}

  <h2>Findings Summary</h2>
  <table>
    <thead><tr><th>Module</th><th>Status</th></tr></thead>
    <tbody>{module_rows}</tbody>
  </table>

  {sha256_section}
  {probe_section}
  {advisory_section}

  <h2>OWASP LLM Top 10 2026 Mapping</h2>
  <table>
    <thead><tr><th>ID</th><th>Category</th><th>Relevance</th></tr></thead>
    <tbody>{owasp_rows}</tbody>
  </table>

  <div class="footer">
    Generated by <strong>ollama-scan</strong> — LLM Infrastructure Security Scanner
  </div>
</body>
</html>"""
    return document


def _extract_compliance_findings(findings: dict) -> dict:
    """Extract a flat {finding_key: status} dict from raw module findings."""
    flat: dict[str, str] = {}

    # auth_posture — from infra_scan
    auth_status = findings.get("infra_scan", {}).get("auth", {}).get("status", "")
    if auth_status:
        flat["auth_posture"] = auth_status.upper()

    # network_exposure — reachable beyond loopback without verified access control.
    # Separate from auth_posture; a challenged (protected) endpoint is not flagged.
    binding = findings.get("config_harden", {}).get("binding", {})
    scope = findings.get("infra_scan", {}).get("auth", {}).get("scope") or binding.get("scope")
    exposed = binding.get("status") == "VULNERABLE" or scope == "beyond_loopback"
    unexpected = findings.get("infra_scan", {}).get("auth", {}).get("challenge") == "unexpected"
    if exposed and auth_status.lower() != "ok" and not unexpected:
        flat["network_exposure"] = "WARN"

    # tls — from infra_scan
    tls_status = findings.get("infra_scan", {}).get("tls", {}).get("status", "")
    if tls_status:
        flat["tls"] = tls_status.upper()

    # ssrf — from ssrf_probe: any VULNERABLE probe → VULNERABLE, else PASS
    # PASS only when every probe was actually exercised and came back clean.
    probes = findings.get("ssrf_probe", {}).get("probes", [])
    if probes:
        results = [p.get("result", "").upper() for p in probes]
        if "VULNERABLE" in results:
            flat["ssrf"] = "VULNERABLE"
        elif "WARN" in results:
            flat["ssrf"] = "WARN"
        elif all(r == "OK" for r in results):
            flat["ssrf"] = "PASS"
        else:
            flat["ssrf"] = "NOT_ASSESSED"

    # template_injection — from model_verify: non-empty findings list → WARN
    mv = findings.get("model_verify", {})
    mv_findings = mv.get("findings", [])
    if isinstance(mv_findings, list) and mv:
        if mv_findings:
            flat["template_injection"] = "WARN"
        elif mv.get("status") == "NOT_ASSESSED" or mv.get("unreadable") or not mv.get("models"):
            flat["template_injection"] = "NOT_ASSESSED"  # no model templates were inspected
        else:
            flat["template_injection"] = "PASS"

    # tool_schema / inter_agent_trust / injection_surface — from agent_audit
    agent = findings.get("agent_audit", {})
    if agent:
        tool_status = agent.get("tool_audit", {}).get("status", "")
        if tool_status:
            flat["tool_schema"] = tool_status.upper()

        ia_status = agent.get("inter_agent_trust", {}).get("status", "")
        if ia_status:
            flat["inter_agent_trust"] = ia_status.upper()

        inj_status = agent.get("injection_surface", {}).get("status", "")
        if inj_status:
            flat["injection_surface"] = inj_status.upper()

    infra = findings.get("infra_scan", {})
    statuses = {a.get("status") for a in _advisories(infra)}
    if "AFFECTED" in statuses:
        flat["known_vulnerabilities"] = "WARN"
    elif "UNVERIFIED" in statuses:
        flat["known_vulnerabilities"] = "UNVERIFIED"
    if "NOT_ASSESSED" in statuses or infra.get("cve_check", {}).get("status") == "NOT_ASSESSED":
        flat["cve_lookup"] = "NOT_ASSESSED"
    if infra.get("port_exposure_check", {}).get("status") == "NOT_ASSESSED":
        flat["port_exposure"] = "NOT_ASSESSED"

    # Modules that assessed nothing report NOT_ASSESSED here, matching the summary table and coverage.
    keys_by_module = {
        "infra_scan": ("auth_posture",),
        "model_verify": ("template_injection",),
        "ssrf_probe": ("ssrf",),
        "agent_audit": ("tool_schema", "inter_agent_trust", "injection_surface"),
    }
    for name, keys in keys_by_module.items():
        if name not in findings:
            continue
        level, _ = module_assessment(findings[name], name)
        for key in keys:
            if level in ("none", "na") and (key in flat or name != "infra_scan"):
                flat[key] = "NOT_ASSESSED"
            elif flat.get(key) == "SKIPPED":
                flat[key] = "NOT_ASSESSED"
    return flat


def render(
    findings: dict,
    fmt: str = "markdown",
    report_file: str | None = None,
    profile: str | None = None,
    meta: dict | None = None,
) -> str:
    """Render and print the final report. Returns the overall severity.

    ``meta`` carries scan-level context (target, credentials label, skipped
    modules); it is shown in JSON/Markdown and never contains credential values.

    For ``fmt == "json"`` and ``"markdown"`` stdout carries only the document;
    decorations go to stderr so the output can be piped or redirected to a file.
    """
    findings = target.scrub(findings)
    sev, reasons = _severity_with_reasons(findings)
    meta = meta or {}
    cov = coverage(findings, meta.get("skipped"))
    console = globals()["console"] if fmt == "html" else Console(stderr=True)
    console.rule("[cyan]Module 6 — Compliance Report[/cyan]")

    # Build compliance section if a profile is provided
    compliance_result: dict = {}
    na: list[dict] = []
    unmapped: dict = {}
    if profile:
        flat_findings = _extract_compliance_findings(findings)
        compliance_result = run_compliance_export(flat_findings, profile=profile)
        na = not_assessed_findings(flat_findings, profile=profile)
        unmapped = unmapped_findings(flat_findings, profile=profile)

    if fmt == "json":
        output_data = dict(findings)
        if compliance_result:
            output_data["compliance"] = render_compliance_json(compliance_result, na, unmapped)
        output_data["overall_severity"] = sev
        output_data["reasons"] = reasons
        output_data["coverage"] = cov["coverage"]
        output_data["coverage_reasons"] = cov["reasons"]
        output_data["coverage_notes"] = cov["notes"]
        output_data["module_status"] = module_status(findings)
        output_data["owasp"] = owasp_entries(findings)
        if meta:
            output_data["scan"] = {k: v for k, v in meta.items() if k != "skipped"}
        print(json.dumps(output_data, indent=2, default=str))
    elif fmt == "html":
        html_content = _render_html(findings, cov)
        out_path = Path(report_file) if report_file else Path("ollama-scan-report.html")
        out_path.write_text(html_content, encoding="utf-8")
        console.print("[green]HTML report saved to:[/green]", target.plain(out_path.resolve()))
        if compliance_result:
            console.print(render_compliance_markdown(compliance_result, na, unmapped), markup=False, emoji=False, soft_wrap=True)
    else:
        # Default: Markdown
        print(_render_markdown(findings, cov, meta))
        if compliance_result:
            print(render_compliance_markdown(compliance_result, na, unmapped))

    color = {"CRITICAL": "red", "HIGH": "orange1", "MEDIUM": "yellow", "LOW": "green", "INFO": "cyan"}.get(sev, "white")
    console.print(Panel.fit(
        f"[bold {color}]Overall Severity: {sev}[/bold {color}]",
        border_style=color,
    ))
    console.print()
    return sev
