"""
Module 6 — Compliance-Mapped Report Generation

Output formats: Markdown | JSON | HTML
Compliance maps:
- OWASP LLM Top 10 2026
- HIPAA §164.312 technical safeguards
- SOC2 Trust Service Criteria (CC6, CC7)
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from ollama_scan.modules.compliance_export import (
    run_compliance_export,
    render_compliance_markdown,
    render_compliance_json,
)

console = Console()

# OWASP LLM Top 10 2026 — simplified mapping
OWASP_MAP = {
    "auth": {
        "id": "LLM01",
        "name": "Prompt Injection / Unauthorized Access",
        "relevance": "Unauthenticated API = any caller can inject prompts or extract model data.",
    },
    "tls": {
        "id": "LLM06",
        "name": "Sensitive Information Disclosure",
        "relevance": "Plaintext HTTP exposes inference traffic (prompts, completions) on the network.",
    },
    "ssrf": {
        "id": "LLM07",
        "name": "System Prompt Leakage / SSRF",
        "relevance": "SSRF in /api/pull allows internal network scanning via the Ollama process.",
    },
    "model": {
        "id": "LLM03",
        "name": "Training Data Poisoning / Supply Chain",
        "relevance": "Tampered GGUF files or injected chat templates compromise model integrity.",
    },
    "agent": {
        "id": "LLM08",
        "name": "Excessive Agency",
        "relevance": "Agents with unrestricted tool access (shell, file write, network) = critical blast radius.",
    },
}


# Statuses that indicate a real issue in a module
_ISSUE_STATUSES = {"VULNERABLE", "WARN", "FAIL", "ERROR"}


def _module_has_issues(data) -> bool:
    """Recursively walk module findings and return True if any status/result
    value is in _ISSUE_STATUSES.  Clean results (OK, CLEAN, VERIFIED, SKIPPED,
    INFO, PASS, …) return False."""
    if isinstance(data, dict):
        for k, v in data.items():
            if k in ("status", "result") and isinstance(v, str) and v.upper() in _ISSUE_STATUSES:
                return True
            if _module_has_issues(v):
                return True
    elif isinstance(data, list):
        for item in data:
            if _module_has_issues(item):
                return True
    return False


def _severity(findings: dict) -> str:
    """Determine overall severity from results."""
    vulns = []
    if findings.get("infra_scan", {}).get("auth", {}).get("status") == "VULNERABLE":
        vulns.append("CRITICAL")
    if findings.get("infra_scan", {}).get("tls", {}).get("status") == "WARN":
        vulns.append("MEDIUM")
    if any(p.get("status") == "WARN" for p in findings.get("infra_scan", {}).get("port_exposure", [])):
        vulns.append("MEDIUM")
    if any(p.get("result") == "VULNERABLE" for p in findings.get("ssrf_probe", {}).get("probes", [])):
        vulns.append("HIGH")
    if findings.get("model_verify", {}).get("findings"):
        vulns.append("HIGH")
    if findings.get("model_verify", {}).get("sha256_results"):
        for r in findings["model_verify"]["sha256_results"]:
            if r.get("status") == "CHANGED":
                vulns.append("CRITICAL")
                break
    if not vulns:
        return "LOW"
    if "CRITICAL" in vulns:
        return "CRITICAL"
    if "HIGH" in vulns:
        return "HIGH"
    return "MEDIUM"


def _render_markdown(findings: dict) -> str:
    """Generate Markdown report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev = _severity(findings)
    lines = [
        "# 🔐 ollama-scan Security Report",
        f"**Generated:** {now}  ",
        f"**Overall Severity:** {sev}",
        "",
        "---",
        "",
        "## Findings Summary",
        "",
        "| Module | Status |",
        "|--------|--------|",
    ]

    for module, data in findings.items():
        status = "⚠ Issues Found" if _module_has_issues(data) else "✅ OK"
        lines.append(f"| {module} | {status} |")

    lines += [
        "",
        "---",
        "",
        "## OWASP LLM Top 10 2026 Mapping",
        "",
    ]
    for key, mapping in OWASP_MAP.items():
        lines.append(f"### {mapping['id']} — {mapping['name']}")
        lines.append(f"> {mapping['relevance']}")
        lines.append("")

    return "\n".join(lines)


def _render_html(findings: dict) -> str:
    """Generate a self-contained HTML report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev = _severity(findings)
    sev_color = {
        "CRITICAL": "#e74c3c",
        "HIGH": "#e67e22",
        "MEDIUM": "#f39c12",
        "LOW": "#2ecc71",
    }.get(sev, "#95a5a6")

    # Build findings rows
    module_rows = ""
    for module, data in findings.items():
        has_issues = _module_has_issues(data)
        icon = "⚠ Issues Found" if has_issues else "✅ OK"
        style = 'style="color:#e74c3c"' if has_issues else 'style="color:#2ecc71"'
        module_rows += f"<tr><td>{module}</td><td {style}>{icon}</td></tr>\n"

    # Build OWASP rows
    owasp_rows = ""
    for key, mapping in OWASP_MAP.items():
        owasp_rows += (
            f"<tr>"
            f"<td><strong>{mapping['id']}</strong></td>"
            f"<td>{mapping['name']}</td>"
            f"<td>{mapping['relevance']}</td>"
            f"</tr>\n"
        )

    # SHA256 integrity section
    sha256_rows = ""
    for r in findings.get("model_verify", {}).get("sha256_results", []):
        status = r.get("status", "")
        status_color = {
            "VERIFIED": "#2ecc71",
            "NEW": "#3498db",
            "CHANGED": "#e74c3c",
            "NO_DIGEST": "#95a5a6",
        }.get(status, "#95a5a6")
        sha256_rows += (
            f"<tr>"
            f"<td>{r.get('model', '')}</td>"
            f"<td style='font-family:monospace;font-size:0.85em'>{r.get('sha256', '')[:32]}…</td>"
            f"<td style='color:{status_color};font-weight:bold'>{status}</td>"
            f"</tr>\n"
        )

    sha256_section = ""
    if sha256_rows:
        sha256_section = f"""
        <h2>SHA256 Model Integrity</h2>
        <table>
          <thead><tr><th>Model</th><th>SHA256</th><th>Status</th></tr></thead>
          <tbody>{sha256_rows}</tbody>
        </table>
        """

    html = f"""<!DOCTYPE html>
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

  <h2>Findings Summary</h2>
  <table>
    <thead><tr><th>Module</th><th>Status</th></tr></thead>
    <tbody>{module_rows}</tbody>
  </table>

  {sha256_section}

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
    return html


def _extract_compliance_findings(findings: dict) -> dict:
    """Extract a flat {finding_key: status} dict from raw module findings."""
    flat: dict[str, str] = {}

    # auth_posture — from infra_scan
    auth_status = findings.get("infra_scan", {}).get("auth", {}).get("status", "")
    if auth_status:
        flat["auth_posture"] = auth_status.upper()

    # tls — from infra_scan
    tls_status = findings.get("infra_scan", {}).get("tls", {}).get("status", "")
    if tls_status:
        flat["tls"] = tls_status.upper()

    # ssrf — from ssrf_probe: any VULNERABLE probe → VULNERABLE, else PASS
    probes = findings.get("ssrf_probe", {}).get("probes", [])
    if probes:
        ssrf_hit = any(p.get("result", "").upper() == "VULNERABLE" for p in probes)
        flat["ssrf"] = "VULNERABLE" if ssrf_hit else "PASS"

    # template_injection — from model_verify: non-empty findings list → WARN
    mv_findings = findings.get("model_verify", {}).get("findings", [])
    if isinstance(mv_findings, list):
        flat["template_injection"] = "WARN" if mv_findings else "PASS"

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

    return flat


def render(findings: dict, fmt: str = "markdown", report_file: str | None = None, profile: str | None = None) -> str:
    """Render and print the final report. Returns the overall severity.

    For ``fmt == "json"`` stdout carries only the JSON document; decorations
    go to stderr so the output can be piped to a parser.
    """
    sev = _severity(findings)
    console = Console(stderr=True) if fmt == "json" else globals()["console"]
    console.rule("[cyan]Module 6 — Compliance Report[/cyan]")

    # Build compliance section if a profile is provided
    compliance_result: dict = {}
    if profile:
        flat_findings = _extract_compliance_findings(findings)
        compliance_result = run_compliance_export(flat_findings, profile=profile)

    if fmt == "json":
        output_data = dict(findings)
        if compliance_result:
            output_data["compliance"] = render_compliance_json(compliance_result)
        output_data["overall_severity"] = sev
        print(json.dumps(output_data, indent=2, default=str))
    elif fmt == "html":
        html_content = _render_html(findings)
        out_path = Path(report_file) if report_file else Path("ollama-scan-report.html")
        out_path.write_text(html_content, encoding="utf-8")
        console.print(f"[green]HTML report saved to:[/green] {out_path.resolve()}")
        if compliance_result:
            console.print(render_compliance_markdown(compliance_result))
    else:
        # Default: Markdown
        md = _render_markdown(findings)
        console.print(md)
        if compliance_result:
            console.print(render_compliance_markdown(compliance_result))

    color = {"CRITICAL": "red", "HIGH": "orange1", "MEDIUM": "yellow", "LOW": "green"}.get(sev, "white")
    console.print(Panel.fit(
        f"[bold {color}]Overall Severity: {sev}[/bold {color}]",
        border_style=color,
    ))
    console.print()
    return sev
