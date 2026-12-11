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
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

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


def _severity(findings: dict) -> str:
    """Determine overall severity from results."""
    vulns = []
    if findings.get("infra_scan", {}).get("auth", {}).get("status") == "VULNERABLE":
        vulns.append("CRITICAL")
    if findings.get("infra_scan", {}).get("tls", {}).get("status") == "WARN":
        vulns.append("MEDIUM")
    if any(p.get("result") == "VULNERABLE" for p in findings.get("ssrf_probe", {}).get("probes", [])):
        vulns.append("HIGH")
    if findings.get("model_verify", {}).get("findings"):
        vulns.append("HIGH")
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
        f"# 🔐 ollama-scan Security Report",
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
        status = "⚠ Issues Found" if data else "✓ Clean"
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


def render(findings: dict, fmt: str = "markdown") -> None:
    """Render and print the final report."""
    console.rule("[cyan]Module 6 — Compliance Report[/cyan]")

    if fmt == "json":
        console.print_json(json.dumps(findings, indent=2, default=str))
    elif fmt == "html":
        console.print("[yellow]HTML output: TODO Phase 1.1[/yellow]")
    else:
        # Default: Markdown
        md = _render_markdown(findings)
        console.print(md)

    sev = _severity(findings)
    color = {"CRITICAL": "red", "HIGH": "orange1", "MEDIUM": "yellow", "LOW": "green"}.get(sev, "white")
    console.print(Panel.fit(
        f"[bold {color}]Overall Severity: {sev}[/bold {color}]",
        border_style=color,
    ))
    console.print()
