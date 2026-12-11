"""
Module 4 — Agentic Workflow Security Audit

Checks:
- Tool permission inventory (what can a running agent do?)
- Privilege scope check: shell exec available? scoped or unrestricted?
- Inter-agent trust: unvalidated inter-agent message paths
- Prompt injection surface: does the agent ingest external content?
"""
from __future__ import annotations

import requests
from rich.console import Console
from rich.table import Table
from rich import print as rprint

console = Console()

# High-risk tool names commonly exposed in agentic LLM stacks
HIGH_RISK_TOOLS = {
    "shell", "bash", "exec", "run_command", "subprocess",
    "file_write", "write_file", "rm", "delete", "overwrite",
    "browser", "fetch", "web_fetch", "http_request",
    "send_email", "send_message", "post",
    "code_interpreter", "python_repl",
}


def _get_running_models(host: str) -> list[str]:
    """Get currently running/loaded models from /api/ps."""
    try:
        r = requests.get(f"{host}/api/ps", timeout=5)
        if r.status_code == 200:
            return [m.get("name", "unknown") for m in r.json().get("models", [])]
        return []
    except Exception:
        return []


def _audit_tool_exposure(host: str) -> dict:
    """
    Heuristic: check if model info exposes tool schemas with high-risk capabilities.
    Real implementation: parse tool call schema from /api/show for running models.
    """
    # TODO: implement tool schema extraction from running agent configs
    return {"status": "stub", "detail": "Tool schema extraction not yet implemented"}


def run(host: str, verbose: bool = False) -> dict:
    """Run agent-audit checks."""
    console.rule("[cyan]Module 4 — Agentic Workflow Audit[/cyan]")

    running = _get_running_models(host)
    tool_audit = _audit_tool_exposure(host)

    table = Table(title="Agent Audit Results", show_header=True, header_style="bold cyan")
    table.add_column("Check", style="dim", width=24)
    table.add_column("Status")
    table.add_column("Detail")

    table.add_row(
        "Running Models",
        "[cyan]INFO[/cyan]",
        ", ".join(running) if running else "None loaded",
    )
    table.add_row(
        "Tool Permissions",
        "[yellow]STUB[/yellow]",
        "Full tool audit in Phase 1.1",
    )
    table.add_row(
        "Inter-agent Trust",
        "[yellow]STUB[/yellow]",
        "Inter-agent message validation check in Phase 1.1",
    )
    table.add_row(
        "Injection Surface",
        "[yellow]STUB[/yellow]",
        "External content ingestion check in Phase 1.1",
    )

    console.print(table)
    console.print()

    return {
        "running_models": running,
        "tool_audit": tool_audit,
    }
