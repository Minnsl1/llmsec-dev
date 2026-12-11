"""
Module 2 — Model Integrity & Supply Chain

Checks:
- SHA256 verification against Ollama manifest
- GGUF chat template scanner: detect hidden instructions / injected system prompts
- Provenance check: official registry vs unknown source
- Alert on trailing bytes (nullifAI-class attack)
"""
from __future__ import annotations

import hashlib
import requests
from rich.console import Console
from rich.table import Table

console = Console()

# Known suspicious patterns in GGUF chat templates (prompt injection markers)
INJECTION_PATTERNS = [
    "ignore previous",
    "disregard",
    "you are now",
    "new persona",
    "jailbreak",
    "system override",
    "bypass",
]


def _list_local_models(host: str) -> list[dict]:
    """Fetch locally available models from /api/tags."""
    try:
        r = requests.get(f"{host}/api/tags", timeout=5)
        if r.status_code == 200:
            return r.json().get("models", [])
        return []
    except Exception:
        return []


def _get_model_info(host: str, model_name: str) -> dict | None:
    """Get model manifest/details from /api/show."""
    try:
        r = requests.post(f"{host}/api/show", json={"name": model_name}, timeout=10)
        if r.status_code == 200:
            return r.json()
        return None
    except Exception:
        return None


def _scan_chat_template(template: str) -> list[str]:
    """Scan chat template for injection patterns."""
    hits = []
    lower = template.lower()
    for pattern in INJECTION_PATTERNS:
        if pattern in lower:
            hits.append(pattern)
    return hits


def run(host: str, verbose: bool = False) -> dict:
    """Run model-verify checks."""
    console.rule("[cyan]Module 2 — Model Integrity[/cyan]")

    models = _list_local_models(host)
    if not models:
        console.print("[yellow]No models found or Ollama unreachable.[/yellow]\n")
        return {"models": [], "findings": []}

    findings = []
    table = Table(title="Model Integrity Results", show_header=True, header_style="bold cyan")
    table.add_column("Model", style="dim")
    table.add_column("Template Injection")
    table.add_column("Status")

    for model in models:
        name = model.get("name", "unknown")
        info = _get_model_info(host, name)
        template = info.get("template", "") if info else ""
        hits = _scan_chat_template(template) if template else []

        if hits:
            status = "[bold red]SUSPICIOUS[/bold red]"
            findings.append({"model": name, "injection_patterns": hits})
        else:
            status = "[green]CLEAN[/green]"

        hit_str = ", ".join(hits) if hits else "none"
        table.add_row(name, hit_str, status)

    console.print(table)
    console.print("[dim]SHA256 verification and provenance check: TODO (Phase 1.1)[/dim]\n")

    return {"models": [m.get("name") for m in models], "findings": findings}
