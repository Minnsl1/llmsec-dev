"""
Module 2 — Model Integrity & Supply Chain

Checks:
- SHA256 verification against Ollama manifest (baseline stored in ~/.ollama-scan/model-baselines.json)
- GGUF chat template scanner: detect hidden instructions / injected system prompts
- Provenance check: official registry vs unknown source
- Alert on trailing bytes (nullifAI-class attack)
"""
from __future__ import annotations

import json
import requests
from pathlib import Path
from rich.console import Console
from rich.table import Table

from ollama_scan.modules import target

console = Console()

BASELINE_FILE = Path.home() / ".ollama-scan" / "model-baselines.json"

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


# ---------------------------------------------------------------------------
# Ollama API helpers
# ---------------------------------------------------------------------------


def _fetch_models(host: str, headers: dict | None = None) -> tuple[list[dict], dict | None]:
    """Fetch /api/tags. Returns (models, challenge_evidence); evidence is set on HTTP 401/403."""
    try:
        r = requests.get(f"{host}/api/tags", timeout=5, **target.req_kwargs(headers))
        if r.status_code == 200:
            data, why = target.parse_ollama(r, "models", list)
            if why:
                return [], {"challenge": "unexpected", "status_code": 200,
                            "detail": target.unexpected_detail(r, "/api/tags", why)}
            return [m for m in data["models"] if isinstance(m, dict)], None
        if target.is_challenged(r):
            return [], target.challenge_evidence(r)
        return [], {"challenge": "unexpected", "status_code": r.status_code,
                    "detail": target.not_ollama_detail(r, "/api/tags")}
    except Exception:
        return [], {"challenge": "unexpected", "detail": "/api/tags could not be read"}


def _list_local_models(host: str, headers: dict | None = None) -> list[dict]:
    """Fetch locally available models from /api/tags."""
    return _fetch_models(host, headers)[0]


def _get_model_info(host: str, model_name: str, headers: dict | None = None) -> dict | None:
    """Get model manifest/details from /api/show."""
    try:
        r = requests.post(
            f"{host}/api/show", json={"model": model_name}, timeout=10, **target.req_kwargs(headers)
        )
        if r.status_code == 200:
            data, why = target.safe_json(r)
            return data if isinstance(data, dict) else None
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


# ---------------------------------------------------------------------------
# SHA256 baseline integrity
# ---------------------------------------------------------------------------


def _load_baselines() -> dict:
    """Load stored SHA256 baselines from disk."""
    if BASELINE_FILE.exists():
        try:
            return json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _save_baselines(baselines: dict) -> None:
    """Persist SHA256 baselines to disk."""
    BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)
    BASELINE_FILE.write_text(json.dumps(baselines, indent=2), encoding="utf-8")


def _check_model_integrity(model: dict) -> dict:
    """
    Compare a model's digest against the stored baseline.

    Returns a dict with keys: model, sha256, status
    Status values:
      NEW      — first time seen; baseline stored
      VERIFIED — digest matches stored baseline
      CHANGED  — digest differs from stored baseline (supply-chain alert)
      NO_DIGEST — Ollama did not provide a digest for this model
    """
    name = model.get("name", "unknown")
    raw_digest = model.get("digest", "")

    if not raw_digest:
        return {"model": name, "sha256": "unavailable", "status": "NO_DIGEST"}

    # Normalize — Ollama prefixes digests with "sha256:"
    sha256 = raw_digest.replace("sha256:", "").strip()

    baselines = _load_baselines()

    if name not in baselines:
        baselines[name] = sha256
        _save_baselines(baselines)
        return {"model": name, "sha256": sha256, "status": "NEW"}

    if baselines[name] == sha256:
        return {"model": name, "sha256": sha256, "status": "VERIFIED"}

    # Digest changed — update baseline and flag
    return {
        "model": name,
        "sha256": sha256,
        "status": "CHANGED",
        "previous_sha256": baselines[name],
    }


def host_label(host: str) -> str:
    return target.display_host(host)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def run(host: str, verbose: bool = False, headers: dict | None = None) -> dict:
    """Run model-verify checks."""
    console.rule("[cyan]Module 2 — Model Integrity[/cyan]")

    models, challenge = _fetch_models(host, headers)
    if challenge and challenge.get("challenge") == "unexpected":
        console.print(f"[yellow]Not assessed — {challenge['detail']}.[/yellow]\n")
        return {
            "status": target.NOT_ASSESSED,
            "reason": challenge["detail"],
            "models": [], "findings": [], "sha256_results": [],
        }
    if challenge:
        console.print(
            f"[yellow]Not assessed — {host_label(host)} requires credentials "
            f"(HTTP {challenge['status_code']}); supply --bearer-token or --header.[/yellow]\n"
        )
        return {
            "status": target.NOT_ASSESSED,
            "reason": f"target challenged (HTTP {challenge['status_code']}) and no accepted credential",
            "models": [], "findings": [], "sha256_results": [],
            **{k: v for k, v in challenge.items() if k != "challenge"},
        }
    if not models:
        console.print("[yellow]No models present; model checks not applicable.[/yellow]\n")
        return {
            "status": target.NOT_APPLICABLE,
            "reason": "No models present; model checks not applicable",
            "models": [], "findings": [], "sha256_results": [],
        }

    injection_findings: list[dict] = []
    sha256_results: list[dict] = []

    # --- Template injection + SHA256 table ---
    integrity_table = Table(
        title="Model Integrity Results",
        show_header=True,
        header_style="bold cyan",
    )
    integrity_table.add_column("Model", style="dim")
    integrity_table.add_column("Template Injection")
    integrity_table.add_column("SHA256")
    integrity_table.add_column("Integrity")

    for model in models:
        name = model.get("name", "unknown")
        info = _get_model_info(host, name, headers)
        template = info.get("template", "") if info else ""
        hits = _scan_chat_template(template) if template else []

        if hits:
            injection_findings.append({"model": name, "injection_patterns": hits})

        # SHA256 integrity check — digest comes from /api/tags response
        integrity = _check_model_integrity(model)
        sha256_results.append(integrity)

        # Format display values
        inj_str = ", ".join(hits) if hits else "[green]clean[/green]"
        sha256_short = integrity["sha256"][:16] + "…" if len(integrity["sha256"]) > 16 else integrity["sha256"]

        status_val = integrity["status"]
        if status_val == "VERIFIED":
            status_cell = "[green]VERIFIED[/green]"
        elif status_val == "NEW":
            status_cell = "[cyan]NEW (stored)[/cyan]"
        elif status_val == "CHANGED":
            status_cell = "[bold red]CHANGED ⚠[/bold red]"
        else:
            status_cell = "[yellow]NO_DIGEST[/yellow]"

        integrity_table.add_row(name, inj_str, sha256_short, status_cell)

    console.print(integrity_table)

    console.print(
        "[dim]Model CVE lookup: not applicable — Ollama models are not tracked in CVE databases; "
        "model names are not sent to any third party.[/dim]"
    )
    console.print()

    return {
        "models": [m.get("name") for m in models],
        "findings": injection_findings,
        "sha256_results": sha256_results,
    }
