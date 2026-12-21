"""
Module 3 — SSRF Exposure Testing (Read-Only Safe)

Checks:
- /api/pull URL injection in `name` field (safe loopback callback)
- CVE-2026-5530 SSRF exploitability status (behavioral, not version-gated)
"""
from __future__ import annotations

import requests
from rich.console import Console
from rich.table import Table

from ollama_scan.modules import target

console = Console()

# Safe loopback targets that should NEVER be resolved by a secure Ollama instance
SSRF_SAFE_PAYLOADS = [
    "http://127.0.0.1:1/nonexistent",
    "http://localhost:1/nonexistent",
    "http://0.0.0.0:1/nonexistent",
]


# This probe validates the SSRF attack surface described in CVE-2026-5530.
# Note: check is behavioral (tests actual SSRF response), not version-gated.
# Applies to Ollama versions prior to the fix; behavior-based detection
# catches unpatched instances regardless of reported version.
def _probe_pull_endpoint(host: str, payload: str, headers: dict | None = None) -> dict:
    """
    Test if /api/pull resolves arbitrary URLs in the `name` field.
    A safe, non-destructive probe — the URL will fail to connect,
    but the error message reveals whether Ollama attempted to resolve it.
    """
    try:
        r = target.send(
            requests.post, f"{host}/api/pull",
            json={"name": payload, "stream": False},
            timeout=5,
            **target.req_kwargs(host, headers),
        )
        if target.is_challenged(r):
            return {
                "result": target.NOT_ASSESSED,
                "detail": f"Target requires credentials (HTTP {r.status_code}) — probe not exercised",
                "payload": payload,
            }
        # Only an Ollama-shaped error ({"error": "..."}) is evidence either way. Keyword
        # matching on arbitrary bodies (a login page containing "dialog") is a false positive.
        data, why = target.safe_json(r)
        err = data.get("error") if isinstance(data, dict) else None
        if not isinstance(err, str):
            return {
                "result": "unknown",
                "detail": target.unexpected_detail(r, "/api/pull", why or "JSON body has no 'error' string"),
                "payload": payload,
            }
        # If Ollama tried to reach the URL, the error mentions connection refused / network
        if any(kw in err.lower() for kw in ["connection refused", "failed to connect", "dial tcp", "no such host"]):
            return {"result": "VULNERABLE", "detail": f"Server attempted to resolve: {payload}", "payload": payload}
        elif r.status_code in (400, 422):
            return {"result": "ok", "detail": "Request rejected (input validation)", "payload": payload}
        return {"result": "unknown", "detail": f"HTTP {r.status_code}: {err[:120]}", "payload": payload}
    except requests.Timeout:
        return {"result": "WARN", "detail": "Request timed out — may indicate outbound attempt", "payload": payload}
    except requests.ConnectionError:
        return {"result": "unreachable", "detail": "Could not reach Ollama", "payload": payload}
    except Exception:
        return {"result": "error", "detail": "unexpected error while probing /api/pull", "payload": payload}


def run(host: str, verbose: bool = False, headers: dict | None = None) -> dict:
    """Run SSRF probes."""
    console.rule("[cyan]Module 3 — SSRF Probe[/cyan]")

    table = Table(title="SSRF Probe Results", show_header=True, header_style="bold cyan")
    table.add_column("Payload", style="dim")
    table.add_column("Status")
    table.add_column("Detail")

    all_results = []
    for payload in SSRF_SAFE_PAYLOADS:
        result = _probe_pull_endpoint(host, payload, headers)
        all_results.append(result)

        status = result["result"]
        if status == "VULNERABLE":
            colored = "[bold red]VULNERABLE[/bold red]"
        elif status == "ok":
            colored = "[green]OK[/green]"
        else:
            colored = f"[yellow]{status}[/yellow]"

        table.add_row(payload, colored, target.plain(result["detail"]))

    console.print(table)

    out: dict = {"probes": all_results}
    if all_results and all(p["result"] == target.NOT_ASSESSED for p in all_results):
        out["status"] = target.NOT_ASSESSED
        out["reason"] = "target challenged and no accepted credential"
    elif all_results and not any(p["result"] in ("ok", "VULNERABLE", "WARN") for p in all_results):
        out["status"] = target.NOT_ASSESSED
        out["reason"] = "no probe produced a usable result (all unknown, unreachable or errored)"
    return out
