"""
Module 3 — SSRF Exposure Testing

Sends a POST to /api/pull with a URL on closed port 1 as the model name, which
Ollama should reject. Only that endpoint is probed.

Checks:
- /api/pull URL injection in `name` field (internal addresses, closed port)
- CVE-2026-5530 SSRF exploitability status (behavioral, not version-gated)
"""
from __future__ import annotations

import requests
from rich.console import Console
from rich.table import Table

from ollama_scan.modules import target

console = Console()

# Internal targets a secure Ollama instance should NEVER try to reach: loopback,
# cloud metadata (link-local) and RFC1918. All use closed port 1, so even an
# instance that does connect has nothing to fetch.
SSRF_SAFE_PAYLOADS = [
    "http://127.0.0.1:1/nonexistent",
    "http://localhost:1/nonexistent",
    "http://0.0.0.0:1/nonexistent",
    "http://169.254.169.254:1/nonexistent",
    "http://10.255.255.1:1/nonexistent",
]

PROBE_ENDPOINT = "/api/pull"
MAX_SERVER_CHARS = 60


# This probe validates the SSRF attack surface described in CVE-2026-5530.
# Note: check is behavioral (tests actual SSRF response), not version-gated.
# Applies to Ollama versions prior to the fix; behavior-based detection
# catches unpatched instances regardless of reported version.
def _probe_pull_endpoint(host: str, payload: str, headers: dict | None = None) -> dict:
    """
    Test if /api/pull resolves arbitrary URLs in the `name` field.
    Sends a POST with a fake model name (a URL nothing listens on) that Ollama
    should reject; the error message reveals whether it tried to connect.

    Besides the verdict, each probe records what was sent where and what came
    back. ``response_body`` describes the shape only (``ollama_error`` or
    ``other``); a proxy can imitate it, so it does not prove who answered.
    """
    # The path only: the host may carry a password.
    probe = {
        "payload": payload,
        "endpoint": f"POST {PROBE_ENDPOINT}",
        "status_code": None,
        "server_header": None,
        "response_body": None,
    }

    def verdict(result: str, detail: str) -> dict:
        return {**probe, "result": result, "detail": detail}

    try:
        r = target.send(
            requests.post, f"{host}{PROBE_ENDPOINT}",
            json={"name": payload, "stream": False},
            timeout=5,
            **target.req_kwargs(host, headers),
        )
        # Only an Ollama-shaped error ({"error": "..."}) is evidence either way. Keyword
        # matching on arbitrary bodies (a login page containing "dialog") is a false positive.
        data, why = target.safe_json(r)
        err = data.get("error") if isinstance(data, dict) else None
        server = (getattr(r, "headers", None) or {}).get("Server")
        # The target chooses this header: never record it if it echoes our credential back.
        if isinstance(server, str) and any(
                part in server for value in (headers or {}).values() for part in value.split() if len(part) >= 8):
            server = None
        probe.update(
            status_code=r.status_code,
            server_header=target.clean(server)[:MAX_SERVER_CHARS] if isinstance(server, str) and server else None,
            response_body="ollama_error" if isinstance(err, str) else "other",
        )
        if target.is_challenged(r):
            return verdict(target.NOT_ASSESSED,
                           f"Target requires credentials (HTTP {r.status_code}) — probe not exercised")
        if not isinstance(err, str):
            return verdict("unknown", target.unexpected_detail(
                r, PROBE_ENDPOINT, why or "JSON body has no 'error' string"))
        # If Ollama tried to reach the URL, the error mentions connection refused / network
        if any(kw in err.lower() for kw in ["connection refused", "failed to connect", "dial tcp", "no such host"]):
            return verdict("VULNERABLE", f"Server attempted to resolve: {payload}")
        elif r.status_code in (400, 422):
            return verdict("ok", "Request rejected (input validation)")
        return verdict("unknown", f"HTTP {r.status_code}: {err[:120]}")
    except requests.Timeout:
        return verdict("WARN", "Request timed out — may indicate outbound attempt")
    except requests.ConnectionError:
        return verdict("unreachable", "Could not reach Ollama")
    except Exception:
        return verdict("error", f"unexpected error while probing {PROBE_ENDPOINT}")


def run(host: str, verbose: bool = False, headers: dict | None = None) -> dict:
    """Run SSRF probes."""
    console.rule("[cyan]Module 3 — SSRF Probe[/cyan]")

    table = Table(title="SSRF Probe Results", show_header=True, header_style="bold cyan")
    table.add_column("Endpoint", no_wrap=True)
    table.add_column("Payload", style="dim", overflow="fold")
    table.add_column("Status")
    table.add_column("HTTP", no_wrap=True)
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

        code = result["status_code"]
        table.add_row(result["endpoint"], payload, colored, "—" if code is None else str(code),
                      target.plain(result["detail"]))

    console.print(table)

    out: dict = {"probes": all_results}
    if all_results and all(p["result"] == target.NOT_ASSESSED for p in all_results):
        out["status"] = target.NOT_ASSESSED
        out["reason"] = "target challenged and no accepted credential"
    elif all_results and not any(p["result"] in ("ok", "VULNERABLE", "WARN") for p in all_results):
        out["status"] = target.NOT_ASSESSED
        out["reason"] = "no probe produced a usable result (all unknown, unreachable or errored)"
    return out
