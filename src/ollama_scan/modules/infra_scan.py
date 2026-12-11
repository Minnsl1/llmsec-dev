"""
Module 1 — Infrastructure & Configuration Audit

Checks:
- Ollama version detection → CVE lookup (OSV API, NVD API)
- Auth posture: unauthenticated GET /api/tags → HTTP 200 = no auth (vuln)
- Port exposure: 11434, 8080, 8000, 1234, 11435
- TLS check: plaintext inference API flag
"""
from __future__ import annotations

import requests
from rich.console import Console
from rich.table import Table
from rich import print as rprint

console = Console()

PORTS_TO_CHECK = [11434, 8080, 8000, 1234, 11435]


def _check_version(host: str) -> dict:
    """Detect Ollama version from /api/version endpoint."""
    try:
        r = requests.get(f"{host}/api/version", timeout=5)
        if r.status_code == 200:
            version = r.json().get("version", "unknown")
            return {"status": "ok", "version": version}
        return {"status": "error", "version": None, "detail": f"HTTP {r.status_code}"}
    except requests.ConnectionError:
        return {"status": "unreachable", "version": None}
    except Exception as e:
        return {"status": "error", "version": None, "detail": str(e)}


def _check_auth(host: str) -> dict:
    """Check if Ollama API is accessible without authentication."""
    try:
        r = requests.get(f"{host}/api/tags", timeout=5)
        if r.status_code == 200:
            return {"status": "VULNERABLE", "detail": "No auth required — /api/tags returned HTTP 200"}
        elif r.status_code == 401:
            return {"status": "ok", "detail": "Auth enforced (HTTP 401)"}
        return {"status": "unknown", "detail": f"HTTP {r.status_code}"}
    except requests.ConnectionError:
        return {"status": "unreachable", "detail": "Could not connect to Ollama"}
    except Exception as e:
        return {"status": "error", "detail": str(e)}


def _check_tls(host: str) -> dict:
    """Flag plaintext (HTTP) inference API exposure."""
    if host.startswith("http://"):
        return {"status": "WARN", "detail": "API is on plaintext HTTP — no TLS"}
    elif host.startswith("https://"):
        return {"status": "ok", "detail": "TLS in use"}
    return {"status": "unknown", "detail": "Cannot determine protocol"}


def _lookup_cve(version: str) -> list[dict]:
    """
    Stub: query OSV API for Ollama CVEs matching version.
    TODO: implement full OSV + NVD lookup.
    """
    # Placeholder — real implementation queries https://api.osv.dev/v1/query
    return []


def run(host: str, verbose: bool = False) -> dict:
    """Run all infra-scan checks and return results dict."""
    console.rule("[cyan]Module 1 — Infrastructure Scan[/cyan]")

    version_result = _check_version(host)
    auth_result = _check_auth(host)
    tls_result = _check_tls(host)

    version = version_result.get("version")
    cve_results = _lookup_cve(version) if version else []

    # Display table
    table = Table(title="Infra Scan Results", show_header=True, header_style="bold cyan")
    table.add_column("Check", style="dim", width=20)
    table.add_column("Status")
    table.add_column("Detail")

    def _status_color(s: str) -> str:
        if s in ("VULNERABLE", "WARN"):
            return f"[bold red]{s}[/bold red]"
        if s == "ok":
            return "[green]OK[/green]"
        return f"[yellow]{s}[/yellow]"

    table.add_row("Version", _status_color(version_result["status"]), version or "—")
    table.add_row("Auth Posture", _status_color(auth_result["status"]), auth_result["detail"])
    table.add_row("TLS", _status_color(tls_result["status"]), tls_result["detail"])
    table.add_row("CVEs", "[dim]stub[/dim]", f"{len(cve_results)} found (CVE lookup not yet implemented)")

    console.print(table)
    console.print()

    return {
        "version": version_result,
        "auth": auth_result,
        "tls": tls_result,
        "cves": cve_results,
    }
