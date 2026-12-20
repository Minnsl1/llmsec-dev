"""
Module 1 — Infrastructure & Configuration Audit

Checks:
- Ollama version detection → CVE lookup (OSV API)
- Auth posture: unauthenticated GET /api/tags → HTTP 200 = no auth (vuln)
- Port exposure: 11434, 8080, 8000, 1234, 11435
- TLS check: plaintext inference API flag
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
from rich.console import Console
from rich.table import Table
from rich import print as rprint

console = Console()

PORTS_TO_CHECK = [11434, 8080, 8000, 1234, 11435]
OTHER_LLM_PORT_HINTS = {
    11434: "default Ollama port (another instance?)",
    11435: "common alternate Ollama port",
    8080: "commonly llama.cpp server",
    8000: "commonly vLLM / OpenAI-compatible server",
    1234: "default LM Studio port",
}
OSV_API = "https://api.osv.dev/v1/query"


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
    Query OSV API for Ollama CVEs matching the detected version.
    Uses the Go ecosystem since Ollama is a Go binary.
    Returns a list of CVE dicts; empty list if none found or on error.
    """
    if not version or version == "unknown":
        return []
    try:
        payload = {
            "version": version,
            "package": {"name": "github.com/ollama/ollama", "ecosystem": "Go"},
        }
        r = requests.post(OSV_API, json=payload, timeout=10)
        if r.status_code == 200:
            vulns = r.json().get("vulns", [])
            return [
                {
                    "id": v.get("id", "UNKNOWN"),
                    "severity": (
                        v.get("database_specific", {}).get("severity")
                        or v.get("severity", [{}])[0].get("score", "UNKNOWN")
                        if v.get("severity")
                        else "UNKNOWN"
                    ),
                    "summary": v.get("summary", "No summary available"),
                }
                for v in vulns
            ]
        return []
    except requests.Timeout:
        console.print("[yellow]  CVE lookup timed out — skipping.[/yellow]")
        return []
    except requests.ConnectionError:
        console.print("[yellow]  CVE lookup unreachable — skipping.[/yellow]")
        return []
    except Exception:
        return []


def _port_open(host: str, port: int) -> bool:
    """TCP connect probe; create_connection handles IPv4, IPv6 and hostnames."""
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False


def _check_port_exposure(host: str) -> list[dict]:
    """
    TCP-probe each port in PORTS_TO_CHECK on the target host (in parallel).

    Open ports other than the configured Ollama port are commonly other LLM
    servers (llama.cpp, vLLM, LM Studio). They are INFO on a loopback target
    (worth confirming) and WARN on any other host (network-exposed).
    """
    parsed = urlparse(host if "://" in host else f"http://{host}")
    target_host = parsed.hostname or "localhost"
    configured_port = parsed.port or 11434
    loopback = target_host in ("localhost", "127.0.0.1", "::1")

    with ThreadPoolExecutor(max_workers=len(PORTS_TO_CHECK)) as pool:
        open_flags = list(pool.map(lambda p: _port_open(target_host, p), PORTS_TO_CHECK))

    findings: list[dict] = []
    for port, is_open in zip(PORTS_TO_CHECK, open_flags):
        if not is_open:
            continue
        if port != configured_port:
            findings.append({
                "status": "INFO" if loopback else "WARN",
                "finding": "additional_llm_port_open",
                "port": port,
                "detail": (
                    f"Port {port} is open on {target_host} — "
                    f"{OTHER_LLM_PORT_HINTS.get(port, 'commonly used by LLM servers')}; "
                    "confirm it is intended and authenticated"
                ),
            })
        elif not loopback:
            findings.append({
                "status": "INFO",
                "finding": "ollama_port_exposed_non_loopback",
                "port": port,
                "detail": f"Port {port} is open on {target_host} — Ollama exposed on non-loopback host",
            })
    return findings


def run(host: str, verbose: bool = False) -> dict:
    """Run all infra-scan checks and return results dict."""
    console.rule("[cyan]Module 1 — Infrastructure Scan[/cyan]")

    version_result = _check_version(host)
    auth_result = _check_auth(host)
    tls_result = _check_tls(host)
    port_findings = _check_port_exposure(host)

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

    if cve_results:
        cve_summary = f"{len(cve_results)} CVE(s) found"
        table.add_row("CVEs", "[bold red]FOUND[/bold red]", cve_summary)
        for cve in cve_results:
            table.add_row("", f"[red]{cve['id']}[/red]", cve["summary"][:80])
    else:
        no_cve_detail = "No known CVEs" if version else "Version unavailable — CVE check skipped"
        table.add_row("CVEs", "[green]CLEAN[/green]", no_cve_detail)

    if port_findings:
        for pf in port_findings:
            status = pf["status"]
            color = "yellow" if status == "WARN" else "cyan"
            table.add_row(
                "Port Exposure",
                f"[{color}]{status}[/{color}]",
                pf["detail"],
            )
    else:
        table.add_row("Port Exposure", "[green]CLEAN[/green]", "No other LLM ports open")

    console.print(table)
    console.print()

    return {
        "version": version_result,
        "auth": auth_result,
        "tls": tls_result,
        "cves": cve_results,
        "port_exposure": port_findings,
    }
