"""
Module 1 — Infrastructure & Configuration Audit

Checks:
- Ollama version detection → CVE lookup (OSV API)
- Auth posture: unauthenticated GET /api/tags → HTTP 200 = no auth (vuln)
- Port exposure: 11434, 8080, 8000, 1234, 11435
- TLS check: plaintext inference API flag
"""
from __future__ import annotations

import secrets
import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
from rich.console import Console
from rich.table import Table
from rich import print as rprint

from ollama_scan.modules import target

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


def _unreachable(exc: Exception, host: str, **extra) -> dict:
    kind = target.classify_failure(exc)
    return {
        **extra,
        "status": "unreachable",
        "failure": kind,
        "detail": target.failure_message(kind, host),
    }


def _check_version(host: str, headers: dict | None = None) -> dict:
    """Detect Ollama version from /api/version endpoint."""
    try:
        r = requests.get(f"{host}/api/version", timeout=5, **target.req_kwargs(headers))
        if r.status_code == 200:
            data, why = target.parse_ollama(r, "version", str)
            if why:
                return {"status": "unknown", "version": None, "challenge": "unexpected",
                        "detail": target.unexpected_detail(r, "/api/version", why)}
            return {"status": "ok", "version": data["version"]}
        if target.is_challenged(r):
            return {"status": "challenged", "version": None, **target.challenge_evidence(r)}
        return {"status": "error", "version": None, "detail": f"HTTP {r.status_code}"}
    except (requests.ConnectionError, requests.Timeout) as e:
        # A read timeout means the peer accepted the connection but never
        # answered; nothing is assessable there, so it counts as unreachable.
        return _unreachable(e, host, version=None)
    except Exception:
        return {"status": "error", "version": None, "detail": "unexpected error while reading /api/version"}


def _get_tags(host: str, headers: dict | None = None):
    return requests.get(f"{host}/api/tags", timeout=5, **target.req_kwargs(headers))


def _check_auth(host: str, headers: dict | None = None, scope: str | None = None) -> dict:
    """
    Classify the auth posture of GET /api/tags.

    The first probe is always anonymous. ``scope`` (from
    ``target.classify_scope``) decides how an *open* endpoint is rated:
    beyond loopback -> VULNERABLE, loopback only -> INFO, unknown -> WARN.
    A 401/403 is a "challenge": the endpoint is protected. When credentials
    are supplied they are then tried to verify the protection is real
    (anonymous refused, credential accepted), with a bogus bearer token as a
    negative control.
    """
    scope = scope or target.SCOPE_UNKNOWN
    base = {"scope": scope}
    try:
        r = _get_tags(host)
        if r.status_code == 200:
            _, why = target.parse_ollama(r, "models", list)
            if why:
                return {**base, "status": "unknown", "status_code": 200, "challenge": "unexpected",
                        "detail": target.unexpected_detail(r, "/api/tags", why)}
            return {**base, **_open_result(scope, r.status_code)}
        if target.is_challenged(r):
            return {**base, **_challenged_result(host, r, headers)}
        if r.status_code in (301, 302, 303, 307, 308):
            return {**base, "status": "unknown", "status_code": r.status_code, "challenge": "redirect",
                    "detail": (f"HTTP {r.status_code} redirect (not followed) — likely a login page or auth "
                               "front end; the target could not be assessed anonymously")}
        return {**base, "status": "unknown", "status_code": r.status_code,
                "detail": f"HTTP {r.status_code}"}
    except (requests.ConnectionError, requests.Timeout) as e:
        return {**base, **_unreachable(e, host)}
    except Exception:
        return {**base, "status": "error", "detail": "unexpected error while reading /api/tags"}


def _open_result(scope: str, status_code: int) -> dict:
    common = {"status_code": status_code, "challenge": False}
    if scope == target.SCOPE_LOOPBACK:
        return {
            **common,
            "status": "INFO",
            "finding": "unauthenticated_loopback_only",
            "detail": (
                "No auth required (/api/tags returned HTTP 200) but the port appears bound to loopback "
                "only; any local process can reach it directly, bypassing a fronting proxy"
            ),
        }
    if scope == target.SCOPE_BEYOND:
        return {
            **common,
            "status": "VULNERABLE",
            "detail": "No auth required — /api/tags returned HTTP 200",
        }
    return {
        **common,
        "status": "WARN",
        "finding": "unauthenticated_scope_unknown",
        "detail": (
            "No auth required (/api/tags returned HTTP 200) and the network scope of the port "
            "could not be determined"
        ),
    }


def _challenged_result(host: str, anon_response, headers: dict | None) -> dict:
    result = {
        "status": "ok",
        **target.challenge_evidence(anon_response),
        "detail": (
            "Protected endpoint detected — anonymous access refused at /api/tags "
            f"(HTTP {anon_response.status_code}); deployment-wide effectiveness not established"
        ),
    }
    if not headers:
        return result
    try:
        authed = _get_tags(host, headers)
    except requests.RequestException:
        result["auth_enforced_verified"] = False
        result["detail"] += "; could not verify the supplied credential"
        return result
    result["credential_status_code"] = authed.status_code
    if authed.status_code == 200:
        result["auth_enforced_verified"] = True
        result["detail"] = (
            f"Auth enforced and verified — anonymous refused (HTTP {anon_response.status_code}), "
            "supplied credential accepted (HTTP 200)"
        )
    else:
        result["auth_enforced_verified"] = False
        result["credential_rejected"] = target.is_challenged(authed)
        result["detail"] += f"; supplied credential was not accepted (HTTP {authed.status_code})"
        return result
    if any(k.lower() == "authorization" for k in headers):
        result["negative_control"] = _negative_control(host)
        if result["negative_control"] == "failed":
            result["status"] = "WARN"
            result["finding"] = "auth_accepts_bogus_token"
            result["detail"] = "A bogus bearer token was accepted — the proxy does not validate credentials"
    return result


def _negative_control(host: str) -> str:
    """Send a random bearer token; a real gate must refuse it."""
    try:
        r = _get_tags(host, {"Authorization": "Bearer " + secrets.token_hex(16)})
    except requests.RequestException:
        return "skipped"
    return "passed" if target.is_challenged(r) else "failed"


def _check_tls(host: str, scope: str | None = None) -> dict:
    """
    Flag plaintext (HTTP) inference API.

    INFO only when traffic really stays on this machine: a loopback target
    whose port is bound to loopback only. A plaintext port that is reachable
    beyond loopback (or whose scope is unknown) is WARN even when the scan
    itself went via localhost.
    """
    if host.startswith("http://"):
        if target.is_loopback_host(target.hostname_of(host)):
            if scope == target.SCOPE_BEYOND:
                return {"status": "WARN", "detail": "Plaintext HTTP and the port is reachable beyond loopback — no TLS on the network path"}
            if scope == target.SCOPE_UNKNOWN:
                return {"status": "WARN", "detail": "Plaintext HTTP to a loopback target, but the port's network scope is unknown"}
            return {"status": "INFO", "detail": "Plaintext HTTP to a loopback target — traffic stays on this machine"}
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
            data, why = target.safe_json(r)
            if why or not isinstance(data, dict):
                return []
            vulns = data.get("vulns", []) or []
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
    loopback = target.is_loopback_host(target_host)
    url_host = f"[{target_host}]" if ":" in target_host else target_host

    with ThreadPoolExecutor(max_workers=len(PORTS_TO_CHECK)) as pool:
        open_flags = list(pool.map(lambda p: _port_open(target_host, p), PORTS_TO_CHECK))

    findings: list[dict] = []
    for port, is_open in zip(PORTS_TO_CHECK, open_flags):
        if not is_open:
            continue
        if port != configured_port:
            hint = OTHER_LLM_PORT_HINTS.get(port, "commonly used by LLM servers")
            if loopback:
                scope = target.classify_scope(f"http://{url_host}:{port}")["scope"]
            else:
                scope = target.SCOPE_BEYOND
            if scope == target.SCOPE_LOOPBACK:
                status = "INFO"
                tail = ("alternate port open on loopback only; an unauthenticated upstream is expected "
                        "behind an authenticating proxy")
            elif scope == target.SCOPE_BEYOND:
                status = "WARN"
                tail = "reachable beyond loopback — must be authenticated or blocked"
            else:
                status = "INFO"
                tail = "network scope could not be determined; confirm it is intended and authenticated"
            findings.append({
                "status": status,
                "finding": "additional_llm_port_open",
                "port": port,
                "scope": scope,
                "detail": f"Port {port} is open on {target_host} — {hint}; {tail}",
            })
        elif not loopback:
            findings.append({
                "status": "INFO",
                "finding": "ollama_port_exposed_non_loopback",
                "port": port,
                "detail": f"Port {port} is open on {target_host} — Ollama exposed on non-loopback host",
            })
    return findings


def run(host: str, verbose: bool = False, headers: dict | None = None) -> dict:
    """Run all infra-scan checks and return results dict."""
    console.rule("[cyan]Module 1 — Infrastructure Scan[/cyan]")

    scope_info = target.classify_scope(host)
    version_result = _check_version(host, headers)
    auth_result = _check_auth(host, headers, scope_info["scope"])
    auth_result["evidence"] = scope_info["evidence"]
    tls_result = _check_tls(host, scope_info["scope"])
    scope_info["severity"] = "INFO" if scope_info["scope"] == target.SCOPE_LOOPBACK else "WARN"
    port_findings = _check_port_exposure(host)

    version = version_result.get("version")
    target_down = version_result["status"] == "unreachable" and auth_result["status"] == "unreachable"
    cve_results = _lookup_cve(version) if version else []

    # Display table
    table = Table(title="Infra Scan Results", show_header=True, header_style="bold cyan")
    table.add_column("Check", style="dim", width=20)
    table.add_column("Status")
    table.add_column("Detail")

    def _status_color(s: str) -> str:
        if s in ("VULNERABLE", "WARN"):
            return f"[bold red]{s}[/bold red]"
        if s in ("INFO", "challenged"):
            return f"[cyan]{s}[/cyan]"
        if s == "ok":
            return "[green]OK[/green]"
        return f"[yellow]{s}[/yellow]"

    table.add_row(
        "Version",
        _status_color(version_result["status"]),
        version or version_result.get("detail") or ("auth required" if version_result["status"] == "challenged" else "—"),
    )
    table.add_row("Scope", _status_color(scope_info["severity"]), f"{scope_info['scope']} — {scope_info['evidence']}")
    table.add_row("Auth Posture", _status_color(auth_result["status"]), auth_result["detail"])
    table.add_row("TLS", _status_color(tls_result["status"]), tls_result["detail"])

    if cve_results:
        cve_summary = f"{len(cve_results)} CVE(s) found"
        table.add_row("CVEs", "[bold red]FOUND[/bold red]", cve_summary)
        for cve in cve_results:
            table.add_row("", f"[red]{cve['id']}[/red]", cve["summary"][:80])
    else:
        if version:
            table.add_row("CVEs", "[green]CLEAN[/green]", "No known CVEs")
        else:
            table.add_row("CVEs", "[yellow]NOT_ASSESSED[/yellow]", "Version unavailable — CVE check skipped")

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
        if target_down:
            table.add_row("Port Exposure", "[yellow]NOT_ASSESSED[/yellow]", "Target unreachable — port exposure not assessed")
        else:
            table.add_row("Port Exposure", "[green]CLEAN[/green]", "No other LLM ports open")

    console.print(table)
    console.print()

    result = {
        "version": version_result,
        "auth": auth_result,
        "tls": tls_result,
        "cves": cve_results,
        "port_exposure": port_findings,
        "scope": scope_info,
    }
    if not version and not cve_results:
        result["cve_check"] = {"status": target.NOT_ASSESSED, "detail": "Version unavailable — CVE check skipped"}
    if target_down and not port_findings:
        result["port_exposure_check"] = {"status": target.NOT_ASSESSED, "detail": "Target unreachable — port exposure not assessed"}
    return result
