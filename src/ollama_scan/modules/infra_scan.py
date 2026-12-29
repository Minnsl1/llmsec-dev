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

from ollama_scan.modules import advisories, target

console = Console()

PORTS_TO_CHECK = [11434, 8080, 8000, 1234, 11435]
OTHER_LLM_PORT_HINTS = {
    11434: "default Ollama port (another instance?)",
    11435: "common alternate Ollama port",
    8080: "commonly llama.cpp server",
    8000: "commonly vLLM / OpenAI-compatible server",
    1234: "default LM Studio port",
}
CONSOLE_ADVISORY_ROWS = 5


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
        r = target.send(requests.get, f"{host}/api/version", timeout=5, **target.req_kwargs(host, headers))
        if r.status_code == 200:
            data, why = target.parse_ollama(r, "version", str)
            if why:
                return {"status": "unknown", "version": None, "challenge": "unexpected",
                        "detail": target.unexpected_detail(r, "/api/version", why)}
            return {"status": "ok", "version": data["version"]}
        if target.is_challenged(r):
            return {"status": "challenged", "version": None, **target.challenge_evidence(r)}
        result = {"status": "error", "version": None, "detail": target.not_ollama_detail(r, "/api/version")}
        if r.status_code == 404:
            result.update(status="unknown", challenge="unexpected")
        elif r.status_code in (301, 302, 303, 307, 308):
            result["status"] = "unknown"
        return result
    except (requests.ConnectionError, requests.Timeout) as e:
        # A read timeout means the peer accepted the connection but never
        # answered; nothing is assessable there, so it counts as unreachable.
        return _unreachable(e, host, version=None)
    except Exception:
        return {"status": "error", "version": None, "detail": "unexpected error while reading /api/version"}


def _get_tags(host: str, headers: dict | None = None):
    return target.send(requests.get, f"{host}/api/tags", timeout=5, **target.req_kwargs(host, headers))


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
        result = {**base, "status": "unknown", "status_code": r.status_code,
                  "detail": target.not_ollama_detail(r, "/api/tags")}
        if r.status_code == 404:
            result["challenge"] = "unexpected"
        return result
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
        if result["negative_control"] == "skipped":
            result["detail"] += "; bogus-token control could not run"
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
    Advisories for the detected Ollama version (see ``advisories.lookup``).
    Raises ``advisories.CveLookupError`` when OSV cannot be consulted.
    """
    if version is None:
        return []
    return advisories.lookup(version)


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


LOOPBACK_NAMES = ("localhost", "127.0.0.1", "[::1]")


def _anonymous_status(url: str) -> int | None:
    try:
        return target.send(requests.get, url, timeout=3, **target.req_kwargs(url, None)).status_code
    except requests.RequestException:
        return None


def _check_hostname_consistency(host: str) -> dict | None:
    """
    Send the same anonymous ``GET /api/tags`` to every loopback name of the
    target port. A front end that matches on Host can protect one name and not
    another. No credential is ever attached. None for non-loopback targets.
    """
    parsed = urlparse(host if "://" in host else f"http://{host}")
    if not target.is_loopback_host(parsed.hostname or ""):
        return None
    scheme = parsed.scheme or "http"
    port = parsed.port or (443 if scheme == "https" else 11434)
    urls = [f"{scheme}://{name}:{port}/api/tags" for name in LOOPBACK_NAMES]
    with ThreadPoolExecutor(max_workers=len(urls)) as pool:
        codes = list(pool.map(_anonymous_status, urls))
    observed = {name: code for name, code in zip(LOOPBACK_NAMES, codes) if code is not None}
    if len(observed) < 2:
        return {"status": target.NOT_APPLICABLE, "observed": observed,
                "detail": "Fewer than two loopback names answered; nothing to compare"}
    if len(set(observed.values())) > 1:
        seen = ", ".join(f"{name}: HTTP {code}" for name, code in observed.items())
        return {"status": "WARN", "observed": observed,
                "detail": (f"front end answers inconsistently across hostnames ({seen}) — "
                           "auth may only apply to some host names")}
    return {"status": "ok", "observed": observed, "detail": f"Same answer on {', '.join(observed)}"}


def run(host: str, verbose: bool = False, headers: dict | None = None, offline: bool = False) -> dict:
    """Run all infra-scan checks and return results dict."""
    console.rule("[cyan]Module 1 — Infrastructure Scan[/cyan]")

    scope_info = target.classify_scope(host)
    version_result = _check_version(host, headers)
    auth_result = _check_auth(host, headers, scope_info["scope"])
    auth_result["evidence"] = scope_info["evidence"]
    tls_result = _check_tls(host, scope_info["scope"])
    scope_info["severity"] = "INFO" if scope_info["scope"] == target.SCOPE_LOOPBACK else "WARN"
    port_findings = _check_port_exposure(host)
    consistency = _check_hostname_consistency(host)

    version = version_result.get("version")
    target_down = version_result["status"] == "unreachable" and auth_result["status"] == "unreachable"
    cve_results: list[dict] = []
    cve_skip_reason = None
    if offline:
        cve_skip_reason = "offline mode"
    elif version is None:
        cve_skip_reason = "Version unavailable — CVE check skipped"
    else:
        try:
            cve_results = _lookup_cve(version)
        except advisories.CveLookupError as e:
            cve_skip_reason = str(e)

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
        target.plain(version or version_result.get("detail") or ("auth required" if version_result["status"] == "challenged" else "—")),
    )
    table.add_row("Scope", _status_color(scope_info["severity"]), target.plain(f"{scope_info['scope']} — {scope_info['evidence']}"))
    table.add_row("Auth Posture", _status_color(auth_result["status"]), target.plain(auth_result["detail"]))
    table.add_row("TLS", _status_color(tls_result["status"]), tls_result["detail"])
    if consistency:
        table.add_row("Hostnames", _status_color(consistency["status"]), target.plain(consistency["detail"]))

    if cve_results:
        affected = sum(1 for c in cve_results if c["status"] == advisories.AFFECTED)
        unverified = sum(1 for c in cve_results if c["status"] == advisories.UNVERIFIED)
        unread = len(cve_results) - affected - unverified
        label = ("[bold red]AFFECTED[/bold red]" if affected else
                 "[yellow]UNVERIFIED[/yellow]" if unverified else "[yellow]NOT_ASSESSED[/yellow]")
        counts = [f"{affected} affecting this version"] if affected else []
        if unverified:
            counts.append(f"{unverified} with applicability unverified (no fixed version recorded)")
        if unread:
            counts.append(f"{unread} not assessed (malformed advisory data)")
        table.add_row("CVEs", label, "; ".join(counts))
        for cve in cve_results[:CONSOLE_ADVISORY_ROWS]:
            aliases = f" ({', '.join(cve['aliases'])})" if cve.get("aliases") else ""
            about = target.plain(f"{cve['summary'][:80]}{aliases}")
            about.append("\n" + target.clean(cve["url"]))
            table.add_row("", target.plain(cve["id"]), about)
        if len(cve_results) > CONSOLE_ADVISORY_ROWS:
            table.add_row("", "", f"and {len(cve_results) - CONSOLE_ADVISORY_ROWS} more (all listed in the report)")
    elif cve_skip_reason:
        table.add_row("CVEs", "[yellow]NOT_ASSESSED[/yellow]", target.plain(cve_skip_reason))
    else:
        table.add_row("CVEs", "[green]CLEAN[/green]", "No known CVEs")

    if port_findings:
        for pf in port_findings:
            status = pf["status"]
            color = "yellow" if status == "WARN" else "cyan"
            table.add_row(
                "Port Exposure",
                f"[{color}]{status}[/{color}]",
                target.plain(pf["detail"]),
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
    if consistency:
        result["hostname_consistency"] = consistency
    if cve_skip_reason:
        result["cve_check"] = {"status": target.NOT_ASSESSED, "detail": cve_skip_reason}
    if target_down and not port_findings:
        result["port_exposure_check"] = {"status": target.NOT_ASSESSED, "detail": "Target unreachable — port exposure not assessed"}
    return result
