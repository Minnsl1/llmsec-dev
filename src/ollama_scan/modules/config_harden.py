"""
Module 5 — Automated Remediation & Config Hardening

Generates:
- Hardened config diff: recommended OLLAMA_HOST, systemd unit with restricted network namespace
- Reverse proxy config: nginx/caddy template with auth
- Firewall rule suggestions
- Tailscale ACL suggestions for multi-node deployments
"""
from __future__ import annotations

import platform
from urllib.parse import urlparse

from rich.console import Console
from rich.syntax import Syntax
from rich.panel import Panel

from ollama_scan.modules import target

console = Console()

LOOPBACK_HOSTS = target.LOOPBACK_HOSTS


def front_and_upstream_ports(host: str) -> tuple[int, int]:
    """
    Ports for remediation text, derived from the observed target.

    ``front`` is the port the scan talked to (what clients should keep using
    behind an authenticated proxy). ``upstream`` is only a suggestion for where
    Ollama itself could listen on loopback: the next port up, or the one below
    at the top of the range. Any free loopback port works.
    """
    parsed = urlparse(host if "://" in host else f"http://{host}")
    front = parsed.port or (443 if parsed.scheme == "https" else 11434)
    upstream = front + 1 if front < 65535 else front - 1
    return front, upstream


def detect_platform(host: str) -> str:
    """
    ``windows`` | ``linux`` | ``macos`` | ``unknown``.

    A loopback target runs on this machine, so the local OS is the answer. For
    a remote target the OS cannot be observed, so it is ``unknown``.
    """
    if not target.is_loopback_host(target.hostname_of(host)):
        return "unknown"
    return {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(platform.system().lower(), "unknown")


def systemd_unit(upstream: int) -> str:
    return f"""\
[Unit]
Description=Ollama Service (Hardened)
After=network-online.target

[Service]
ExecStart=/usr/local/bin/ollama serve
User=ollama
Group=ollama
Restart=always
RestartSec=3

# Bind only to loopback — prevents LAN exposure
Environment="OLLAMA_HOST=127.0.0.1:{upstream}"
Environment="OLLAMA_MODELS=/var/lib/ollama/models"

# Restrict network namespace (loopback only)
RestrictAddressFamilies=AF_INET AF_UNIX
PrivateTmp=true
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ollama /var/lib/ollama/models

[Install]
WantedBy=multi-user.target
"""


def caddy_reverse_proxy(front: int, upstream: int) -> str:
    return f"""# Loopback-upstream pattern: Ollama listens on 127.0.0.1:{upstream} only
# (OLLAMA_HOST=127.0.0.1:{upstream}); Caddy fronts it on :{front} and requires a bearer token.
# Ollama itself has no API-key auth — the key belongs to this proxy.
# Static bearer tokens are single-factor shared secrets: not MFA.
#
# Use a port-only site address (:{front}) so the rule applies whatever Host header
# the client sends; a site like `http://127.0.0.1:{front}` only matches that one Host and
# lets every other name through unauthenticated. Add `bind 127.0.0.1 ::1` to keep it local.
:{front} {{
    @unauthorized not header Authorization "Bearer {{env.OLLAMA_PROXY_TOKEN}}"
    respond @unauthorized "Unauthorized" 401

    reverse_proxy 127.0.0.1:{upstream}
    # Add a `tls` directive (or use a hostname site address) when exposing beyond this machine.
}}
"""


def windows_note(front: int, upstream: int) -> str:
    return (
        f"Windows: set OLLAMA_HOST=127.0.0.1:{upstream} for the Ollama service (user environment variable, "
        "then restart Ollama), run Caddy (e.g. as a service via NSSM or `caddy run`) with the Caddyfile above, "
        f"and restrict port {front} with Windows Defender Firewall inbound rules, "
        f"for example: netsh advfirewall firewall add rule name=\"Ollama upstream block\" dir=in "
        f"action=block protocol=TCP localport={upstream} remoteip=any"
    )


def macos_note(front: int, upstream: int) -> str:
    return (
        f"macOS: run `launchctl setenv OLLAMA_HOST 127.0.0.1:{upstream}` and restart Ollama, "
        f"run Caddy with the Caddyfile above, and restrict port {front} with the macOS firewall (pf or the app firewall)."
    )


def ufw_rules(upstream: int) -> str:
    return f"""# Block direct access to the Ollama upstream port from the LAN
ufw deny in on eth0 to any port {upstream}
# Allow only loopback to reach the upstream
ufw allow in on lo to any port {upstream}
ufw reload
"""


def _check_binding(host: str) -> dict:
    """
    Infer the bind scope of the target port.

    Uses the shared scope helper: a loopback target is TCP-probed on every
    non-loopback local address (no HTTP, so no credential is ever sent).
    Remote targets are never probed from here — this machine's addresses say
    nothing about them. The result is an upper bound on the bind address, not
    proof of external reachability (a firewall may still block callers).
    """
    parsed = urlparse(host if "://" in host else f"http://{host}")
    hostname = (parsed.hostname or "").lower()

    if hostname in ("0.0.0.0", "::"):
        return {
            "status": "VULNERABLE", "scope": target.SCOPE_BEYOND,
            "detail": "Target is the wildcard address 0.0.0.0 — listening on all interfaces (LAN/internet exposed)",
        }
    if not target.is_loopback_host(hostname):
        return {
            "status": "unknown", "scope": target.SCOPE_UNKNOWN,
            "detail": "Cannot determine binding from URL alone",
        }

    info = target.classify_scope(host)
    scope = info["scope"]
    if scope == target.SCOPE_BEYOND:
        return {
            "status": "VULNERABLE", "scope": scope, "evidence": info["evidence"],
            "detail": f"Port is reachable beyond loopback despite the loopback target — {info['evidence']}; verify OLLAMA_HOST binding.",
        }
    if scope == target.SCOPE_LOOPBACK:
        return {
            "status": "ok", "scope": scope, "evidence": info["evidence"],
            "detail": f"Appears bound to loopback only — {info['evidence']}",
        }
    return {
        "status": "unknown", "scope": scope, "evidence": info["evidence"],
        "detail": f"Binding could not be determined — {info['evidence']}",
    }


def run(host: str, verbose: bool = False, headers: dict | None = None) -> dict:
    """Run config-harden analysis and print remediation templates."""
    console.rule("[cyan]Module 5 — Config Hardening[/cyan]")

    binding = _check_binding(host)

    if binding["status"] == "VULNERABLE":
        console.print(f"[bold red]⚠ {binding['detail']}[/bold red]\n")
    else:
        style = "green" if binding["status"] == "ok" else "yellow"
        console.print(f"[{style}]{binding['detail']}[/{style}]\n")

    front, upstream = front_and_upstream_ports(host)
    plat = detect_platform(host)
    templates: list[str] = []

    def _systemd():
        console.print(Panel.fit(
            "[bold]Recommended Hardened systemd Unit[/bold]\n[dim](Linux — save to /etc/systemd/system/ollama.service)[/dim]",
            border_style="dim",
        ))
        console.print(Syntax(systemd_unit(upstream), "ini", theme="monokai", line_numbers=False))
        templates.append("systemd_unit")

    def _caddy():
        console.print(Panel.fit(
            "[bold]Caddy Reverse Proxy with Bearer Auth (loopback upstream)[/bold]",
            border_style="dim",
        ))
        console.print(Syntax(caddy_reverse_proxy(front, upstream), "caddyfile", theme="monokai", line_numbers=False))
        templates.append("caddy_reverse_proxy")

    def _ufw():
        console.print(Panel.fit("[bold]UFW Firewall Rules[/bold]", border_style="dim"))
        console.print(Syntax(ufw_rules(upstream), "bash", theme="monokai", line_numbers=False))
        console.print()
        templates.append("ufw_rules")

    if plat == "windows":
        _caddy()
        console.print(f"[dim]{windows_note(front, upstream)}[/dim]\n")
        templates.append("windows_note")
    elif plat == "macos":
        _caddy()
        console.print(f"[dim]{macos_note(front, upstream)}[/dim]\n")
        templates.append("macos_note")
    elif plat == "linux":
        _systemd()
        _caddy()
        _ufw()
    else:
        console.print(
            "[dim]Target platform could not be determined (remote target) — showing Linux and Windows guidance.[/dim]\n"
        )
        _systemd()
        _caddy()
        _ufw()
        console.print(f"[dim]{windows_note(front, upstream)}[/dim]\n")
        templates.append("windows_note")

    return {
        "binding": binding,
        "platform": plat,
        "ports": {"front": front, "upstream_suggested": upstream},
        "templates": templates,
    }
