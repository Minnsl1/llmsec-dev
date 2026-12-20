"""
Module 5 — Automated Remediation & Config Hardening

Generates:
- Hardened config diff: recommended OLLAMA_HOST, systemd unit with restricted network namespace
- Reverse proxy config: nginx/caddy template with auth
- Firewall rule suggestions
- Tailscale ACL suggestions for multi-node deployments
"""
from __future__ import annotations

from urllib.parse import urlparse

from rich.console import Console
from rich.syntax import Syntax
from rich.panel import Panel

from ollama_scan.modules import target

console = Console()

LOOPBACK_HOSTS = target.LOOPBACK_HOSTS


HARDENED_SYSTEMD_UNIT = """\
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
Environment="OLLAMA_HOST=127.0.0.1:11435"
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

CADDY_REVERSE_PROXY = """# Loopback-alt-port pattern: Ollama listens on 127.0.0.1:11435 only
# (OLLAMA_HOST=127.0.0.1:11435); Caddy fronts it on :11434 and requires a bearer token.
# Ollama itself has no API-key auth — the key belongs to this proxy.
# Static bearer tokens are single-factor shared secrets: not MFA.
:11434 {
    @unauthorized not header Authorization "Bearer {env.OLLAMA_PROXY_TOKEN}"
    respond @unauthorized "Unauthorized" 401

    reverse_proxy 127.0.0.1:11435
    # Add a `tls` directive (or use a hostname site address) when exposing beyond this machine.
}
"""

WINDOWS_NOTE = (
    "Windows: the systemd unit and UFW rules above are Linux-only. On Windows set "
    "OLLAMA_HOST=127.0.0.1:11435 for the Ollama service, run Caddy (e.g. as a service via NSSM or "
    "`caddy run`) with the Caddyfile above, and restrict the front port with Windows Defender "
    "Firewall inbound rules instead of UFW."
)

UFW_RULES = """# Block direct access to the Ollama upstream port from the LAN
ufw deny in on eth0 to any port 11435
# Allow only loopback to reach the upstream
ufw allow in on lo to any port 11435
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

    console.print(Panel.fit(
        "[bold]Recommended Hardened systemd Unit[/bold]\n[dim](Linux only — save to /etc/systemd/system/ollama.service)[/dim]",
        border_style="dim",
    ))
    console.print(Syntax(HARDENED_SYSTEMD_UNIT, "ini", theme="monokai", line_numbers=False))

    console.print(Panel.fit(
        "[bold]Caddy Reverse Proxy with Bearer Auth (loopback upstream)[/bold]",
        border_style="dim",
    ))
    console.print(Syntax(CADDY_REVERSE_PROXY, "caddyfile", theme="monokai", line_numbers=False))

    console.print(f"[dim]{WINDOWS_NOTE}[/dim]\n")

    console.print(Panel.fit(
        "[bold]UFW Firewall Rules[/bold]",
        border_style="dim",
    ))
    console.print(Syntax(UFW_RULES, "bash", theme="monokai", line_numbers=False))
    console.print()

    return {
        "binding": binding,
        "templates": ["systemd_unit", "caddy_reverse_proxy", "ufw_rules"],
    }
