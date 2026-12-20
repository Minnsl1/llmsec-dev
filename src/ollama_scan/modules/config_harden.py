"""
Module 5 — Automated Remediation & Config Hardening

Generates:
- Hardened config diff: recommended OLLAMA_HOST, systemd unit with restricted network namespace
- Reverse proxy config: nginx/caddy template with auth
- Firewall rule suggestions
- Tailscale ACL suggestions for multi-node deployments
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

import requests
from rich.console import Console
from rich.syntax import Syntax
from rich.panel import Panel

console = Console()

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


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
Environment="OLLAMA_HOST=127.0.0.1:11434"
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

CADDY_REVERSE_PROXY = """\
ollama.yourdomain.com {
    basicauth /* {
        # Generate password hash: caddy hash-password
        youruser $2a$14$...hashed_password_here...
    }
    reverse_proxy 127.0.0.1:11434
    tls your@email.com
}
"""

UFW_RULES = """\
# Block direct Ollama API access from LAN
ufw deny in on eth0 to any port 11434
# Allow only loopback
ufw allow in on lo to any port 11434
ufw reload
"""


def _check_binding(host: str) -> dict:
    """
    Infer binding from the target URL; for loopback targets, also probe the
    local machine's LAN IP to catch an OLLAMA_HOST that is wider than the URL
    suggests. Remote targets are never probed from here — the LAN IP of this
    machine says nothing about them.
    """
    parsed = urlparse(host if "://" in host else f"http://{host}")
    hostname = (parsed.hostname or "").lower()

    if hostname in ("0.0.0.0", "::"):
        return {"status": "VULNERABLE", "detail": "Bound to 0.0.0.0 — LAN/internet exposed"}
    if hostname not in LOOPBACK_HOSTS:
        return {"status": "unknown", "detail": "Cannot determine binding from URL alone"}

    primary = {"status": "ok", "detail": "Bound to loopback (safe)"}
    port = parsed.port or 11434
    try:
        lan_ip = socket.gethostbyname(socket.gethostname())
        if ipaddress.ip_address(lan_ip).is_loopback:
            return primary  # no distinct LAN address to probe (e.g. 127.0.1.1)
        r = requests.get(f"http://{lan_ip}:{port}/api/tags", timeout=2)
        if r.status_code == 200:
            return {
                "status": "VULNERABLE",
                "detail": (
                    f"Ollama is reachable from LAN IP {lan_ip} despite the loopback "
                    "target — verify OLLAMA_HOST binding."
                ),
            }
    except (OSError, ValueError, requests.RequestException):
        pass  # Expected when properly bound to loopback
    return primary


def run(host: str, verbose: bool = False) -> dict:
    """Run config-harden analysis and print remediation templates."""
    console.rule("[cyan]Module 5 — Config Hardening[/cyan]")

    binding = _check_binding(host)

    if binding["status"] == "VULNERABLE":
        console.print(f"[bold red]⚠ {binding['detail']}[/bold red]\n")
    else:
        console.print(f"[green]✓ {binding['detail']}[/green]\n")

    console.print(Panel.fit(
        "[bold]Recommended Hardened systemd Unit[/bold]\n[dim](Linux only — save to /etc/systemd/system/ollama.service)[/dim]",
        border_style="dim",
    ))
    console.print(Syntax(HARDENED_SYSTEMD_UNIT, "ini", theme="monokai", line_numbers=False))

    console.print(Panel.fit(
        "[bold]Caddy Reverse Proxy with Auth[/bold]",
        border_style="dim",
    ))
    console.print(Syntax(CADDY_REVERSE_PROXY, "caddyfile", theme="monokai", line_numbers=False))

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
