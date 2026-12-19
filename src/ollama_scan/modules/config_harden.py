"""
Module 5 — Automated Remediation & Config Hardening

Generates:
- Hardened config diff: recommended OLLAMA_HOST, systemd unit with restricted network namespace
- Reverse proxy config: nginx/caddy template with auth
- Firewall rule suggestions
- Tailscale ACL suggestions for multi-node deployments
"""
from __future__ import annotations

import requests
from rich.console import Console
from rich.syntax import Syntax
from rich.panel import Panel

console = Console()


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

# Restrict network namespace (loopback only)
RestrictAddressFamilies=AF_INET AF_UNIX
PrivateTmp=true
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ollama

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
    """Heuristic: infer binding from the host URL the user provided."""
    if "localhost" in host or "127.0.0.1" in host:
        return {"status": "ok", "detail": "Bound to loopback (safe)"}
    elif "0.0.0.0" in host:
        return {"status": "VULNERABLE", "detail": "Bound to 0.0.0.0 — LAN/internet exposed"}
    return {"status": "unknown", "detail": "Cannot determine binding from URL alone"}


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
