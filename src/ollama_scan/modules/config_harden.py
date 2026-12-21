"""
Module 5 — Automated Remediation & Config Hardening

Generates:
- Hardened config diff: recommended OLLAMA_HOST, systemd unit with restricted network namespace
- Reverse proxy config: Caddy / nginx / Traefik templates with auth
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


def caddy_reverse_proxy(front: int, upstream: int, expose: bool = False) -> str:
    """
    Caddyfile fronting a loopback-only Ollama with a bearer token.

    The default variant binds the proxy itself to loopback: a bare ``:{front}``
    site listens on ALL interfaces, so without ``bind`` the proxy would be
    network-reachable even though Ollama is not. The site stays port-only so
    every Host name (localhost, 127.0.0.1, ::1) gets the same auth check; a
    host-matched site lets other names fall through unauthenticated. ``expose``
    is the variant for deliberately serving beyond this machine.
    """
    if expose:
        exposure = (
            "\t# EXPOSED VARIANT: no `bind`, so this listens on all interfaces. Terminate TLS here\n"
            "\t# (`tls internal` below, or use a real hostname as the site address) and restrict\n"
            f"\t# port {front} with a firewall to the clients that need it.\n"
            "\ttls internal\n"
        )
        intro = "# Variant for exposing the proxy beyond this machine (TLS + firewall required).\n"
    else:
        exposure = "\tbind 127.0.0.1 ::1\n"
        intro = (
            "# Loopback-only variant. To serve other machines, remove `bind` and add `tls` plus a\n"
            "# firewall rule (see the exposed variant).\n"
        )
    proxy = f"\t\treverse_proxy 127.0.0.1:{upstream}\n"
    if expose:
        # Ollama rejects unfamiliar Host names when it is bound to loopback.
        proxy = (f"\t\treverse_proxy 127.0.0.1:{upstream} {{\n"
                 "\t\t\theader_up Host {upstream_hostport}\n"
                 "\t\t}\n")
    return (
        f"{intro}"
        f"# Ollama listens on 127.0.0.1:{upstream} only (OLLAMA_HOST=127.0.0.1:{upstream}); the token\n"
        "# belongs to this proxy because Ollama has no API-key auth. Static bearer tokens are\n"
        "# single-factor shared secrets, not MFA. Set OLLAMA_PROXY_TOKEN in the environment.\n"
        "{\n"
        "\tadmin off\n"
        "}\n"
        f":{front} {{\n"
        f"{exposure}"
        "\t@authorized {\n"
        '\t\theader Authorization "Bearer {env.OLLAMA_PROXY_TOKEN}"\n'
        "\t}\n"
        "\thandle @authorized {\n"
        f"{proxy}"
        "\t}\n"
        '\trespond "Unauthorized" 401\n'
        "}\n"
    )


def nginx_reverse_proxy(front: int, upstream: int, expose: bool = False) -> str:
    """nginx server block equivalent to the Caddy template (bearer token, loopback upstream)."""
    if expose:
        listen = (
            f"    # EXPOSED VARIANT: all interfaces, TLS required. Firewall port {front} as well.\n"
            f"    listen {front} ssl;\n"
            "    ssl_certificate     /etc/nginx/tls/ollama.crt;\n"
            "    ssl_certificate_key /etc/nginx/tls/ollama.key;\n"
        )
    else:
        listen = f"    listen 127.0.0.1:{front};\n    listen [::1]:{front};\n"
    return (
        "# nginx cannot read environment variables. Keep the token in a file only root can read:\n"
        '#   /etc/nginx/ollama-token.conf  ->  set $ollama_token "Bearer <your token>";\n'
        "server {\n"
        f"{listen}"
        "    location / {\n"
        "        include /etc/nginx/ollama-token.conf;\n"
        "        if ($http_authorization != $ollama_token) { return 401; }\n"
        f"        proxy_pass http://127.0.0.1:{upstream};\n"
        f"        proxy_set_header Host 127.0.0.1:{upstream};\n"
        "        proxy_buffering off;\n"
        "        proxy_read_timeout 600s;\n"
        "    }\n"
        "}\n"
    )


def traefik_reverse_proxy(front: int, upstream: int, expose: bool = False) -> str:
    """Traefik static and dynamic configuration. Traefik has no built-in bearer check, so basic auth."""
    if expose:
        entry_points = f'  ollama:\n    address: ":{front}"\n'
        names, tls = "[ollama]", "      tls: {}\n"
    else:
        entry_points = (f'  ollama:\n    address: "127.0.0.1:{front}"\n'
                        f'  ollama6:\n    address: "[::1]:{front}"\n')
        names, tls = "[ollama, ollama6]", ""
    return (
        "# --- traefik.yml (static) ---\n"
        "entryPoints:\n"
        f"{entry_points}"
        "providers:\n"
        "  file:\n"
        "    filename: dynamic.yml\n"
        "\n"
        "# --- dynamic.yml ---\n"
        "# Basic auth (htpasswd file). Scan it with --header \"Authorization: Basic ...\".\n"
        "http:\n"
        "  routers:\n"
        "    ollama:\n"
        f"      entryPoints: {names}\n"
        '      rule: "PathPrefix(`/`)"\n'
        "      middlewares: [ollama-auth]\n"
        "      service: ollama\n"
        f"{tls}"
        "  middlewares:\n"
        "    ollama-auth:\n"
        "      basicAuth:\n"
        "        usersFile: /etc/traefik/ollama.htpasswd\n"
        "  services:\n"
        "    ollama:\n"
        "      loadBalancer:\n"
        "        passHostHeader: false\n"
        "        servers:\n"
        f'          - url: "http://127.0.0.1:{upstream}"\n'
    )


def container_note(upstream: int, plat: str = "linux") -> str:
    firewall = " and Docker rules bypass UFW" if plat == "linux" else ""
    return (
        "OS guidance assumes Ollama runs directly on this machine; the scanner cannot see whether it runs in "
        "Docker, WSL2 or behind an SSH tunnel. Docker: publish on loopback only "
        f"(`docker run -p 127.0.0.1:{upstream}:<container port> ...`); a plain `-p` publishes on all interfaces "
        f"{firewall}. WSL2: apply the Linux settings inside the distribution, and check Windows "
        "`netsh interface portproxy` rules and the WSL networking mode (mirrored mode is reachable from the LAN). "
        "SSH tunnel: harden the remote host, not this one."
    )


def windows_note(front: int, upstream: int) -> str:
    return (
        f"Windows: set OLLAMA_HOST=127.0.0.1:{upstream} for the Ollama service (user environment variable, "
        "then restart Ollama) and run Caddy (e.g. as a service via NSSM or `caddy run`) with the Caddyfile above, "
        "keeping `bind 127.0.0.1 ::1`. Loopback binding is what protects the upstream; Windows Defender Firewall "
        f"does not filter loopback traffic. If you deliberately expose port {front}, add an inbound Defender "
        "Firewall rule limited to the client addresses that need it."
    )


def macos_note(front: int, upstream: int) -> str:
    return (
        f"macOS: run `launchctl setenv OLLAMA_HOST 127.0.0.1:{upstream}` and restart Ollama, "
        f"run Caddy with the Caddyfile above (keep `bind 127.0.0.1 ::1`), and if you expose port {front}, restrict it with the macOS firewall (pf or the app firewall)."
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


def _remediation_triggers(binding: dict, infra: dict | None) -> list[str]:
    """Findings that justify printing remediation; empty means nothing to fix among the assessed checks."""
    why: list[str] = []
    if binding.get("status") == "VULNERABLE":
        why.append("port reachable beyond loopback")
    elif binding.get("status") != "ok":
        why.append("binding could not be confirmed as loopback-only")
    if infra:
        if infra.get("auth", {}).get("status") in ("VULNERABLE", "WARN"):
            why.append("authentication posture needs attention")
        if infra.get("tls", {}).get("status") == "WARN":
            why.append("plaintext HTTP beyond loopback")
        if infra.get("hostname_consistency", {}).get("status") == "WARN":
            why.append("front end answers inconsistently across hostnames")
    return why


def run(host: str, verbose: bool = False, headers: dict | None = None, infra: dict | None = None) -> dict:
    """
    Report the bind scope and, when a finding warrants it, print remediation.

    ``infra`` is the infra-scan result when run as part of a full scan; run
    standalone, only the binding check can trigger remediation.
    """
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
    triggers = _remediation_triggers(binding, infra)
    if not triggers:
        console.print("[green]No hardening actions required for the assessed checks.[/green]\n")
        return {"binding": binding, "platform": plat, "ports": {"front": front, "upstream_suggested": upstream},
                "remediation": [], "templates": []}
    console.print(f"[bold]Remediation guidance[/bold] [dim](triggered by: {'; '.join(triggers)})[/dim]\n")
    expose = not target.is_loopback_host(target.hostname_of(host))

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
        console.print(Syntax(caddy_reverse_proxy(front, upstream, expose), "caddyfile", theme="monokai", line_numbers=False))
        templates.append("caddy_reverse_proxy")

    def _other_proxies():
        for title, name, lexer, build in (
            ("nginx alternative", "nginx_reverse_proxy", "nginx", nginx_reverse_proxy),
            ("Traefik alternative", "traefik_reverse_proxy", "yaml", traefik_reverse_proxy),
        ):
            console.print(Panel.fit(f"[bold]{title}[/bold]", border_style="dim"))
            console.print(Syntax(build(front, upstream, expose), lexer, theme="monokai", line_numbers=False))
            templates.append(name)

    def _ufw():
        console.print(Panel.fit("[bold]UFW Firewall Rules[/bold]", border_style="dim"))
        console.print(Syntax(ufw_rules(upstream), "bash", theme="monokai", line_numbers=False))
        console.print()
        templates.append("ufw_rules")

    if plat == "windows":
        _caddy()
        _other_proxies()
        console.print(f"[dim]{windows_note(front, upstream)}[/dim]\n")
        templates.append("windows_note")
    elif plat == "macos":
        _caddy()
        _other_proxies()
        console.print(f"[dim]{macos_note(front, upstream)}[/dim]\n")
        templates.append("macos_note")
    elif plat == "linux":
        _systemd()
        _caddy()
        _other_proxies()
        _ufw()
    else:
        console.print(
            "[dim]Target platform could not be determined (remote target) — showing Linux and Windows guidance.[/dim]\n"
        )
        _systemd()
        _caddy()
        _other_proxies()
        _ufw()
        console.print(f"[dim]{windows_note(front, upstream)}[/dim]\n")
        templates.append("windows_note")

    if plat != "unknown":
        console.print(f"[dim]{container_note(upstream, plat)}[/dim]\n")
        templates.append("container_note")

    return {
        "binding": binding,
        "platform": plat,
        "ports": {"front": front, "upstream_suggested": upstream},
        "remediation": triggers,
        "templates": templates,
    }
