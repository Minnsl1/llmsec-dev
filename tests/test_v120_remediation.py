"""v1.2.0: proxy-agnostic remediation (G2) and Docker / WSL2 / Tailscale limits (G3)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from ollama_scan.modules import config_harden, target

EXPOSED = {"auth": {"status": "VULNERABLE"}, "tls": {"status": "WARN"}}
PROXIES = ("caddy_reverse_proxy", "nginx_reverse_proxy", "traefik_reverse_proxy")


def _directives(text):
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _run(host, system):
    with patch.object(config_harden.platform, "system", return_value=system), \
         patch.object(config_harden, "_check_binding", return_value={"status": "ok", "detail": "d"}):
        return config_harden.run(host, infra=EXPOSED)


@pytest.mark.parametrize("name", PROXIES)
def test_every_proxy_snippet_takes_its_ports_from_the_target(name):
    text = getattr(config_harden, name)(9000, 9001)
    assert "9000" in text and "127.0.0.1:9001" in text
    assert "11434" not in text and "11435" not in text


def test_nginx_loopback_variant_binds_loopback_checks_a_token_and_rewrites_host():
    lines = _directives(config_harden.nginx_reverse_proxy(9000, 9001))
    assert "listen 127.0.0.1:9000;" in lines and "listen [::1]:9000;" in lines
    assert "if ($http_authorization != $ollama_token) { return 401; }" in lines
    assert "proxy_set_header Host 127.0.0.1:9001;" in lines
    assert not any("ssl" in ln for ln in lines)


def test_nginx_exposed_variant_requires_tls():
    lines = _directives(config_harden.nginx_reverse_proxy(9000, 9001, expose=True))
    assert "listen 9000 ssl;" in lines and any(ln.startswith("ssl_certificate ") for ln in lines)


def test_traefik_variants():
    local = _directives(config_harden.traefik_reverse_proxy(9000, 9001))
    assert 'address: "127.0.0.1:9000"' in local and 'address: "[::1]:9000"' in local
    assert "basicAuth:" in local and "passHostHeader: false" in local and "tls: {}" not in local
    exposed = _directives(config_harden.traefik_reverse_proxy(9000, 9001, expose=True))
    assert 'address: ":9000"' in exposed and "tls: {}" in exposed


def test_exposed_caddy_variant_rewrites_host_for_ollama():
    assert "header_up Host {upstream_hostport}" in _directives(
        config_harden.caddy_reverse_proxy(9000, 9001, expose=True))


@pytest.mark.parametrize("system", ["Windows", "Linux", "Darwin"])
def test_all_three_proxies_are_offered_on_every_platform(system, capsys):
    out = _run("http://localhost:11434", system)
    assert set(PROXIES) <= set(out["templates"])


@pytest.mark.parametrize("system", ["Windows", "Linux", "Darwin"])
def test_loopback_remediation_states_what_os_detection_cannot_see(system, capsys):
    _run("http://localhost:9000", system)
    text = " ".join(capsys.readouterr().out.split())
    assert "Docker" in text and "WSL2" in text and "SSH tunnel" in text
    assert "-p 127.0.0.1:9001:" in text


def test_docker_note_says_ufw_does_not_cover_published_ports():
    assert "bypass" in config_harden.container_note(9001) and "UFW" in config_harden.container_note(9001)


def test_scope_evidence_names_tailscale_range_addresses():
    with patch.object(target, "local_addresses", return_value=["100.101.102.103", "192.168.1.5"]), \
         patch.object(target, "tcp_connect", return_value=True):
        evidence = target.classify_scope("http://localhost:11434")["evidence"]
    assert "100.101.102.103 (CGNAT range, used by Tailscale)" in evidence
    assert "192.168.1.5 (CGNAT" not in evidence
