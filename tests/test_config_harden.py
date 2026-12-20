"""
Tests for ollama_scan.modules.config_harden

Covers:
- _check_binding: localhost URL → status == "ok"
- _check_binding: 0.0.0.0 URL → status == "VULNERABLE"
- _check_binding: arbitrary hostname → status == "unknown"
"""
from __future__ import annotations

import pytest
import requests
import requests.exceptions
from unittest.mock import patch

from ollama_scan.modules.config_harden import _check_binding


# ---------------------------------------------------------------------------
# _check_binding
# ---------------------------------------------------------------------------


def test_binding_localhost_safe():
    """localhost URL → binding is safe."""
    with patch("ollama_scan.modules.config_harden.requests.get", side_effect=requests.exceptions.ConnectionError):
        with patch("ollama_scan.modules.config_harden.socket.gethostbyname", return_value="192.168.1.100"):
            result = _check_binding("http://localhost:11434")
    assert result["status"] == "ok"


def test_binding_loopback_safe():
    """127.0.0.1 URL → binding is safe."""
    with patch("ollama_scan.modules.config_harden.requests.get", side_effect=requests.exceptions.ConnectionError):
        with patch("ollama_scan.modules.config_harden.socket.gethostbyname", return_value="192.168.1.100"):
            result = _check_binding("http://127.0.0.1:11434")
    assert result["status"] == "ok"


def test_binding_all_interfaces_vulnerable():
    """0.0.0.0 in URL → binding is VULNERABLE (exposed to LAN/internet)."""
    result = _check_binding("http://0.0.0.0:11434")
    assert result["status"] == "VULNERABLE"


def test_binding_remote_host_unknown():
    """Arbitrary hostname → cannot determine binding from URL alone."""
    with patch("ollama_scan.modules.config_harden.requests.get", side_effect=requests.exceptions.ConnectionError):
        with patch("ollama_scan.modules.config_harden.socket.gethostbyname", return_value="192.168.1.100"):
            result = _check_binding("http://my-server.local:11434")
    assert result["status"] == "unknown"


def test_binding_url_substring_not_trusted():
    """'localhost' in the path must not make a remote host look like loopback."""
    with patch("ollama_scan.modules.config_harden.requests.get") as mock_get:
        result = _check_binding("http://evil.example.com/localhost")
    assert result["status"] == "unknown"
    mock_get.assert_not_called()


def test_binding_remote_host_not_probed():
    """Remote targets must not trigger a probe of this machine's LAN IP."""
    with patch("ollama_scan.modules.config_harden.requests.get") as mock_get:
        _check_binding("http://my-server.local:11434")
    mock_get.assert_not_called()


def test_binding_ipv6_loopback_safe():
    with patch("ollama_scan.modules.config_harden.requests.get", side_effect=requests.exceptions.ConnectionError):
        with patch("ollama_scan.modules.config_harden.socket.gethostbyname", return_value="192.168.1.100"):
            result = _check_binding("http://[::1]:11434")
    assert result["status"] == "ok"


def test_binding_loopback_target_reachable_on_lan_vulnerable():
    """Loopback URL but Ollama answers on the LAN IP → VULNERABLE."""
    resp = type("R", (), {"status_code": 200})()
    with patch("ollama_scan.modules.config_harden.requests.get", return_value=resp) as mock_get:
        with patch("ollama_scan.modules.config_harden.socket.gethostbyname", return_value="192.168.1.100"):
            result = _check_binding("http://localhost:11434")
    assert result["status"] == "VULNERABLE"
    assert "192.168.1.100" in result["detail"]
    assert mock_get.call_args.args[0] == "http://192.168.1.100:11434/api/tags"


def test_binding_loopback_hostname_alias_skips_probe():
    """Hostname resolving to 127.0.1.1 has no distinct LAN IP to probe."""
    with patch("ollama_scan.modules.config_harden.requests.get") as mock_get:
        with patch("ollama_scan.modules.config_harden.socket.gethostbyname", return_value="127.0.1.1"):
            result = _check_binding("http://localhost:11434")
    assert result["status"] == "ok"
    mock_get.assert_not_called()

