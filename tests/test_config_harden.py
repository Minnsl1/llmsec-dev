"""
Tests for ollama_scan.modules.config_harden

Covers:
- _check_binding: loopback URL, nothing on LAN addresses → status "ok", scope loopback_only
- _check_binding: loopback URL, port open on a LAN address → VULNERABLE, scope beyond_loopback
- _check_binding: 0.0.0.0 URL → status == "VULNERABLE"
- _check_binding: arbitrary hostname → status == "unknown" (never probed)
"""
from __future__ import annotations

from unittest.mock import patch

from ollama_scan.modules.config_harden import _check_binding


# ---------------------------------------------------------------------------
# _check_binding
# ---------------------------------------------------------------------------


LAN = ["192.168.1.100", "fe80::1"]


def _lan(addrs=LAN, open_on=()):
    """Patch the shared scope helper: these local addresses, TCP open on `open_on`."""
    return (
        patch("ollama_scan.modules.target.local_addresses", return_value=list(addrs)),
        patch("ollama_scan.modules.target.tcp_connect", side_effect=lambda a, p, timeout=1.0: a in open_on),
    )


def _binding(url, addrs=LAN, open_on=()):
    p1, p2 = _lan(addrs, open_on)
    with p1, p2:
        return _check_binding(url)


def test_binding_localhost_loopback_only():
    result = _binding("http://localhost:11434")
    assert result["status"] == "ok"
    assert result["scope"] == "loopback_only"


def test_binding_wording_is_an_upper_bound_not_a_guarantee():
    """No more 'Bound to loopback (safe)': state what was observed."""
    detail = _binding("http://127.0.0.1:11434")["detail"]
    assert "safe" not in detail.lower()
    assert "2 non-loopback local address" in detail
    assert "not proof" in detail


def test_binding_all_interfaces_vulnerable():
    """0.0.0.0 in URL → binding is VULNERABLE (exposed to LAN/internet)."""
    result = _check_binding("http://0.0.0.0:11434")
    assert result["status"] == "VULNERABLE"
    assert result["scope"] == "beyond_loopback"


def test_binding_remote_host_unknown():
    result = _binding("http://my-server.local:11434")
    assert result["status"] == "unknown"


def test_binding_url_substring_not_trusted():
    """'localhost' in the path must not make a remote host look like loopback."""
    with patch("ollama_scan.modules.target.tcp_connect") as conn:
        result = _check_binding("http://evil.example.com/localhost")
    assert result["status"] == "unknown"
    conn.assert_not_called()


def test_binding_remote_host_not_probed():
    """Remote targets must not trigger a probe of this machine's addresses."""
    with patch("ollama_scan.modules.target.tcp_connect") as conn:
        _check_binding("http://my-server.local:11434")
    conn.assert_not_called()


def test_binding_ipv6_loopback_only():
    assert _binding("http://[::1]:11434")["status"] == "ok"


def test_binding_loopback_target_reachable_on_lan_vulnerable():
    """Loopback URL but the port accepts connections on a LAN address → VULNERABLE."""
    result = _binding("http://localhost:11434", open_on=("192.168.1.100",))
    assert result["status"] == "VULNERABLE"
    assert result["scope"] == "beyond_loopback"
    assert "192.168.1.100" in result["detail"]


def test_binding_checks_all_local_addresses_not_just_one():
    """A listener on the second (IPv6) address must be caught."""
    result = _binding("http://localhost:11434", open_on=("fe80::1",))
    assert result["status"] == "VULNERABLE"
    assert "fe80::1" in result["detail"]


def test_binding_no_local_addresses_is_unknown():
    result = _binding("http://localhost:11434", addrs=[])
    assert result["status"] == "unknown"
    assert result["scope"] == "unknown"


def test_binding_never_sends_http():
    """Scope detection is TCP-only so no credential can ever reach a LAN address."""
    p1, p2 = _lan()
    with p1, p2, patch("requests.get") as http:
        _check_binding("http://localhost:11434")
    http.assert_not_called()
