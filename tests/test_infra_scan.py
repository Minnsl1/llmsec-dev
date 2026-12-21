"""
Tests for ollama_scan.modules.infra_scan

Covers:
- _check_version: ConnectionError → status == "unreachable"
- _check_auth: HTTP 200 → status == "VULNERABLE"
- _check_auth: HTTP 401 → status == "ok"
- _check_tls: http:// host → status == "WARN"
- _check_tls: https:// host → status == "ok"
- _lookup_cve: network error → CveLookupError (never "no CVEs")
- _lookup_cve: no version → empty list skipped; unparseable → CveLookupError
- _lookup_cve: OSV returns vulns → parsed correctly
- _lookup_cve: OSV returns empty → empty list
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from ollama_scan.modules.advisories import CveLookupError
from ollama_scan.modules.infra_scan import (
    _check_auth,
    _check_port_exposure,
    _check_tls,
    _check_version,
    _lookup_cve,
)


# ---------------------------------------------------------------------------
# _check_version
# ---------------------------------------------------------------------------


def test_check_version_unreachable():
    """ConnectionError during version check → status is 'unreachable'."""
    with patch("ollama_scan.modules.infra_scan.requests.get") as mock_get:
        mock_get.side_effect = requests.ConnectionError("refused")
        result = _check_version("http://127.0.0.1:11434")
    assert result["status"] == "unreachable"
    assert result["version"] is None


# ---------------------------------------------------------------------------
# _check_auth
# ---------------------------------------------------------------------------


def test_check_auth_vulnerable():
    """HTTP 200 on /api/tags → status is 'VULNERABLE'."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"models": []}
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=mock_resp):
        result = _check_auth("http://127.0.0.1:11434", scope="beyond_loopback")
    assert result["status"] == "VULNERABLE"


def test_check_auth_safe():
    """HTTP 401 on /api/tags → status is 'ok'."""
    mock_resp = MagicMock()
    mock_resp.status_code = 401
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=mock_resp):
        result = _check_auth("http://127.0.0.1:11434")
    assert result["status"] == "ok"


# ---------------------------------------------------------------------------
# _check_tls
# ---------------------------------------------------------------------------


def test_check_tls_warn():
    """http:// non-loopback host → status is 'WARN' (plaintext)."""
    result = _check_tls("http://my-server:11434")
    assert result["status"] == "WARN"


def test_check_tls_ok():
    """https:// host → status is 'ok' (TLS in use)."""
    result = _check_tls("https://my-server:11434")
    assert result["status"] == "ok"


# ---------------------------------------------------------------------------
# _lookup_cve
# ---------------------------------------------------------------------------


def test_lookup_cve_no_version():
    """No version at all → returns empty list without querying."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        result = _lookup_cve(None)
    assert result == []
    mock_post.assert_not_called()


def test_lookup_cve_unknown_version():
    """'unknown' version string → not assessed (never "no CVEs"), without querying."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        with pytest.raises(CveLookupError):
            _lookup_cve("unknown")
    mock_post.assert_not_called()


def test_lookup_cve_network_error():
    """Network error → raises, so the caller reports NOT_ASSESSED."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        mock_post.side_effect = requests.ConnectionError("unreachable")
        with pytest.raises(CveLookupError):
            _lookup_cve("0.3.6")


def test_lookup_cve_timeout():
    """Timeout → raises, so the caller reports NOT_ASSESSED."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        mock_post.side_effect = requests.Timeout("timed out")
        with pytest.raises(CveLookupError):
            _lookup_cve("0.3.6")


def test_lookup_cve_osv_no_results():
    """OSV returns empty vulns → empty list."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"vulns": []}
    with patch("ollama_scan.modules.infra_scan.requests.post", return_value=mock_resp):
        result = _lookup_cve("0.3.6")
    assert result == []


def test_lookup_cve_osv_found():
    """OSV returns a vuln → parsed with id, severity, summary."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "vulns": [
            {
                "id": "GHSA-test-0001-xxxx",
                "summary": "Remote code execution in ollama",
                "database_specific": {"severity": "HIGH"},
            }
        ]
    }
    with patch("ollama_scan.modules.infra_scan.requests.post", return_value=mock_resp):
        result = _lookup_cve("0.1.0")
    assert len(result) == 1
    assert result[0]["id"] == "GHSA-test-0001-xxxx"
    assert result[0]["summary"] == "Remote code execution in ollama"


# ---------------------------------------------------------------------------
# _check_port_exposure
# ---------------------------------------------------------------------------


def _open_ports(*ports):
    return lambda host, port: port in ports


def test_port_exposure_clean():
    with patch("ollama_scan.modules.infra_scan._port_open", side_effect=_open_ports(11434)):
        assert _check_port_exposure("http://localhost:11434") == []


def test_port_exposure_other_port_loopback_is_info():
    with patch("ollama_scan.modules.infra_scan._port_open", side_effect=_open_ports(11434, 8080)):
        findings = _check_port_exposure("http://localhost:11434")
    assert [(f["port"], f["status"]) for f in findings] == [(8080, "INFO")]


def test_port_exposure_other_port_remote_is_warn():
    with patch("ollama_scan.modules.infra_scan._port_open", side_effect=_open_ports(11434, 8000)):
        findings = _check_port_exposure("http://10.0.0.5:11434")
    statuses = {f["port"]: f["status"] for f in findings}
    assert statuses == {11434: "INFO", 8000: "WARN"}


def test_port_exposure_ipv6_host_uses_hostname():
    with patch("ollama_scan.modules.infra_scan._port_open", return_value=False) as mock_open:
        _check_port_exposure("http://[::1]:11434")
    assert all(call.args[0] == "::1" for call in mock_open.call_args_list)

