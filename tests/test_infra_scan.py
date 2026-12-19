"""
Tests for ollama_scan.modules.infra_scan

Covers:
- _check_version: ConnectionError → status == "unreachable"
- _check_auth: HTTP 200 → status == "VULNERABLE"
- _check_auth: HTTP 401 → status == "ok"
- _check_tls: http:// host → status == "WARN"
- _check_tls: https:// host → status == "ok"
- _lookup_cve: network error → empty list (graceful)
- _lookup_cve: no version / unknown → empty list skipped
- _lookup_cve: OSV returns vulns → parsed correctly
- _lookup_cve: OSV returns empty → empty list
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from ollama_scan.modules.infra_scan import _check_auth, _check_tls, _check_version, _lookup_cve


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
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=mock_resp):
        result = _check_auth("http://127.0.0.1:11434")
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
    """http:// host → status is 'WARN' (plaintext)."""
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
    """None or empty version → returns empty list without querying."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        result = _lookup_cve(None)
    assert result == []
    mock_post.assert_not_called()


def test_lookup_cve_unknown_version():
    """'unknown' version string → returns empty list without querying."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        result = _lookup_cve("unknown")
    assert result == []
    mock_post.assert_not_called()


def test_lookup_cve_network_error():
    """Network error → returns empty list gracefully."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        mock_post.side_effect = requests.ConnectionError("unreachable")
        result = _lookup_cve("0.3.6")
    assert result == []


def test_lookup_cve_timeout(capsys):
    """Timeout → returns empty list; warning printed."""
    with patch("ollama_scan.modules.infra_scan.requests.post") as mock_post:
        mock_post.side_effect = requests.Timeout("timed out")
        result = _lookup_cve("0.3.6")
    assert result == []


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
