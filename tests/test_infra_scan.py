"""
Tests for ollama_scan.modules.infra_scan

Covers:
- _check_version: ConnectionError → status == "unreachable"
- _check_auth: HTTP 200 → status == "VULNERABLE"
- _check_auth: HTTP 401 → status == "ok"
- _check_tls: http:// host → status == "WARN"
- _check_tls: https:// host → status == "ok"
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from ollama_scan.modules.infra_scan import _check_auth, _check_tls, _check_version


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
