"""
Tests for ollama_scan.modules.ssrf_probe

Covers:
- _probe_pull_endpoint: HTTP 400 response → result is "ok" (input validation rejected it)
- _probe_pull_endpoint: response body contains "connection refused" → result is "VULNERABLE"
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from ollama_scan.modules.ssrf_probe import _probe_pull_endpoint

SAFE_PAYLOAD = "http://127.0.0.1:1/nonexistent"


# ---------------------------------------------------------------------------
# _probe_pull_endpoint
# ---------------------------------------------------------------------------


def test_probe_rejected():
    """HTTP 400 response means Ollama rejected the input → result is 'ok'."""
    mock_resp = MagicMock()
    mock_resp.status_code = 400
    mock_resp.text = "bad request"
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=mock_resp):
        result = _probe_pull_endpoint("http://127.0.0.1:11434", SAFE_PAYLOAD)
    assert result["result"] == "ok"


def test_probe_vulnerable():
    """Response body containing 'connection refused' means Ollama tried to reach the URL → VULNERABLE."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = "error: connection refused to 127.0.0.1:1"
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=mock_resp):
        result = _probe_pull_endpoint("http://127.0.0.1:11434", SAFE_PAYLOAD)
    assert result["result"] == "VULNERABLE"
