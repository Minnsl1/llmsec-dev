"""
Tests for ollama_scan.modules.agent_audit

Covers:
- _get_running_models: HTTP 200 with model list → returns model names
- _get_running_models: ConnectionError → returns empty list
- _get_running_models: HTTP 200 with empty models list → returns empty list
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from ollama_scan.modules.agent_audit import _get_running_models


# ---------------------------------------------------------------------------
# _get_running_models
# ---------------------------------------------------------------------------


def test_get_running_models_returns_names():
    """HTTP 200 with models list → returns model name strings."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "models": [{"name": "qwen3:8b"}, {"name": "llama3.1:latest"}]
    }
    with patch("ollama_scan.modules.agent_audit.requests.get", return_value=mock_resp):
        result = _get_running_models("http://127.0.0.1:11434")
    assert result == ["qwen3:8b", "llama3.1:latest"]


def test_get_running_models_connection_error():
    """ConnectionError → returns empty list (graceful degradation)."""
    with patch("ollama_scan.modules.agent_audit.requests.get") as mock_get:
        mock_get.side_effect = requests.ConnectionError("refused")
        result = _get_running_models("http://127.0.0.1:11434")
    assert result == []


def test_get_running_models_empty():
    """HTTP 200 with empty models list → returns empty list."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"models": []}
    with patch("ollama_scan.modules.agent_audit.requests.get", return_value=mock_resp):
        result = _get_running_models("http://127.0.0.1:11434")
    assert result == []
