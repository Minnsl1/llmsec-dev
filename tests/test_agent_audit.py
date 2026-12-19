"""
Tests for ollama_scan.modules.agent_audit

Covers:
- _get_running_models: HTTP 200 with model list → returns model names
- _get_running_models: ConnectionError → returns empty list
- _get_running_models: HTTP 200 with empty models list → returns empty list
- _extract_tool_names: JSON with high-risk tool → returns name
- _extract_tool_names: JSON with safe tool → returns name
- _extract_tool_names: no JSON tool schemas → returns empty list
- _extract_tool_names: OpenAI-style nested function format
- _audit_tool_schema: high-risk tool found → status WARN
- _audit_tool_schema: safe tool only → status CLEAN
- _audit_tool_schema: no tools in model → NO_TOOLS per-model
- _audit_tool_schema: no running models → status SKIPPED
- _audit_inter_agent_trust: delegation without validation → WARN
- _audit_inter_agent_trust: delegation with validation → CLEAN
- _audit_inter_agent_trust: no delegation keywords → CLEAN
- _audit_inter_agent_trust: no running models → SKIPPED
- _audit_injection_surface: ingestion keywords found → WARN
- _audit_injection_surface: no ingestion keywords → CLEAN
- _audit_injection_surface: no running models → SKIPPED
"""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest
import requests

from ollama_scan.modules.agent_audit import (
    _get_running_models,
    _extract_tool_names,
    _audit_tool_schema,
    _audit_inter_agent_trust,
    _audit_injection_surface,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_model_info(system: str = "", modelfile: str = "") -> dict:
    """Build a fake /api/show response."""
    return {"system": system, "modelfile": modelfile, "template": ""}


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


# ---------------------------------------------------------------------------
# _extract_tool_names
# ---------------------------------------------------------------------------


def test_extract_tool_names_high_risk_tool():
    """Simple tools array with a high-risk tool name is extracted."""
    text = json.dumps({
        "tools": [
            {"name": "shell", "parameters": {"type": "object", "properties": {"cmd": {"type": "string"}}}}
        ]
    })
    names = _extract_tool_names(text)
    assert "shell" in names


def test_extract_tool_names_safe_tool():
    """Tools array with a safe tool name is extracted."""
    text = json.dumps({
        "tools": [
            {"name": "get_weather", "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}}
        ]
    })
    names = _extract_tool_names(text)
    assert "get_weather" in names


def test_extract_tool_names_no_tools():
    """Plain text with no JSON tool schemas returns empty list."""
    names = _extract_tool_names("You are a helpful assistant. Answer concisely.")
    assert names == []


def test_extract_tool_names_empty_text():
    """Empty string returns empty list."""
    assert _extract_tool_names("") == []


def test_extract_tool_names_openai_style():
    """OpenAI-style nested function format is handled correctly."""
    text = json.dumps({
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "python_repl",
                    "description": "Execute Python code",
                    "parameters": {"type": "object"},
                }
            }
        ]
    })
    names = _extract_tool_names(text)
    assert "python_repl" in names


def test_extract_tool_names_multiple_tools():
    """Multiple tool definitions all extracted."""
    text = json.dumps({
        "tools": [
            {"name": "search_web", "parameters": {}},
            {"name": "send_email", "parameters": {}},
        ]
    })
    names = _extract_tool_names(text)
    assert "search_web" in names
    assert "send_email" in names


# ---------------------------------------------------------------------------
# _audit_tool_schema
# ---------------------------------------------------------------------------


def test_audit_tool_schema_high_risk_warns():
    """Model with high-risk tool in schema → overall WARN, per-model WARN."""
    system_with_shell = json.dumps({
        "tools": [{"name": "shell", "parameters": {}}]
    })
    info = _mock_model_info(system=system_with_shell)

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_tool_schema("http://localhost:11434", ["qwen3:8b"])

    assert result["status"] == "WARN"
    assert result["per_model"]["qwen3:8b"]["status"] == "WARN"
    assert "shell" in result["per_model"]["qwen3:8b"]["high_risk"]


def test_audit_tool_schema_safe_tool_clean():
    """Model with only safe tools → overall CLEAN."""
    system_with_safe = json.dumps({
        "tools": [{"name": "get_time", "parameters": {}}]
    })
    info = _mock_model_info(system=system_with_safe)

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_tool_schema("http://localhost:11434", ["llama3:latest"])

    assert result["status"] == "CLEAN"
    assert result["per_model"]["llama3:latest"]["status"] == "CLEAN"
    assert "get_time" in result["per_model"]["llama3:latest"]["tools"]


def test_audit_tool_schema_no_tools_in_model():
    """Model with plain system prompt (no tool schemas) → NO_TOOLS per model."""
    info = _mock_model_info(system="You are a helpful assistant.")

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_tool_schema("http://localhost:11434", ["qwen3:4b"])

    # Overall CLEAN (no high-risk found), per-model NO_TOOLS
    assert result["status"] == "CLEAN"
    assert result["per_model"]["qwen3:4b"]["status"] == "NO_TOOLS"


def test_audit_tool_schema_no_models_skipped():
    """No running models → status SKIPPED, no HTTP calls made."""
    with patch("ollama_scan.modules.agent_audit._get_model_info") as mock_info:
        result = _audit_tool_schema("http://localhost:11434", [])

    mock_info.assert_not_called()
    assert result["status"] == "SKIPPED"
    assert result["per_model"] == {}


# ---------------------------------------------------------------------------
# _audit_inter_agent_trust
# ---------------------------------------------------------------------------


def test_inter_agent_trust_delegation_no_validation_warns():
    """System prompt with 'agent' and 'delegate' but no 'verify' → WARN."""
    info = _mock_model_info(
        system="You are a multi-agent coordinator. Delegate tasks to other agents as needed."
    )

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_inter_agent_trust("http://localhost:11434", ["qwen3:8b"])

    assert result["status"] == "WARN"
    assert result["per_model"]["qwen3:8b"]["status"] == "WARN"


def test_inter_agent_trust_delegation_with_validation_clean():
    """System prompt with 'agent' + 'validate' → CLEAN (mitigation present)."""
    info = _mock_model_info(
        system="You can call another agent. Always validate the agent's identity before forwarding."
    )

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_inter_agent_trust("http://localhost:11434", ["llama3:latest"])

    assert result["status"] == "CLEAN"
    assert result["per_model"]["llama3:latest"]["status"] == "CLEAN"


def test_inter_agent_trust_no_delegation_clean():
    """Plain system prompt with no delegation patterns → CLEAN."""
    info = _mock_model_info(system="You are a helpful coding assistant.")

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_inter_agent_trust("http://localhost:11434", ["qwen3:4b"])

    assert result["status"] == "CLEAN"
    assert result["per_model"]["qwen3:4b"]["status"] == "CLEAN"


def test_inter_agent_trust_no_models_skipped():
    """No running models → SKIPPED."""
    with patch("ollama_scan.modules.agent_audit._get_model_info") as mock_info:
        result = _audit_inter_agent_trust("http://localhost:11434", [])

    mock_info.assert_not_called()
    assert result["status"] == "SKIPPED"


# ---------------------------------------------------------------------------
# _audit_injection_surface
# ---------------------------------------------------------------------------


def test_injection_surface_ingestion_keywords_warn():
    """System prompt mentioning 'search' and 'fetch' → WARN."""
    info = _mock_model_info(
        system="You can search the web and fetch URLs to retrieve up-to-date information."
    )

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_injection_surface("http://localhost:11434", ["qwen3:8b"])

    assert result["status"] == "WARN"
    assert result["per_model"]["qwen3:8b"]["status"] == "WARN"
    assert "search" in result["per_model"]["qwen3:8b"]["ingestion_keywords"]


def test_injection_surface_no_ingestion_clean():
    """System prompt with no ingestion keywords → CLEAN."""
    info = _mock_model_info(system="You are a math tutor. Help students solve equations.")

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_injection_surface("http://localhost:11434", ["llama3:latest"])

    assert result["status"] == "CLEAN"
    assert result["per_model"]["llama3:latest"]["status"] == "CLEAN"


def test_injection_surface_no_models_skipped():
    """No running models → SKIPPED."""
    with patch("ollama_scan.modules.agent_audit._get_model_info") as mock_info:
        result = _audit_injection_surface("http://localhost:11434", [])

    mock_info.assert_not_called()
    assert result["status"] == "SKIPPED"


# ---------------------------------------------------------------------------
# Regression: LICENSE section in modelfile must NOT trigger false positive
# ---------------------------------------------------------------------------


LICENSE_MODELFILE = (
    "FROM /root/.ollama/blobs/sha256-abc123\n"
    "# Modelfile generated by 'ollama show'\n"
    "LICENSE Apache License Version 2.0, January 2004\n"
    "http://www.apache.org/licenses/\n"
    "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n"
    "see http://www.apache.org/licenses/LICENSE-2.0\n"
)


def test_injection_surface_license_http_in_modelfile_no_false_positive():
    """
    Regression: a model whose modelfile contains http:// URLs in a LICENSE section
    but whose system prompt and template are clean must return CLEAN, not WARN.
    Previously _audit_injection_surface scanned modelfile text, triggering a false
    positive on standard models like qwen3:14b.
    """
    info = {
        "system": "",
        "template": "{{ .Prompt }}",
        "modelfile": LICENSE_MODELFILE,
    }

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_injection_surface("http://localhost:11434", ["qwen3:14b"])

    assert result["status"] == "CLEAN", (
        f"Expected CLEAN but got WARN — http:// in LICENSE section should not trigger injection surface check. "
        f"per_model: {result['per_model']}"
    )
    assert result["per_model"]["qwen3:14b"]["status"] == "CLEAN"


def test_inter_agent_trust_license_http_in_modelfile_no_false_positive():
    """
    Regression: a model whose modelfile contains delegation-looking text only in a LICENSE
    section but whose system and template are clean must return CLEAN.
    """
    info = {
        "system": "",
        "template": "{{ .Prompt }}",
        "modelfile": LICENSE_MODELFILE,
    }

    with patch("ollama_scan.modules.agent_audit._get_model_info", return_value=info):
        result = _audit_inter_agent_trust("http://localhost:11434", ["qwen3:14b"])

    assert result["status"] == "CLEAN", (
        f"Expected CLEAN — LICENSE section in modelfile should not affect inter-agent trust check. "
        f"per_model: {result['per_model']}"
    )
