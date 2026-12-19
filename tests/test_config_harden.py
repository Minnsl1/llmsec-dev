"""
Tests for ollama_scan.modules.config_harden

Covers:
- _check_binding: localhost URL → status == "ok"
- _check_binding: 0.0.0.0 URL → status == "VULNERABLE"
- _check_binding: arbitrary hostname → status == "unknown"
"""
from __future__ import annotations

import pytest

from ollama_scan.modules.config_harden import _check_binding


# ---------------------------------------------------------------------------
# _check_binding
# ---------------------------------------------------------------------------


def test_binding_localhost_safe():
    """localhost URL → binding is safe."""
    result = _check_binding("http://localhost:11434")
    assert result["status"] == "ok"


def test_binding_loopback_safe():
    """127.0.0.1 URL → binding is safe."""
    result = _check_binding("http://127.0.0.1:11434")
    assert result["status"] == "ok"


def test_binding_all_interfaces_vulnerable():
    """0.0.0.0 in URL → binding is VULNERABLE (exposed to LAN/internet)."""
    result = _check_binding("http://0.0.0.0:11434")
    assert result["status"] == "VULNERABLE"


def test_binding_remote_host_unknown():
    """Arbitrary hostname → cannot determine binding from URL alone."""
    result = _check_binding("http://my-server.local:11434")
    assert result["status"] == "unknown"
