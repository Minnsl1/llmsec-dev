"""
Tests for ollama_scan.modules.report

Covers:
- _severity: VULNERABLE auth → "CRITICAL"
- _severity: TLS WARN only → "MEDIUM"
- _severity: clean findings → "LOW"
- _render_markdown: output contains expected headers and content
"""
from __future__ import annotations

import pytest

from ollama_scan.modules.report import _render_markdown, _severity


# ---------------------------------------------------------------------------
# _severity
# ---------------------------------------------------------------------------


def test_severity_critical_on_vulnerable_auth():
    """VULNERABLE auth posture → overall severity is CRITICAL."""
    findings = {
        "infra_scan": {
            "auth": {"status": "VULNERABLE"},
            "tls": {"status": "ok"},
        }
    }
    assert _severity(findings) == "CRITICAL"


def test_severity_medium_on_tls_warn():
    """Only TLS WARN (no VULNERABLE auth) → severity is MEDIUM."""
    findings = {
        "infra_scan": {
            "auth": {"status": "ok"},
            "tls": {"status": "WARN"},
        }
    }
    assert _severity(findings) == "MEDIUM"


def test_severity_low_on_clean():
    """No vulnerabilities found → severity is LOW."""
    findings = {
        "infra_scan": {
            "auth": {"status": "ok"},
            "tls": {"status": "ok"},
        }
    }
    assert _severity(findings) == "LOW"


# ---------------------------------------------------------------------------
# _render_markdown
# ---------------------------------------------------------------------------


def test_render_markdown_contains_headers():
    """Markdown report must contain the report title and OWASP section."""
    findings = {"infra_scan": {"auth": {"status": "ok"}, "tls": {"status": "ok"}}}
    md = _render_markdown(findings)
    assert "ollama-scan Security Report" in md
    assert "OWASP LLM Top 10" in md


def test_render_markdown_contains_severity():
    """Markdown report must contain 'Overall Severity' label."""
    findings = {}
    md = _render_markdown(findings)
    assert "Overall Severity" in md
