"""
Tests for ollama_scan.modules.report

Covers:
- _severity: VULNERABLE auth → "CRITICAL"
- _severity: TLS WARN only → "MEDIUM"
- _severity: clean findings → "INFO"
- _render_markdown: output contains expected headers and content
"""
from __future__ import annotations

import pytest

from ollama_scan.modules.report import _render_markdown, _severity, _module_has_issues


# ---------------------------------------------------------------------------
# _severity
# ---------------------------------------------------------------------------


def test_severity_critical_on_vulnerable_auth():
    """VULNERABLE auth posture beyond loopback → overall severity is CRITICAL."""
    findings = {
        "infra_scan": {
            "auth": {"status": "VULNERABLE", "scope": "beyond_loopback"},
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


def test_severity_info_on_clean():
    """No vulnerabilities found → severity is INFO."""
    findings = {
        "infra_scan": {
            "auth": {"status": "ok"},
            "tls": {"status": "ok"},
        }
    }
    assert _severity(findings) == "INFO"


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


# ---------------------------------------------------------------------------
# _module_has_issues
# ---------------------------------------------------------------------------


def test_module_has_issues_clean_status():
    """A module with all-clean statuses must NOT be flagged as having issues."""
    data = {"auth": {"status": "VERIFIED"}, "tls": {"status": "OK"}}
    assert _module_has_issues(data) is False


def test_module_has_issues_vulnerable_status():
    """A module with a VULNERABLE status must be flagged."""
    data = {"auth": {"status": "VULNERABLE"}}
    assert _module_has_issues(data) is True


def test_module_has_issues_warn_status():
    """A module with a WARN status must be flagged."""
    data = {"tls": {"status": "WARN"}}
    assert _module_has_issues(data) is True


def test_module_has_issues_nested_list():
    """VULNERABLE result inside a list of probe dicts must be detected."""
    data = {"probes": [
        {"result": "ok", "detail": "fine"},
        {"result": "VULNERABLE", "detail": "bad"},
    ]}
    assert _module_has_issues(data) is True


def test_module_has_issues_all_clean_list():
    """All-clean probe list must NOT be flagged."""
    data = {"probes": [
        {"result": "ok", "detail": "fine"},
        {"result": "SKIPPED", "detail": "n/a"},
    ]}
    assert _module_has_issues(data) is False


def test_module_has_issues_empty_dict():
    """Empty dict has no issues."""
    assert _module_has_issues({}) is False


# ---------------------------------------------------------------------------
# Summary table in _render_markdown
# ---------------------------------------------------------------------------


def test_render_markdown_ok_for_clean_module():
    """A module with clean results must show ✅ OK in the summary, not ⚠ Issues Found."""
    findings = {
        "infra_scan": {"auth": {"status": "ok"}, "tls": {"status": "ok"}},
    }
    md = _render_markdown(findings)
    assert "✅ OK" in md
    assert "⚠ Issues Found" not in md


def test_render_markdown_issues_found_for_vulnerable_module():
    """A module with VULNERABLE status must show ⚠ Issues Found in the summary."""
    findings = {
        "infra_scan": {"auth": {"status": "VULNERABLE"}, "tls": {"status": "ok"}},
    }
    md = _render_markdown(findings)
    assert "⚠ Issues Found" in md


def test_render_markdown_mixed_modules():
    """Modules with and without issues must be reported independently."""
    findings = {
        "infra_scan": {"auth": {"status": "ok"}, "tls": {"status": "ok"}},
        "ssrf_probe": {"probes": [{"result": "VULNERABLE", "detail": "hit"}]},
    }
    md = _render_markdown(findings)
    assert "✅ OK" in md          # infra_scan is clean
    assert "⚠ Issues Found" in md  # ssrf_probe is not
