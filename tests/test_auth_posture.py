"""
Tests for the auth-posture / protected-target behaviour:
challenge detection, scope classification, credential verification,
NOT_ASSESSED propagation, and credential hygiene.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from ollama_scan.modules import agent_audit, infra_scan, model_verify, report, ssrf_probe
from ollama_scan.modules.infra_scan import _check_auth, _check_tls, _check_version


def _resp(status, headers=None, json_body=None, text=""):
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {}
    r.text = text
    r.json.return_value = json_body if json_body is not None else {}
    return r


BEARER = {"Authorization": "Bearer s3cret-token"}


# ---------------------------------------------------------------------------
# P0.1 — 401/403 is "challenged"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("code", [401, 403])
def test_version_challenged(code):
    r = _resp(code, {"WWW-Authenticate": 'Bearer realm="x"', "Server": "Caddy"})
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=r):
        out = _check_version("http://localhost:11434")
    assert out["status"] == "challenged"
    assert out["version"] is None
    assert out["status_code"] == code
    assert out["www_authenticate"] == "Bearer"
    assert out["server"] == "Caddy"


@pytest.mark.parametrize("code", [401, 403])
def test_auth_challenged_is_ok_with_evidence(code):
    r = _resp(code, {"WWW-Authenticate": "Bearer", "Server": "Caddy"})
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=r):
        out = _check_auth("http://localhost:11434", scope="beyond_loopback")
    assert out["status"] == "ok"
    assert out["challenge"] is True
    assert out["status_code"] == code
    assert out["www_authenticate"] == "Bearer"
    assert "deployment-wide effectiveness not established" in out["detail"]


def test_challenged_target_is_not_unreachable():
    from ollama_scan.cli import _target_unreachable

    r = _resp(401)
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=r), \
         patch("ollama_scan.modules.infra_scan._check_port_exposure", return_value=[]), \
         patch("ollama_scan.modules.target.classify_scope",
               return_value={"scope": "beyond_loopback", "evidence": "x"}):
        out = infra_scan.run("http://localhost:11434")
    assert not _target_unreachable(out)
    assert out["version"]["status"] == "challenged"
    assert out["auth"]["status"] == "ok"


def test_unexpected_status_is_unknown_with_code():
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=_resp(500)):
        out = _check_auth("http://localhost:11434", scope="loopback_only")
    assert out["status"] == "unknown" and out["status_code"] == 500


# ---------------------------------------------------------------------------
# P0.2 — unreachable carries failure kind
# ---------------------------------------------------------------------------


def test_unreachable_records_failure_kind():
    exc = requests.ConnectionError(ConnectionRefusedError(111, "refused"))
    with patch("ollama_scan.modules.infra_scan.requests.get", side_effect=exc):
        v = _check_version("http://localhost:11434")
        a = _check_auth("http://localhost:11434")
    assert v["status"] == a["status"] == "unreachable"
    assert v["failure"] == a["failure"] == "refused"
    assert "localhost:11434" in a["detail"]


def test_read_timeout_is_unreachable_timeout():
    with patch("ollama_scan.modules.infra_scan.requests.get", side_effect=requests.exceptions.ReadTimeout("t")):
        v = _check_version("http://localhost:11434")
    assert v["status"] == "unreachable" and v["failure"] == "timeout"


def test_cli_unreachable_message_names_target_and_kind():
    from ollama_scan.cli import _unreachable_message

    infra = {"version": {"failure": "dns"}, "auth": {}}
    msg = _unreachable_message("http://nope.invalid:11434", infra)
    assert "nope.invalid:11434" in msg and "resolve" in msg and "Nothing scanned" in msg
    assert "refused" in _unreachable_message("http://localhost:1", kind="refused")


# ---------------------------------------------------------------------------
# P1.5/6 — classification by scope
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scope,status", [
    ("beyond_loopback", "VULNERABLE"),
    ("loopback_only", "INFO"),
    ("unknown", "WARN"),
    (None, "WARN"),
])
def test_open_endpoint_classified_by_scope(scope, status):
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=_resp(200, json_body={"models": []})):
        out = _check_auth("http://localhost:11435", scope=scope)
    assert out["status"] == status


def test_open_loopback_only_has_finding_key_and_bypass_note():
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=_resp(200, json_body={"models": []})):
        out = _check_auth("http://localhost:11435", scope="loopback_only")
    assert out["finding"] == "unauthenticated_loopback_only"
    assert "bypass" in out["detail"]


def test_loopback_only_open_has_no_severity():
    findings = {"infra_scan": {"auth": {"status": "INFO", "scope": "loopback_only"}, "tls": {"status": "INFO"}}}
    assert report._severity(findings) == "INFO"


def test_vulnerable_with_loopback_scope_is_not_critical():
    findings = {"infra_scan": {"auth": {"status": "VULNERABLE", "scope": "loopback_only"}}}
    assert report._severity(findings) == "LOW"  # shown as Issues Found, so never INFO


def test_vulnerable_beyond_loopback_is_critical_with_reason():
    findings = {"infra_scan": {"auth": {"status": "VULNERABLE", "scope": "beyond_loopback"}}}
    sev, reasons = report._severity_with_reasons(findings)
    assert sev == "CRITICAL"
    assert reasons and reasons[0].startswith("CRITICAL")


def test_warn_unknown_scope_is_medium():
    findings = {"infra_scan": {"auth": {"status": "WARN", "scope": "unknown", "detail": "scope unknown"}}}
    assert report._severity(findings) == "MEDIUM"


def test_binding_exposure_is_a_real_severity_input():
    # exposed beyond loopback and auth not verified -> not INFO any more
    findings = {
        "infra_scan": {"auth": {"status": "unknown", "scope": "beyond_loopback"}},
        "config_harden": {"binding": {"status": "VULNERABLE", "scope": "beyond_loopback"}},
    }
    assert report._severity(findings) == "HIGH"


def test_exposed_but_challenged_is_only_the_issue_floor():
    findings = {
        "infra_scan": {"auth": {"status": "ok", "challenge": True, "scope": "beyond_loopback"}},
        "config_harden": {"binding": {"status": "VULNERABLE", "scope": "beyond_loopback"}},
    }
    # no HIGH for a verified gate, but config_harden shows Issues Found, so LOW not INFO
    assert report._severity_with_reasons(findings) == ("LOW", ["LOW: config_harden reported issues (binding)"])


def test_binding_vulnerable_with_no_infra_result_is_critical():
    findings = {"config_harden": {"binding": {"status": "VULNERABLE", "scope": "beyond_loopback"}}}
    assert report._severity(findings) == "CRITICAL"


# ---------------------------------------------------------------------------
# P1.7 — TLS conditional on scope
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", ["http://localhost:11434", "http://127.0.0.1:11435", "http://[::1]:11434"])
def test_tls_info_for_loopback_http(host):
    assert _check_tls(host)["status"] == "INFO"


def test_tls_warn_for_non_loopback_http():
    assert _check_tls("http://10.0.0.5:11434")["status"] == "WARN"


def test_tls_info_does_not_raise_severity():
    findings = {"infra_scan": {"tls": {"status": "INFO"}}}
    assert report._severity(findings) == "INFO"


# ---------------------------------------------------------------------------
# P0.3 — NOT_ASSESSED
# ---------------------------------------------------------------------------


def test_model_verify_not_assessed_when_challenged():
    with patch("ollama_scan.modules.model_verify.requests.get", return_value=_resp(401)):
        out = model_verify.run("http://localhost:11434")
    assert out["status"] == "NOT_ASSESSED"
    assert out["models"] == [] and out["findings"] == []


def test_agent_audit_not_assessed_when_challenged():
    with patch("ollama_scan.modules.agent_audit.requests.get", return_value=_resp(403)):
        out = agent_audit.run("http://localhost:11434")
    assert out["status"] == "NOT_ASSESSED"
    for key in ("tool_audit", "inter_agent_trust", "injection_surface"):
        assert out[key]["status"] == "NOT_ASSESSED"


def test_ssrf_not_assessed_when_challenged():
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=_resp(401)):
        out = ssrf_probe.run("http://localhost:11434")
    assert out["status"] == "NOT_ASSESSED"
    assert all(p["result"] == "NOT_ASSESSED" for p in out["probes"])


def test_ssrf_not_assessed_is_never_pass_in_compliance():
    flat = report._extract_compliance_findings({
        "ssrf_probe": {"probes": [{"result": "NOT_ASSESSED"}, {"result": "NOT_ASSESSED"}]},
    })
    assert flat["ssrf"] == "NOT_ASSESSED"


def test_ssrf_pass_requires_every_probe_ok():
    ok = {"result": "ok"}
    assert report._extract_compliance_findings({"ssrf_probe": {"probes": [ok, ok]}})["ssrf"] == "PASS"
    assert report._extract_compliance_findings({"ssrf_probe": {"probes": [ok, {"result": "unknown"}]}})["ssrf"] == "NOT_ASSESSED"
    assert report._extract_compliance_findings({"ssrf_probe": {"probes": [ok, {"result": "WARN"}]}})["ssrf"] == "WARN"


def test_template_injection_not_pass_when_nothing_inspected():
    flat = report._extract_compliance_findings({"model_verify": {"models": [], "findings": []}})
    assert flat["template_injection"] == "NOT_ASSESSED"
    flat = report._extract_compliance_findings({"model_verify": {"status": "NOT_ASSESSED", "models": [], "findings": []}})
    assert flat["template_injection"] == "NOT_ASSESSED"
    flat = report._extract_compliance_findings({"model_verify": {"models": ["m"], "findings": []}})
    assert flat["template_injection"] == "PASS"


def test_summary_shows_not_assessed_not_ok():
    findings = {"ssrf_probe": {"status": "NOT_ASSESSED", "probes": [{"result": "NOT_ASSESSED"}]}}
    md = report._render_markdown(findings)
    assert "| ssrf_probe | ➖ Not assessed |" in md
    assert "✅ OK" not in md
    assert "Not assessed" in report._render_html(findings)


def test_compliance_markdown_and_json_list_not_assessed():
    from ollama_scan.modules.compliance_export import (
        not_assessed_findings, render_compliance_json, render_compliance_markdown, run_compliance_export,
    )

    flat = {"ssrf": "NOT_ASSESSED", "tls": "ok"}
    result = run_compliance_export(flat, "general")
    na = not_assessed_findings(flat, "general")
    assert na[0]["finding"] == "ssrf" and na[0]["controls"]
    md = render_compliance_markdown(result, na)
    assert "### Not assessed" in md and "`ssrf`" in md
    assert "does **not** indicate compliance" in md
    assert "No triggered controls among the findings that were assessed" in md
    assert render_compliance_json(result, na)["not_assessed"] == na
    assert "not_assessed" not in render_compliance_json(result)


# ---------------------------------------------------------------------------
# P2 — credentials, verification, hygiene
# ---------------------------------------------------------------------------


def test_auth_enforced_verified_with_token():
    def fake_get(url, **kw):
        auth = kw.get("headers", {}).get("Authorization")
        return _resp(200) if auth == BEARER["Authorization"] else _resp(401)

    with patch("ollama_scan.modules.infra_scan.requests.get", side_effect=fake_get):
        out = _check_auth("http://localhost:11434", BEARER, "beyond_loopback")
    assert out["status"] == "ok"
    assert out["auth_enforced_verified"] is True
    assert out["negative_control"] == "passed"
    assert "s3cret-token" not in repr(out)


def test_anonymous_probe_is_sent_without_credentials():
    seen = []

    def fake_get(url, **kw):
        seen.append(kw.get("headers"))
        return _resp(401)

    with patch("ollama_scan.modules.infra_scan.requests.get", side_effect=fake_get):
        _check_auth("http://localhost:11434", BEARER, "loopback_only")
    assert seen[0] is None  # first request is anonymous


def test_rejected_token_is_reported_not_verified():
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=_resp(401)):
        out = _check_auth("http://localhost:11434", BEARER, "beyond_loopback")
    assert out["status"] == "ok"
    assert out["auth_enforced_verified"] is False
    assert out["credential_rejected"] is True


def test_bogus_token_accepted_fails_negative_control():
    def fake_get(url, **kw):
        h = kw.get("headers")
        return _resp(200) if h else _resp(401)  # proxy accepts anything with a header

    with patch("ollama_scan.modules.infra_scan.requests.get", side_effect=fake_get):
        out = _check_auth("http://localhost:11434", BEARER, "beyond_loopback")
    assert out["negative_control"] == "failed"
    assert out["status"] == "WARN"
    # WARN is MEDIUM on its own; exposed beyond loopback without verified auth lifts it to HIGH.
    assert report._severity({"infra_scan": {"auth": out}}) == "HIGH"
    out["scope"] = "loopback_only"
    assert report._severity({"infra_scan": {"auth": out}}) == "MEDIUM"


def test_credentials_not_sent_to_osv():
    with patch("ollama_scan.modules.infra_scan.requests.post", return_value=_resp(200, json_body={"vulns": []})) as post:
        infra_scan._lookup_cve("0.5.0")
    assert "headers" not in post.call_args.kwargs


def test_credentials_sent_to_target_requests_in_every_module():
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=_resp(200, json_body={"version": "1"})) as g:
        _check_version("http://h:1", BEARER)
    assert g.call_args.kwargs["headers"] == BEARER and g.call_args.kwargs["allow_redirects"] is False

    with patch("ollama_scan.modules.model_verify.requests.get", return_value=_resp(200, json_body={"models": []})) as g:
        model_verify._fetch_models("http://h:1", BEARER)
    assert g.call_args.kwargs["headers"] == BEARER

    with patch("ollama_scan.modules.model_verify.requests.post", return_value=_resp(200, json_body={"template": "t"})) as p:
        model_verify._get_model_info("http://h:1", "m", BEARER)
    assert p.call_args.kwargs["headers"] == BEARER

    with patch("ollama_scan.modules.agent_audit.requests.get", return_value=_resp(200, json_body={"models": []})) as g:
        agent_audit._fetch_running_models("http://h:1", BEARER)
    assert g.call_args.kwargs["headers"] == BEARER

    with patch("ollama_scan.modules.agent_audit.requests.post", return_value=_resp(200, json_body={"template": "t"})) as p:
        agent_audit._get_model_info("http://h:1", "m", BEARER)
    assert p.call_args.kwargs["headers"] == BEARER

    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=_resp(400)) as p:
        ssrf_probe._probe_pull_endpoint("http://h:1", "http://127.0.0.1:1/x", BEARER)
    assert p.call_args.kwargs["headers"] == BEARER and p.call_args.kwargs["allow_redirects"] is False


def test_anonymous_requests_carry_no_headers_kwarg():
    """Without a credential no headers are attached, and redirects are still not followed."""
    with patch("ollama_scan.modules.model_verify.requests.get", return_value=_resp(200, json_body={"models": []})) as g:
        model_verify._fetch_models("http://h:1")
    assert "headers" not in g.call_args.kwargs and g.call_args.kwargs["allow_redirects"] is False


def test_no_global_session_headers_leak():
    """A credentialed call must not mutate process-global requests state."""
    before = dict(requests.Session().headers)
    with patch("ollama_scan.modules.infra_scan.requests.get", return_value=_resp(200)):
        _check_auth("http://localhost:11434", BEARER, "loopback_only")
    assert dict(requests.Session().headers) == before


# ---------------------------------------------------------------------------
# P3 — network_exposure compliance key, HIPAA MFA caveat
# ---------------------------------------------------------------------------


def test_network_exposure_flagged_when_exposed_without_verified_auth():
    flat = report._extract_compliance_findings({
        "infra_scan": {"auth": {"status": "VULNERABLE", "scope": "beyond_loopback"}},
    })
    assert flat["network_exposure"] == "WARN"


def test_network_exposure_not_flagged_when_protected_or_loopback():
    protected = report._extract_compliance_findings({
        "infra_scan": {"auth": {"status": "ok", "scope": "beyond_loopback"}},
        "config_harden": {"binding": {"status": "VULNERABLE", "scope": "beyond_loopback"}},
    })
    assert "network_exposure" not in protected
    loopback = report._extract_compliance_findings({
        "infra_scan": {"auth": {"status": "INFO", "scope": "loopback_only"}},
    })
    assert "network_exposure" not in loopback


def test_network_exposure_maps_to_eu_and_soc2_only():
    from ollama_scan.modules.compliance_export import FRAMEWORK_MAPS, run_compliance_export

    assert FRAMEWORK_MAPS["EU AI Act"]["network_exposure"]["control_id"] == "Art. 15"
    assert FRAMEWORK_MAPS["SOC2"]["network_exposure"]["control_id"] == "CC6.6"
    hits = run_compliance_export({"network_exposure": "WARN"}, "all")
    assert [f for f, h in hits.items() if h] == ["EU AI Act", "SOC2"]


def test_hipaa_auth_remediation_caveats_static_token_vs_mfa():
    from ollama_scan.modules.compliance_export import FRAMEWORK_MAPS

    assert "single-factor" in FRAMEWORK_MAPS["HIPAA"]["auth_posture"]["remediation"]
