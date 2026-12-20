"""
Tests for ollama_scan.modules.compliance_export

Covers:
- Profile "general" includes exactly EU AI Act + NIST AI RMF
- Profile "healthcare" includes EU AI Act + NIST AI RMF + HIPAA
- Profile "enterprise" includes EU AI Act + NIST AI RMF + SOC2
- Profile "all" includes all 4 frameworks
- Unknown profile raises ValueError
- VULNERABLE auth_posture hits correct control_id in EU AI Act
- VULNERABLE auth_posture hits correct control_id in NIST AI RMF
- VULNERABLE auth_posture hits correct control_id in HIPAA (all profile)
- VULNERABLE auth_posture hits correct control_id in SOC2 (all profile)
- CLEAN (non-triggered) finding produces no compliance hits
- PASS status produces no compliance hits
- SKIPPED status produces no compliance hits
- Mixed findings: only VULNERABLE/WARN keys appear in results
- render_compliance_markdown produces non-empty string for triggered findings
- render_compliance_markdown returns empty string for empty result
- render_compliance_json returns correct structure keys
- render_compliance_json total_hits counts correctly
- render_compliance_markdown contains the framework name as heading
- render_compliance_markdown contains control IDs
- run_compliance_export returns all 4 frameworks for "all" profile
"""
from __future__ import annotations

import pytest

from ollama_scan.modules.compliance_export import (
    FRAMEWORK_MAPS,
    PROFILES,
    TRIGGER_STATUSES,
    run_compliance_export,
    render_compliance_markdown,
    render_compliance_json,
)


# ---------------------------------------------------------------------------
# Profile composition tests
# ---------------------------------------------------------------------------


def test_profile_general_frameworks():
    """Profile 'general' should include exactly EU AI Act and NIST AI RMF."""
    result = run_compliance_export({}, profile="general")
    assert set(result.keys()) == {"EU AI Act", "NIST AI RMF"}


def test_profile_healthcare_frameworks():
    """Profile 'healthcare' should include EU AI Act, NIST AI RMF, and HIPAA."""
    result = run_compliance_export({}, profile="healthcare")
    assert set(result.keys()) == {"EU AI Act", "NIST AI RMF", "HIPAA"}


def test_profile_enterprise_frameworks():
    """Profile 'enterprise' should include EU AI Act, NIST AI RMF, and SOC2."""
    result = run_compliance_export({}, profile="enterprise")
    assert set(result.keys()) == {"EU AI Act", "NIST AI RMF", "SOC2"}


def test_profile_all_frameworks():
    """Profile 'all' should include all 4 frameworks."""
    result = run_compliance_export({}, profile="all")
    assert set(result.keys()) == {"EU AI Act", "NIST AI RMF", "HIPAA", "SOC2"}


def test_profile_case_insensitive():
    """Profile matching should be case-insensitive."""
    result_lower = run_compliance_export({}, profile="general")
    result_upper = run_compliance_export({}, profile="GENERAL")
    result_mixed = run_compliance_export({}, profile="General")
    assert set(result_lower.keys()) == set(result_upper.keys()) == set(result_mixed.keys())


def test_unknown_profile_raises():
    """An unknown profile name should raise ValueError."""
    with pytest.raises(ValueError, match="Unknown profile"):
        run_compliance_export({}, profile="pci_dss")


# ---------------------------------------------------------------------------
# Mapping correctness: auth_posture VULNERABLE across all 4 frameworks
# ---------------------------------------------------------------------------


def test_vulnerable_auth_posture_eu_ai_act():
    """VULNERABLE auth_posture → EU AI Act hit with Art. 15."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="general")
    eu_hits = result["EU AI Act"]
    assert any(h["control_id"] == "Art. 15" and h["finding"] == "auth_posture" for h in eu_hits)


def test_vulnerable_auth_posture_nist():
    """VULNERABLE auth_posture → NIST AI RMF hit with GV.1.1."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="general")
    nist_hits = result["NIST AI RMF"]
    assert any(h["control_id"] == "GV.1.1" and h["finding"] == "auth_posture" for h in nist_hits)


def test_vulnerable_auth_posture_hipaa():
    """VULNERABLE auth_posture → HIPAA hit with §164.312(d)."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="healthcare")
    hipaa_hits = result["HIPAA"]
    assert any(h["control_id"] == "§164.312(d)" and h["finding"] == "auth_posture" for h in hipaa_hits)


def test_vulnerable_auth_posture_soc2():
    """VULNERABLE auth_posture → SOC2 hit with CC6.1."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="enterprise")
    soc2_hits = result["SOC2"]
    assert any(h["control_id"] == "CC6.1" and h["finding"] == "auth_posture" for h in soc2_hits)


def test_hit_dict_contains_required_keys():
    """Every hit in the result must contain finding, status, control_id, description, remediation."""
    result = run_compliance_export({"auth_posture": "VULNERABLE", "tls": "WARN"}, profile="all")
    for framework_hits in result.values():
        for hit in framework_hits:
            assert "finding" in hit
            assert "status" in hit
            assert "control_id" in hit
            assert "description" in hit
            assert "remediation" in hit


# ---------------------------------------------------------------------------
# Clean/non-triggered findings produce no hits
# ---------------------------------------------------------------------------


def test_clean_status_no_hits():
    """A 'CLEAN' status should not trigger any compliance control."""
    result = run_compliance_export({"auth_posture": "CLEAN"}, profile="all")
    for hits in result.values():
        auth_hits = [h for h in hits if h["finding"] == "auth_posture"]
        assert auth_hits == [], f"Expected no hits for CLEAN, got {auth_hits}"


def test_pass_status_no_hits():
    """A 'PASS' status should not trigger any compliance control."""
    result = run_compliance_export({"tls": "PASS", "ssrf": "PASS"}, profile="all")
    for hits in result.values():
        assert hits == []


def test_skipped_status_no_hits():
    """A 'SKIPPED' status should not trigger any compliance control."""
    result = run_compliance_export({"tool_schema": "SKIPPED"}, profile="all")
    for hits in result.values():
        assert hits == []


def test_mixed_findings_only_triggered_appear():
    """Only VULNERABLE/WARN keys appear in results; PASS/CLEAN ones do not."""
    findings = {
        "auth_posture": "VULNERABLE",
        "tls": "PASS",
        "ssrf": "WARN",
        "tool_schema": "CLEAN",
    }
    result = run_compliance_export(findings, profile="all")
    for hits in result.values():
        finding_names = [h["finding"] for h in hits]
        assert "tls" not in finding_names, "PASS tls should not appear"
        assert "tool_schema" not in finding_names, "CLEAN tool_schema should not appear"
        # auth_posture and ssrf may appear
        for name in finding_names:
            assert name in {"auth_posture", "ssrf"}


# ---------------------------------------------------------------------------
# render_compliance_markdown
# ---------------------------------------------------------------------------


def test_render_markdown_nonempty_for_triggered_findings():
    """render_compliance_markdown should return a non-empty string when there are hits."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="general")
    md = render_compliance_markdown(result)
    assert isinstance(md, str)
    assert len(md) > 0


def test_render_markdown_empty_for_empty_result():
    """render_compliance_markdown should return empty string for empty result dict."""
    md = render_compliance_markdown({})
    assert md == ""


def test_render_markdown_contains_framework_heading():
    """Markdown output must contain the framework name as a heading."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="general")
    md = render_compliance_markdown(result)
    assert "EU AI Act" in md
    assert "NIST AI RMF" in md


def test_render_markdown_contains_control_id():
    """Markdown output must include the control ID for a triggered finding."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="general")
    md = render_compliance_markdown(result)
    assert "Art. 15" in md
    assert "GV.1.1" in md


def test_render_markdown_contains_compliance_section_header():
    """Markdown output must start with the compliance section header."""
    result = run_compliance_export({"tls": "WARN"}, profile="general")
    md = render_compliance_markdown(result)
    assert "Compliance Framework Mapping" in md


# ---------------------------------------------------------------------------
# render_compliance_json
# ---------------------------------------------------------------------------


def test_render_json_structure_keys():
    """render_compliance_json must return dict with compliance_mapping, framework_count, total_hits."""
    result = run_compliance_export({"auth_posture": "VULNERABLE"}, profile="general")
    json_out = render_compliance_json(result)
    assert "compliance_mapping" in json_out
    assert "framework_count" in json_out
    assert "total_hits" in json_out


def test_render_json_framework_count():
    """framework_count must equal number of frameworks in the profile."""
    result = run_compliance_export({}, profile="all")
    json_out = render_compliance_json(result)
    assert json_out["framework_count"] == 4


def test_render_json_total_hits_counts_correctly():
    """total_hits must equal the sum of all hits across all frameworks."""
    findings = {"auth_posture": "VULNERABLE", "tls": "WARN"}
    result = run_compliance_export(findings, profile="all")
    json_out = render_compliance_json(result)
    expected_total = sum(len(hits) for hits in result.values())
    assert json_out["total_hits"] == expected_total


def test_render_json_zero_hits_on_clean():
    """total_hits must be 0 when no findings are triggered."""
    result = run_compliance_export({"auth_posture": "PASS", "tls": "PASS"}, profile="all")
    json_out = render_compliance_json(result)
    assert json_out["total_hits"] == 0


# ---------------------------------------------------------------------------
# FRAMEWORK_MAPS and PROFILES sanity checks
# ---------------------------------------------------------------------------


def test_all_profile_frameworks_exist_in_framework_maps():
    """Every framework referenced in any profile must exist in FRAMEWORK_MAPS."""
    for profile_name, frameworks in PROFILES.items():
        for fw in frameworks:
            assert fw in FRAMEWORK_MAPS, f"Framework '{fw}' in profile '{profile_name}' missing from FRAMEWORK_MAPS"


def test_trigger_statuses_contain_vulnerable_and_warn():
    """TRIGGER_STATUSES must include VULNERABLE and WARN."""
    assert "VULNERABLE" in TRIGGER_STATUSES
    assert "WARN" in TRIGGER_STATUSES
