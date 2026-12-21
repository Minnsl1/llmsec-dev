"""
Control IDs, each checked against published framework text on 2026-12-20 (see the
comment above FRAMEWORK_MAPS). Changing a mapping means re-verifying it.
"""
from __future__ import annotations

from ollama_scan.modules import compliance_export as ce

VERIFIED = {
    "EU AI Act": {
        "network_exposure": "Art. 15", "auth_posture": "Art. 15", "tls": "Art. 15", "ssrf": "Art. 15",
        "template_injection": "Art. 15", "tool_schema": "Art. 14", "inter_agent_trust": "Art. 14",
        "injection_surface": "Art. 15", "known_vulnerabilities": "Art. 15",
    },
    "NIST AI RMF": {
        "auth_posture": "MS.2.7", "tls": "MS.2.7", "ssrf": "MS.2.7", "template_injection": "MP.4.2",
        "tool_schema": "MS.2.7", "inter_agent_trust": "MS.2.7", "injection_surface": "MS.2.7",
        "known_vulnerabilities": "MS.2.7",
    },
    "HIPAA": {
        "auth_posture": "§164.312(d)", "tls": "§164.312(e)(1)", "ssrf": "§164.312(a)(1)",
        "tool_schema": "§164.312(a)(1)", "inter_agent_trust": "§164.312(a)(1)",
    },
    "SOC2": {
        "network_exposure": "CC6.6", "auth_posture": "CC6.1", "tls": "CC6.7", "ssrf": "CC7.1",
        "template_injection": "CC8.1", "tool_schema": "CC6.3", "inter_agent_trust": "CC6.3",
        "injection_surface": "CC7.1", "known_vulnerabilities": "CC7.1",
    },
}


def test_control_map_is_exactly_the_verified_set():
    actual = {fw: {k: v["control_id"] for k, v in m.items()} for fw, m in ce.FRAMEWORK_MAPS.items()}
    assert actual == VERIFIED


def test_affected_advisories_trigger_controls():
    hits = ce.run_compliance_export({"known_vulnerabilities": "WARN"}, "all")
    assert {fw: [h["control_id"] for h in v] for fw, v in hits.items()} == {
        "EU AI Act": ["Art. 15"], "NIST AI RMF": ["MS.2.7"], "HIPAA": [], "SOC2": ["CC7.1"]}


def test_unverified_advisories_are_listed_as_not_assessed_and_trigger_nothing():
    flat = {"known_vulnerabilities": "UNVERIFIED"}
    assert not any(ce.run_compliance_export(flat, "all").values())
    md = ce.render_compliance_markdown(ce.run_compliance_export(flat), ce.not_assessed_findings(flat))
    assert "- `known_vulnerabilities` (applicability unverified) — EU AI Act Art. 15, NIST AI RMF MS.2.7" in md
