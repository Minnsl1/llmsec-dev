"""
v1.2.0 audit fixes (brief #4): unusable version strings are never CLEAN, every
module with issues feeds overall severity, and only real OWASP 2026 IDs ship.
"""
from __future__ import annotations

import copy
import json
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from ollama_scan.cli import app
from ollama_scan.modules import advisories, infra_scan, report, target

runner = CliRunner()


def _run_infra(version):
    post = MagicMock(return_value=MagicMock(status_code=200, **{"json.return_value": {"vulns": []}}))
    with patch.object(infra_scan, "_check_version", return_value={"status": "ok", "version": version}), \
         patch.object(infra_scan, "_check_auth",
                      return_value={"status": "ok", "detail": "d", "scope": "loopback_only"}), \
         patch.object(infra_scan, "_check_port_exposure", return_value=[]), \
         patch.object(infra_scan, "_check_hostname_consistency", return_value=None), \
         patch.object(target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "e"}), \
         patch.object(infra_scan.requests, "post", post):
        return infra_scan.run("http://127.0.0.1:11434"), post


# --- Blocker 1: unusable version strings ------------------------------------

@pytest.mark.parametrize("version", [
    "unknown", "", "dev", "garbage", "0.30", "0.30.x", "1.2.3junk", "0.30.5\n", "[/red]",
])
def test_unparseable_version_is_not_assessed_without_calling_osv(version, capsys):
    out, post = _run_infra(version)
    post.assert_not_called()
    assert out["cve_check"]["status"] == "NOT_ASSESSED"
    assert out["cve_check"]["detail"] == f"version string not parseable: {version!r}"
    assert out["cves"] == []
    assert "CLEAN" not in capsys.readouterr().out.split("CVEs")[1].split("Port Exposure")[0]
    assert report._module_label(out, "infra_scan") == "◐ Partially assessed"


@pytest.mark.parametrize("version", ["0.0.0", "v0.0.0-rc1"])
def test_placeholder_version_is_not_assessed(version):
    out, post = _run_infra(version)
    post.assert_not_called()
    assert out["cve_check"]["status"] == "NOT_ASSESSED"


@pytest.mark.parametrize("version", ["0.30.5", "v0.30.5", "0.30.5-rc1", "0.30.5+build.2"])
def test_real_version_is_looked_up(version):
    out, post = _run_infra(version)
    post.assert_called_once()
    assert "cve_check" not in out


def test_lookup_itself_refuses_garbage():
    with patch.object(advisories.requests, "post") as post, pytest.raises(advisories.CveLookupError):
        advisories.lookup("garbage")
    post.assert_not_called()


# --- Blocker 2: every module with issues feeds severity ----------------------

CLEAN = {
    "infra_scan": {"version": {"status": "ok", "version": "0.30.5"},
                   "auth": {"status": "ok", "scope": "loopback_only"}, "tls": {"status": "INFO"},
                   "cves": [], "port_exposure": [], "scope": {"scope": "loopback_only"}},
    "model_verify": {"models": ["m"], "findings": [], "sha256_results": []},
    "ssrf_probe": {"probes": [{"result": "ok"}]},
    "agent_audit": {"running_models": ["m"], "tool_audit": {"status": "CLEAN"},
                    "inter_agent_trust": {"status": "CLEAN"}, "injection_surface": {"status": "CLEAN"}},
    "config_harden": {"binding": {"status": "ok"}},
}


def _with(path, value):
    findings = copy.deepcopy(CLEAN)
    node = findings
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return findings


@pytest.mark.parametrize("path,value,module,level", [
    (("agent_audit", "tool_audit"), {"status": "WARN"}, "agent_audit", "LOW"),
    (("agent_audit", "inter_agent_trust"), {"status": "WARN"}, "agent_audit", "LOW"),
    (("agent_audit", "injection_surface"), {"status": "WARN"}, "agent_audit", "LOW"),
    (("ssrf_probe", "probes"), [{"result": "WARN"}], "ssrf_probe", "LOW"),
    (("ssrf_probe", "probes"), [{"result": "error"}], "ssrf_probe", "MEDIUM"),
    (("infra_scan", "version"), {"status": "error"}, "infra_scan", "MEDIUM"),
    (("config_harden", "binding"), {"status": "WARN"}, "config_harden", "LOW"),
])
def test_module_with_issues_is_never_info_and_is_named(path, value, module, level):
    findings = _with(path, value)
    assert report._module_has_issues(findings[module])
    sev, drivers = report._severity_with_reasons(findings)
    assert sev == level
    assert any(d.startswith(f"{level}: {module}") for d in drivers), drivers


def test_floor_driver_is_listed_beside_a_stronger_one():
    findings = _with(("agent_audit", "tool_audit"), {"status": "WARN"})
    findings["infra_scan"]["tls"] = {"status": "WARN"}
    sev, drivers = report._severity_with_reasons(findings)
    assert sev == "MEDIUM"
    assert any("agent_audit" in d for d in drivers)
    assert not any(d.startswith("LOW: infra_scan") for d in drivers)  # already explained by TLS


def test_clean_scan_is_still_info():
    assert report._severity_with_reasons(CLEAN) == ("INFO", [])


@pytest.mark.parametrize("fail_on,code", [("low", 1), ("medium", 0)])
def test_fail_on_low_trips_on_agent_audit_warn(fail_on, code):
    findings = _with(("agent_audit", "tool_audit"), {"status": "WARN"})
    mods = "ollama_scan.cli"
    with patch(f"{mods}._probe_reachable", return_value=(True, "")), \
         patch(f"{mods}.infra_scan.run", return_value=findings["infra_scan"]), \
         patch(f"{mods}.model_verify.run", return_value=findings["model_verify"]), \
         patch(f"{mods}.ssrf_probe.run", return_value=findings["ssrf_probe"]), \
         patch(f"{mods}.agent_audit.run", return_value=findings["agent_audit"]), \
         patch(f"{mods}.config_harden.run", return_value=findings["config_harden"]):
        result = runner.invoke(app, ["scan", "--fail-on", fail_on])
    assert result.exit_code == code, result.output
    assert "Overall Severity: LOW" in result.output


# --- Blocker 3: OWASP LLM Top 10 2026 ----------------------------------------

def test_owasp_ids_and_titles_match_the_published_2026_list():
    pairs = {k: (v["id"], v["name"]) for k, v in report.OWASP_MAP.items()}
    assert pairs == {
        "auth": (None, "Unauthenticated API"),
        "tls": ("LLM02", "Sensitive Information Disclosure"),
        "ssrf": (None, "SSRF via /api/pull"),
        "model": ("LLM04", "Supply Chain"),
        "agent": ("LLM03", "Excessive Agency"),
    }


def test_unmapped_findings_are_shown_without_an_id(tmp_path, capsys):
    findings = _with(("infra_scan", "auth"), {"status": "VULNERABLE", "scope": "beyond_loopback"})
    report.render(findings, fmt="markdown", meta={})
    assert "No OWASP mapping — Unauthenticated API" in capsys.readouterr().out
    page = tmp_path / "r.html"
    report.render(findings, fmt="html", report_file=str(page), meta={})
    assert "<strong>—</strong></td><td>Unauthenticated API (no OWASP mapping)" in page.read_text(encoding="utf-8")


# --- HIPAA: unmapped findings are listed -------------------------------------

def test_hipaa_lists_triggered_findings_it_has_no_control_for(capsys):
    findings = _with(("agent_audit", "injection_surface"), {"status": "WARN"})
    report.render(findings, fmt="markdown", profile="healthcare", meta={})
    md = capsys.readouterr().out
    assert "No control mapping in HIPAA: `injection_surface`" in md
    report.render(findings, fmt="json", profile="healthcare", meta={})
    doc = json.loads(capsys.readouterr().out)
    assert doc["compliance"]["unmapped"] == {"HIPAA": ["injection_surface"]}
