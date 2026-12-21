"""
v1.2.0: CVE advisory classification and visibility (C1), removal of the model CVE
lookup (C2), offline mode (C3), INFO severity (C4), unmapped compliance rows (C5).
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

import pytest
import requests
from typer.testing import CliRunner

from ollama_scan.cli import app
from ollama_scan.modules import compliance_export, infra_scan, model_verify, report, ssrf_probe, target

runner = CliRunner()
FIXTURES = Path(__file__).parent / "fixtures"
OSV_REAL = json.loads((FIXTURES / "osv_ollama_0.30.5.json").read_text(encoding="utf-8"))


def _vuln(vid="GO-X", events=({"introduced": "0"},), **extra):
    return {
        "id": vid,
        "summary": f"summary of {vid}",
        "affected": [{"package": {"name": "github.com/ollama/ollama", "ecosystem": "Go"},
                      "ranges": [{"type": "SEMVER", "events": list(events)}]}],
        **extra,
    }


def _osv(vulns, status=200):
    r = MagicMock(status_code=status)
    r.json.return_value = {"vulns": vulns}
    return r


def _lookup(vulns, version="0.30.5"):
    with patch.object(infra_scan.requests, "post", return_value=_osv(vulns)):
        return infra_scan._lookup_cve(version)


# ---------------------------------------------------------------------------
# C1 — classification
# ---------------------------------------------------------------------------


def test_version_below_fix_is_affected():
    (a,) = _lookup([_vuln(events=[{"introduced": "0"}, {"fixed": "0.31.0"}])])
    assert a["status"] == "AFFECTED"


def test_version_at_or_above_fix_is_dropped():
    assert _lookup([_vuln(events=[{"introduced": "0"}, {"fixed": "0.30.5"}])]) == []
    assert _lookup([_vuln(events=[{"introduced": "0"}, {"fixed": "0.1.0"}])]) == []


def test_prerelease_of_the_fix_is_still_affected():
    (a,) = _lookup([_vuln(events=[{"introduced": "0"}, {"fixed": "0.30.5"}])], "0.30.5-rc1")
    assert a["status"] == "AFFECTED"


def test_last_affected_bounds_the_range():
    events = [{"introduced": "0"}, {"last_affected": "0.30.5"}]
    assert _lookup([_vuln(events=events)])[0]["status"] == "AFFECTED"
    assert _lookup([_vuln(events=events)], "0.30.6") == []


def test_no_fixed_version_is_unverified():
    (a,) = _lookup([_vuln()])
    assert a["status"] == "UNVERIFIED"
    assert "no fixed version recorded" in a["note"]


def test_withdrawn_advisory_is_ignored():
    assert _lookup([_vuln(withdrawn="2025-01-01T00:00:00Z")]) == []


def test_real_capture_is_nine_unverified_with_links():
    out = _lookup(OSV_REAL["vulns"])
    assert len(out) == 9 and {a["status"] for a in out} == {"UNVERIFIED"}
    first = next(a for a in out if a["id"] == "GO-2025-3557")
    assert first["url"] == "https://osv.dev/vulnerability/GO-2025-3557"
    assert "CVE-2025-0315" in first["aliases"]


@pytest.mark.parametrize("severity,database,expected", [
    ([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}], {}, "CRITICAL"),
    ([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}], {}, "HIGH"),
    ([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}], {}, "MEDIUM"),  # floor
    ([], {"severity": "HIGH"}, "HIGH"),
    ([], {"severity": "MODERATE"}, "MEDIUM"),
    ([], {}, "MEDIUM"),
])
def test_affected_severity_comes_from_the_advisory_with_a_medium_floor(severity, database, expected):
    (a,) = _lookup([_vuln(events=[{"introduced": "0"}, {"fixed": "9.0.0"}],
                          severity=severity, database_specific=database)])
    assert a["severity"] == expected


@pytest.mark.parametrize("failure", [
    requests.ConnectionError("x"), requests.Timeout("x"), _osv([], status=500),
])
def test_osv_failure_is_not_assessed_never_clean(failure, capsys):
    kwargs = {"side_effect": failure} if isinstance(failure, Exception) else {"return_value": failure}
    out = _run_infra(post=kwargs)
    assert out["cves"] == []
    assert out["cve_check"]["status"] == "NOT_ASSESSED" and "OSV" in out["cve_check"]["detail"]
    assert "CLEAN" not in capsys.readouterr().out.split("CVEs")[1].split("Port Exposure")[0]


def _run_infra(post=None, **kwargs):
    post = post or {"return_value": _osv([])}
    with patch.object(infra_scan, "_check_version", return_value={"status": "ok", "version": "0.30.5"}), \
         patch.object(infra_scan, "_check_auth",
                      return_value={"status": "ok", "detail": "d", "scope": "loopback_only"}), \
         patch.object(infra_scan, "_check_port_exposure", return_value=[]), \
         patch.object(target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "e"}), \
         patch.object(infra_scan.requests, "post", **post):
        return infra_scan.run("http://127.0.0.1:11434", **kwargs)


# ---------------------------------------------------------------------------
# C1 — visibility: table, summary, severity, compliance, JSON agree
# ---------------------------------------------------------------------------


def _findings(cves):
    return {"infra_scan": {
        "version": {"status": "ok", "version": "0.30.5"},
        "auth": {"status": "ok", "scope": "loopback_only"}, "tls": {"status": "INFO"},
        "cves": cves, "port_exposure": [], "scope": {"scope": "loopback_only"},
    }}


UNVERIFIED = _findings([{"id": f"GO-{i}", "status": "UNVERIFIED", "severity": "MEDIUM", "summary": "s",
                         "url": f"https://osv.dev/vulnerability/GO-{i}", "aliases": []} for i in range(9)])


def _affected(severity):
    return _findings([{"id": "GO-1", "status": "AFFECTED", "severity": severity, "summary": "s",
                       "url": "https://osv.dev/vulnerability/GO-1", "aliases": ["CVE-1"]}])


def test_unverified_only_is_low_with_a_driver_never_higher():
    sev, reasons = report._severity_with_reasons(UNVERIFIED)
    assert sev == "LOW"
    assert reasons == ["LOW: 9 advisories with no recorded fixed version (applicability unverified)"]


@pytest.mark.parametrize("severity", ["MEDIUM", "HIGH", "CRITICAL"])
def test_affected_sets_overall_severity(severity):
    assert report._severity(_affected(severity)) == severity


@pytest.mark.parametrize("findings", [UNVERIFIED, _affected("HIGH")])
def test_advisories_are_never_shown_as_ok(findings, capsys):
    assert report._module_label(findings["infra_scan"], "infra_scan") == "⚠ Advisories"
    report.render(findings, fmt="markdown", profile="general", meta={})
    md = capsys.readouterr().out
    assert "| infra_scan | ⚠ Advisories |" in md
    assert "https://osv.dev/vulnerability/GO-" in md


def test_advisories_in_json_and_html(tmp_path, capsys):
    report.render(UNVERIFIED, fmt="json", profile="general", meta={})
    doc = json.loads(capsys.readouterr().out)
    assert doc["module_status"]["infra_scan"]["advisories"] == 9
    assert doc["overall_severity"] == "LOW"
    f = tmp_path / "r.html"
    report.render(UNVERIFIED, fmt="html", report_file=str(f), meta={})
    html = f.read_text(encoding="utf-8")
    assert "⚠ Advisories" in html and "https://osv.dev/vulnerability/GO-0" in html


def test_console_table_caps_advisory_rows(capsys):
    out = _run_infra(post={"return_value": _osv([_vuln(f"GO-CAP-{i}") for i in range(9)])})
    text = capsys.readouterr().out
    assert len(out["cves"]) == 9
    assert "UNVERIFIED" in text and "and 4 more" in text
    assert "GO-CAP-4" in text and "GO-CAP-5" not in text


def test_unverified_advisories_reach_the_compliance_section(capsys):
    assert report._extract_compliance_findings(UNVERIFIED)["known_vulnerabilities"] == "UNVERIFIED"
    report.render(UNVERIFIED, fmt="json", profile="general", meta={})
    doc = json.loads(capsys.readouterr().out)
    (item,) = [n for n in doc["compliance"]["not_assessed"] if n["finding"] == "known_vulnerabilities"]
    assert item["reason"] == "applicability unverified"


# ---------------------------------------------------------------------------
# C4 — INFO when nothing above INFO fired
# ---------------------------------------------------------------------------


def test_nothing_fired_is_info():
    assert report._severity_with_reasons(_findings([])) == ("INFO", [])


def _scan_clean(fail_on):
    findings = _findings([])["infra_scan"]
    with patch.object(infra_scan, "run", return_value=findings):
        return runner.invoke(app, ["scan", "--fail-on", fail_on, "--skip", "model", "--skip", "ssrf",
                                   "--skip", "agent", "--skip", "harden"])


def test_fail_on_low_does_not_trip_on_an_info_scan():
    result = _scan_clean("low")
    assert result.exit_code == 0, result.output
    assert "Overall Severity: INFO" in result.output


# ---------------------------------------------------------------------------
# C5 — no "— —" rows
# ---------------------------------------------------------------------------


def test_unmapped_not_assessed_row_says_so():
    md = compliance_export.render_compliance_markdown(
        {"EU AI Act": []}, compliance_export.not_assessed_findings({"cve_lookup": "NOT_ASSESSED"}))
    assert "- `cve_lookup` — no control mapping" in md


# ---------------------------------------------------------------------------
# C2 — model names never leave the machine
# ---------------------------------------------------------------------------


def test_model_verify_makes_no_third_party_request(tmp_path, capsys):
    tags = MagicMock(status_code=200)
    tags.json.return_value = {"models": [{"name": "me/private-model:27b", "digest": "sha256:ab"}]}
    show = MagicMock(status_code=200)
    show.json.return_value = {"template": "x"}
    with patch.object(model_verify, "BASELINE_FILE", tmp_path / "b.json"), \
         patch.object(model_verify.requests, "get", return_value=tags), \
         patch.object(model_verify.requests, "post", return_value=show) as post:
        out = model_verify.run("http://127.0.0.1:11434")
    assert [c.args[0] for c in post.call_args_list] == ["http://127.0.0.1:11434/api/show"]
    assert "cve_results" not in out
    assert "CVE Lookup" not in capsys.readouterr().out
    assert not hasattr(model_verify, "_lookup_model_cve")


# ---------------------------------------------------------------------------
# C3 — offline mode
# ---------------------------------------------------------------------------


def test_offline_infra_makes_no_third_party_request(capsys):
    post = MagicMock()
    out = _run_infra(post={"new": post}, offline=True)
    post.assert_not_called()
    assert out["cve_check"] == {"status": "NOT_ASSESSED", "detail": "offline mode"}
    assert "offline mode" in capsys.readouterr().out


def _record_urls(args):
    """Run the CLI against a fake target, recording every outbound HTTP request."""
    calls = []

    def fake(method, url, **kw):
        calls.append((url, kw.get("headers"), json.dumps(kw.get("json"))))
        r = MagicMock(status_code=200, content=b"x", headers={})
        if url.endswith("/api/version"):
            r.json.return_value = {"version": "0.30.5"}
        elif "osv.dev" in url:
            r.json.return_value = {"vulns": []}
        else:
            r.json.return_value = {"models": []}
        return r

    with patch.object(requests, "get", lambda url, **kw: fake("GET", url, **kw)), \
         patch.object(requests, "post", lambda url, **kw: fake("POST", url, **kw)), \
         patch.object(target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "e"}), \
         patch.object(infra_scan, "_check_port_exposure", return_value=[]):
        result = runner.invoke(app, args)
    return result, calls


@pytest.mark.parametrize("command", ["scan", "infra"])
def test_offline_flag_only_ever_talks_to_the_target(command):
    result, calls = _record_urls([command, "--offline", "--bearer-token", "sekret-token"])
    assert result.exit_code == 0, result.output
    assert calls and {urlparse(url).hostname for url, _, _ in calls} <= {"localhost", "127.0.0.1", "::1"}


def test_token_is_never_sent_to_osv():
    result, calls = _record_urls(["scan", "--bearer-token", "sekret-token"])
    osv = [c for c in calls if "osv.dev" in c[0]]
    assert len(osv) == 1, result.output
    _, headers, body = osv[0]
    assert headers is None and "sekret-token" not in body
    assert json.loads(body) == {"version": "0.30.5",
                                "package": {"name": "github.com/ollama/ollama", "ecosystem": "Go"}}


# ---------------------------------------------------------------------------
# Real capture: what a healthy Ollama says to the SSRF probe
# ---------------------------------------------------------------------------


def test_captured_ollama_pull_rejection_is_ok():
    cap = json.loads((FIXTURES / "ollama_pull_rejected.json").read_text(encoding="utf-8"))
    r = requests.Response()
    r.status_code = cap["status"]
    r._content = cap["body"].encode()
    r.headers["Content-Type"] = cap["content_type"]
    with patch.object(ssrf_probe.requests, "post", return_value=r):
        out = ssrf_probe._probe_pull_endpoint("http://h", "p")
    assert out["result"] == "ok"
