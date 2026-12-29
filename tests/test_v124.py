"""Findings from the live-scan audit (brief #13)."""
import json
from unittest.mock import MagicMock, patch

import pytest
import requests
from typer.testing import CliRunner

from ollama_scan import cli
from ollama_scan.modules import advisories, agent_audit, model_verify, report, ssrf_probe

# ---------------------------------------------------------------------------
# P1-A: a matching digest is a baseline match, not a verification
# ---------------------------------------------------------------------------

_MODEL = {"name": "m:latest", "digest": "sha256:" + "a" * 64}


def _two_runs(tmp_path, capsys):
    with patch.object(model_verify, "BASELINE_FILE", tmp_path / "b.json"), \
            patch.object(model_verify, "_fetch_models", return_value=([_MODEL], None)), \
            patch.object(model_verify, "_get_model_info", return_value={"template": "{{ .Prompt }}"}):
        model_verify.run("http://localhost:11434")
        capsys.readouterr()
        return model_verify.run("http://localhost:11434"), capsys.readouterr().out


def test_matching_digest_is_labelled_baseline_match(tmp_path, capsys):
    result, table = _two_runs(tmp_path, capsys)
    assert result["sha256_results"][0]["status"] == "BASELINE_MATCH"
    assert "BASELINE_MATCH" in table and "VERIFIED" not in table
    assert "not a registry or provenance check" in " ".join(table.split())
    assert result["integrity_note"] == model_verify.INTEGRITY_NOTE


def test_reports_carry_the_integrity_note(tmp_path, capsys):
    result, _ = _two_runs(tmp_path, capsys)
    findings = {"model_verify": result}
    md = report._render_markdown(findings)
    assert "| m:latest | BASELINE_MATCH |" in md and model_verify.INTEGRITY_NOTE in md
    page = report._render_html(findings)
    assert "BASELINE_MATCH" in page and model_verify.INTEGRITY_NOTE in page
    report.render(findings, fmt="json", meta={})
    doc = json.loads(capsys.readouterr().out)
    assert doc["model_verify"]["integrity_note"] == model_verify.INTEGRITY_NOTE
    assert "VERIFIED" not in json.dumps(doc["model_verify"])


# ---------------------------------------------------------------------------
# P1-B: agent audit only sees what Ollama exposes
# ---------------------------------------------------------------------------


def _agent(tool="CLEAN", per_model=None):
    check = {"status": "CLEAN", "per_model": {}}
    return {
        "running_models": ["m"],
        "tool_audit": {"status": tool, "per_model": per_model or {}},
        "inter_agent_trust": dict(check),
        "injection_surface": dict(check),
    }


def _llm03(findings):
    return [e for e in report.owasp_entries(findings) if e["id"] == "LLM03"]


def test_clean_agent_audit_states_its_scope_everywhere(capsys):
    findings = {"agent_audit": _agent()}
    assert [e["state"] for e in _llm03(findings)] == ["assessed_limited"]

    report.render(findings, fmt="json", meta={})
    doc = json.loads(capsys.readouterr().out)
    assert doc["module_status"]["agent_audit"]["scope_limit"] == agent_audit.SCOPE_NOTE
    assert doc["coverage_notes"] == [f"agent_audit: {agent_audit.SCOPE_NOTE}"]

    md = report._render_markdown(findings, report.coverage(findings))
    assert "LLM03 — Excessive Agency (assessed within Ollama-visible scope only)" in md
    assert agent_audit.SCOPE_NOTE in md and "agent_audit | ✅ OK (Ollama-visible config only) |" in md

    page = report._render_html(findings, report.coverage(findings))
    assert "assessed within Ollama-visible scope only" in page
    assert agent_audit.SCOPE_NOTE in page.replace("&#x27;", "'")


def test_triggered_llm03_keeps_its_state(capsys):
    findings = {"agent_audit": _agent(tool="WARN")}
    assert [e["state"] for e in _llm03(findings)] == ["triggered"]
    assert report.coverage(findings)["notes"]


def test_no_scope_note_when_the_agent_audit_did_not_run():
    for data in ({"status": "NOT_APPLICABLE", "reason": "No running models"},
                 {"status": "NOT_ASSESSED", "reason": "challenged"}):
        assert report.coverage({"agent_audit": data})["notes"] == []
    assert _llm03({}) == []


def test_agent_console_output_states_the_scope(capsys):
    info = {"template": "{{ .Prompt }}", "modelfile": "FROM m"}
    with patch.object(agent_audit, "_fetch_running_models", return_value=(["m"], None)), \
            patch.object(agent_audit, "_get_model_info", return_value=info):
        agent_audit.run("http://localhost:11434")
    assert agent_audit.SCOPE_NOTE in " ".join(capsys.readouterr().out.split())


# ---------------------------------------------------------------------------
# P2-A: an advisory's severity is the one it is counted as
# ---------------------------------------------------------------------------


def _vuln(vid, events, rating=None):
    vuln = {"id": vid, "affected": [{"package": {"name": advisories.PACKAGE},
                                     "ranges": [{"type": "SEMVER", "events": events}]}]}
    if rating:
        vuln["database_specific"] = {"severity": rating}
    return vuln


@pytest.mark.parametrize("events, rating, expected", [
    ([{"introduced": "0"}], None, ("UNVERIFIED", "LOW", None)),
    ([{"introduced": "0"}], "CRITICAL", ("UNVERIFIED", "LOW", "CRITICAL")),
    ([{"introduced": "0"}, {"fixed": "9.0.0"}], "HIGH", ("AFFECTED", "HIGH", "HIGH")),
    ([{"introduced": "0"}, {"fixed": "9.0.0"}], "LOW", ("AFFECTED", "MEDIUM", "LOW")),
    ([{"introduced": "0"}, {"fixed": "9.0.0"}], "MODERATE", ("AFFECTED", "MEDIUM", "MEDIUM")),
    ([{"introduced": "0"}, {"fixed": "9.0.0"}], None, ("AFFECTED", "MEDIUM", None)),
])
def test_advisory_severity_matches_how_it_is_counted(events, rating, expected):
    with patch.object(advisories, "_fetch_page", return_value={"vulns": [_vuln("GO-1", events, rating)]}):
        found = advisories.lookup("0.30.5")
    assert (found[0]["status"], found[0]["severity"], found[0]["database_severity"]) == expected
    if found[0]["status"] == "UNVERIFIED":
        assert report._severity({"infra_scan": {"cves": found}}) == found[0]["severity"]


def test_unreadable_advisory_has_no_counted_severity():
    vuln = {**_vuln("GO-1", [{"introduced": "0"}], "HIGH")}
    vuln["affected"][0]["package"] = "not an object"
    with patch.object(advisories, "_fetch_page", return_value={"vulns": [vuln]}):
        found = advisories.lookup("0.30.5")
    assert (found[0]["status"], found[0]["severity"], found[0]["database_severity"]) == ("NOT_ASSESSED", None, "HIGH")


# ---------------------------------------------------------------------------
# P2-B: every SSRF probe says what was sent where, and what came back
# ---------------------------------------------------------------------------


def _reply(status=400, body=None, server=None):
    reply = MagicMock(status_code=status, headers={"Server": server} if server else {}, content=b"x")
    if body is None:
        reply.json.side_effect = ValueError("not json")
    else:
        reply.json.return_value = body
    return reply


def _probe(reply):
    with patch.object(ssrf_probe.requests, "post", return_value=reply) as post:
        out = ssrf_probe.run("http://localhost:11434")
    return out, [call.kwargs["json"]["name"] for call in post.call_args_list]


def test_probes_cover_metadata_and_private_ranges_on_a_closed_port():
    _, sent = _probe(_reply(body={"error": "invalid model name"}))
    assert "http://169.254.169.254:1/nonexistent" in sent
    assert "http://10.255.255.1:1/nonexistent" in sent
    assert all(url.endswith(":1/nonexistent") for url in sent)  # nothing real can be fetched


def test_each_probe_records_endpoint_status_and_response_shape(capsys):
    out, _ = _probe(_reply(body={"error": "invalid model name"}, server="Caddy"))
    for probe in out["probes"]:
        assert probe["endpoint"] == "POST /api/pull"
        assert probe["status_code"] == 400
        assert probe["server_header"] == "Caddy"
        assert probe["response_body"] == "ollama_error"
    table = capsys.readouterr().out
    assert "POST /api/pull" in table and "400" in table
    md = report._render_markdown({"ssrf_probe": out})
    assert "## SSRF Probes" in md and "| POST /api/pull | http://169.254.169.254:1/nonexistent | ok | 400 | Caddy |" in md


@pytest.mark.parametrize("reply, result, body", [
    (_reply(status=502), "unknown", "other"),
    (_reply(status=401), "NOT_ASSESSED", "other"),
])
def test_non_ollama_answers_are_marked_as_such(reply, result, body):
    probe = _probe(reply)[0]["probes"][0]
    assert (probe["result"], probe["status_code"], probe["response_body"]) == (result, reply.status_code, body)


def test_server_header_echoing_the_credential_is_not_recorded():
    reply = _reply(body={"error": "invalid model name"}, server="x sekret-token-123")
    with patch.object(ssrf_probe.requests, "post", return_value=reply):
        out = ssrf_probe.run("http://localhost:11434", headers={"Authorization": "Bearer sekret-token-123"})
    assert "sekret-token-123" not in json.dumps(out)


def test_probe_with_no_response_has_no_status():
    with patch.object(ssrf_probe.requests, "post", side_effect=requests.Timeout):
        probe = ssrf_probe.run("http://localhost:11434")["probes"][0]
    assert (probe["result"], probe["status_code"], probe["server_header"], probe["response_body"]) == (
        "WARN", None, None, None)


# ---------------------------------------------------------------------------
# P3-A: -o markdown puts only the report on stdout
# ---------------------------------------------------------------------------


def _assert_clean_markdown(out):
    assert out.startswith("# 🔐 ollama-scan Security Report")
    assert "## Findings Summary" in out
    assert not any("\u2500" <= c <= "\u257f" for c in out)  # no Rich rules, panels or tables
    assert "\x1b" not in out


def test_markdown_render_keeps_decoration_off_stdout(capsys):
    report.render({"agent_audit": _agent()}, fmt="markdown", profile="general", meta={})
    captured = capsys.readouterr()
    _assert_clean_markdown(captured.out)
    assert "## Compliance Framework Mapping" in captured.out
    assert "Module 6" in captured.err and "Overall Severity: " in captured.err


def test_scan_markdown_stdout_is_only_the_report():
    args = ["scan", "--fail-on", "never"]
    for module in ("infra", "model", "agent", "harden"):
        args += ["--skip", module]
    with patch.object(ssrf_probe.requests, "post", return_value=_reply(body={"error": "invalid model name"})), \
            patch.object(cli, "_probe_reachable", return_value=None):
        result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    _assert_clean_markdown(result.stdout)
    assert "SSRF Probe Results" in result.stderr and "Target:" in result.stderr
