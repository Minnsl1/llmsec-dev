"""v1.2.4: findings from the live-scan audit."""
import json
from unittest.mock import patch

from ollama_scan.modules import agent_audit, model_verify, report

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
