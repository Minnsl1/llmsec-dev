"""v1.2.4: findings from the live-scan audit."""
import json
from unittest.mock import patch

from ollama_scan.modules import model_verify, report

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
