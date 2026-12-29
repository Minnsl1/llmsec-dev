"""v1.2.5: nothing that was not checked reads as clean."""
import html
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from ollama_scan import cli
from ollama_scan.modules import advisories, infra_scan, model_verify, report, target
from tests.test_v121 import HOSTILE_HEADERS, ollama, serve  # noqa: F401

DIGEST_A, DIGEST_B = "a" * 64, "b" * 64


@pytest.fixture(autouse=True)
def baseline(tmp_path, monkeypatch):
    """A private baseline file, never the real one in the home directory."""
    path = tmp_path / "home" / "model-baselines.json"
    path.parent.mkdir()
    monkeypatch.setattr(model_verify, "BASELINE_FILE", path)
    return path


def _model(name="m:latest", digest=DIGEST_A):
    return {"name": name, "digest": f"sha256:{digest}" if digest else digest}


def _verify(*models, template="{{ .Prompt }}"):
    with patch.object(model_verify, "_fetch_models", return_value=(list(models), None)), \
            patch.object(model_verify, "_get_model_info", return_value={"template": template}):
        return model_verify.run("http://localhost:11434")


def _statuses(result):
    return {r["model"]: r["status"] for r in result["sha256_results"]}


def _scan_model_only(*args, models=None):
    """``scan`` with every module but model_verify skipped, plus the given options."""
    argv = ["scan", "--fail-on", "never", *args]
    for module in ("infra", "ssrf", "agent", "harden"):
        argv += ["--skip", module]
    with patch.object(model_verify, "_fetch_models", return_value=(models or [_model()], None)), \
            patch.object(model_verify, "_get_model_info", return_value={"template": "t"}), \
            patch.object(cli, "_probe_reachable", return_value=None):
        return CliRunner().invoke(cli.app, argv)


# ---------------------------------------------------------------------------
# P1-A: an unreadable baseline is not an empty one
# ---------------------------------------------------------------------------

UNREADABLE_FILES = {
    "truncated": b'{"m:latest": "' + b"a" * 20,
    "empty": b"",
    "array": b"[]",
    "string": b'"abc"',
    "null": b"null",
    "not-utf8": b"\xff\xfe\x00garbage",
    "too-deep": b"[" * 100_000,
}


@pytest.mark.parametrize("content", list(UNREADABLE_FILES.values()), ids=list(UNREADABLE_FILES))
def test_unreadable_baseline_file_is_reported_and_left_alone(baseline, content):
    baseline.write_bytes(content)
    result = _verify(_model("m:latest", DIGEST_B), _model("other:latest"))
    assert _statuses(result) == {"m:latest": "BASELINE_UNREADABLE", "other:latest": "BASELINE_UNREADABLE"}
    assert all(r["reason"] for r in result["sha256_results"])
    assert baseline.read_bytes() == content
    assert report.module_assessment(result, "model_verify") == (
        "partial", "model baseline is unreadable; integrity not assessed for 2 model(s)")


def test_a_baseline_that_cannot_be_opened_is_not_treated_as_missing(baseline):
    baseline.mkdir()  # reading a directory raises OSError on every platform
    assert _statuses(_verify(_model())) == {"m:latest": "BASELINE_UNREADABLE"}
    assert baseline.is_dir()


def test_console_says_how_to_repair_without_expanding_the_home_directory(baseline, capsys):
    baseline.write_text("{", encoding="utf-8")
    _verify(_model())
    text = "".join(capsys.readouterr().out.split())
    assert "BASELINE_UNREADABLE" in text
    assert "repairordelete~/.ollama-scan/model-baselines.json" in text
    assert str(baseline.parent) not in text


@pytest.mark.parametrize("entry", [None, 5, ["x"], {}, "", "   "])
def test_a_bad_entry_affects_only_its_own_model(baseline, entry):
    baseline.write_text(json.dumps({"bad": entry, "good": DIGEST_A}), encoding="utf-8")
    result = _verify(_model("bad"), _model("good"), _model("fresh"))
    assert _statuses(result) == {"bad": "BASELINE_UNREADABLE", "good": "BASELINE_MATCH", "fresh": "NEW"}
    assert "previous_sha256" not in result["sha256_results"][0]
    assert json.loads(baseline.read_text(encoding="utf-8")) == {"bad": entry, "good": DIGEST_A, "fresh": DIGEST_A}


def test_missing_baseline_file_is_still_a_first_scan(baseline):
    assert _statuses(_verify(_model())) == {"m:latest": "NEW"}
    assert json.loads(baseline.read_text(encoding="utf-8")) == {"m:latest": DIGEST_A}


def test_a_changed_digest_is_still_changed_and_keeps_the_baseline(baseline):
    baseline.write_text(json.dumps({"m:latest": DIGEST_A}), encoding="utf-8")
    result = _verify(_model(digest=DIGEST_B))
    assert _statuses(result) == {"m:latest": "CHANGED"}
    assert report._severity({"model_verify": result}) == "CRITICAL"
    assert json.loads(baseline.read_text(encoding="utf-8")) == {"m:latest": DIGEST_A}


def test_a_baseline_saved_with_a_bom_is_still_read(baseline):
    baseline.write_bytes(b"\xef\xbb\xbf" + json.dumps({"m:latest": DIGEST_A}).encode())
    assert _statuses(_verify(_model())) == {"m:latest": "BASELINE_MATCH"}


@pytest.mark.parametrize("failing", ["os.replace", "tempfile.mkstemp"])
def test_failed_save_is_reported_and_leaves_no_partial_file(baseline, failing):
    baseline.write_text(json.dumps({"old": DIGEST_A}), encoding="utf-8")
    before = baseline.read_bytes()
    with patch(failing, side_effect=PermissionError("denied")):
        result = _verify(_model("old"), _model("fresh"))
    assert _statuses(result) == {"old": "BASELINE_MATCH", "fresh": "BASELINE_NOT_SAVED"}
    assert baseline.read_bytes() == before
    assert [p.name for p in baseline.parent.iterdir()] == [baseline.name]
    assert report.module_assessment(result, "model_verify") == (
        "partial", "model baseline could not be saved for 1 model(s)")


def test_save_replaces_the_file_in_one_step(baseline):
    with patch("os.replace", side_effect=OSError("interrupted")):
        _verify(_model())
    assert not baseline.exists() and list(baseline.parent.iterdir()) == []


def test_unwritable_home_is_not_a_traceback(baseline):
    baseline.parent.rmdir()
    baseline.parent.write_text("a file where the directory should be", encoding="utf-8")
    result = _scan_model_only("--require-full-coverage", "-o", "json")
    assert result.exit_code == 3, (result.output, result.exception)
    status = json.loads(result.stdout)["model_verify"]["sha256_results"][0]["status"]
    assert status in ("BASELINE_NOT_SAVED", "BASELINE_UNREADABLE")  # which one depends on the platform


def test_unreadable_baseline_makes_coverage_partial_and_exit_3(baseline):
    content = b"{not json"
    baseline.write_bytes(content)
    result = _scan_model_only("--require-full-coverage", "-o", "json")
    assert result.exit_code == 3, (result.output, result.exception)
    doc = json.loads(result.stdout)
    assert doc["coverage"] == "partial"
    assert doc["module_status"]["model_verify"]["assessment"] == "partial"
    assert baseline.read_bytes() == content
    md = report._render_markdown({"model_verify": doc["model_verify"]})
    assert "| m:latest | BASELINE_UNREADABLE |" in md and "Partially assessed" in md


@pytest.mark.parametrize("status", ["BASELINE_UNREADABLE", "BASELINE_NOT_SAVED"])
def test_html_colours_the_new_statuses_as_warnings(status):
    page = report._render_html(
        {"model_verify": {"models": ["m"], "findings": [], "sha256_results": [{"model": "m", "status": status}]}})
    assert f"color:#f39c12;font-weight:bold'>{status}<" in page


# ---------------------------------------------------------------------------
# P1-B: a model with no digest was not checked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("digest", ["", None, "sha256:"])
def test_a_model_without_a_digest_is_not_ok(baseline, digest):
    result = _verify({"name": "bare", "digest": digest}, _model("good"))
    assert _statuses(result) == {"bare": "NO_DIGEST", "good": "NEW"}
    assert report.module_assessment(result, "model_verify") == (
        "partial", "1 model(s) report no digest; integrity not checked for them")
    assert report._module_label(result, "model_verify") == "◐ Partially assessed"
    assert report.coverage({"model_verify": result})["coverage"] == "partial"
    assert report._extract_compliance_findings({"model_verify": result})["template_injection"] == "PASS"
    assert "bare" not in json.loads(baseline.read_text(encoding="utf-8"))


def test_no_digest_and_unreadable_template_give_both_reasons():
    data = {"models": ["a", "b"], "unreadable": {"a": "x"}, "reason": "could not read 1 of 2 model(s)",
            "findings": [], "sha256_results": [{"model": "a", "status": "NO_DIGEST"},
                                               {"model": "b", "status": "NEW"}]}
    level, why = report.module_assessment(data, "model_verify")
    assert level == "partial"
    assert "could not read 1 of 2 model(s)" in why and "report no digest" in why


def test_scan_with_a_digestless_model_exits_3_under_full_coverage():
    result = _scan_model_only("--require-full-coverage", "-o", "json", models=[_model(digest=""), _model("good")])
    assert result.exit_code == 3, (result.output, result.exception)
    doc = json.loads(result.stdout)
    assert doc["module_status"]["model_verify"]["assessment"] == "partial"
    assert _statuses(doc["model_verify"])["good"] == "NEW"


# ---------------------------------------------------------------------------
# P2-A: SSRF is fully assessed only when every probe gave a usable answer
# ---------------------------------------------------------------------------


def _probes(*results):
    return {"probes": [{"payload": f"p{i}", "result": r} for i, r in enumerate(results)]}


@pytest.mark.parametrize("bad", ["unknown", "unreachable", "error", "NOT_ASSESSED"])
def test_mixed_ssrf_answers_are_partial(bad):
    data = _probes("ok", bad, bad, bad, bad)
    assert report.module_assessment(data, "ssrf_probe") == ("partial", "4 of 5 SSRF probes gave no usable answer")
    assert report.coverage({"ssrf_probe": data})["coverage"] == "partial"
    assert report._extract_compliance_findings({"ssrf_probe": data})["ssrf"] == "NOT_ASSESSED"
    expected = "⚠ Issues Found" if bad == "error" else "◐ Partially assessed"
    assert report._module_label(data, "ssrf_probe") == expected


@pytest.mark.parametrize("results, level", [
    (["ok"] * 5, "full"),
    (["ok", "ok", "WARN", "VULNERABLE", "ok"], "full"),
    (["VULNERABLE", "unknown"], "partial"),
    (["unknown", "unreachable", "error", "unknown", "unknown"], "none"),
])
def test_ssrf_assessment_levels(results, level):
    assert report.module_assessment(_probes(*results), "ssrf_probe")[0] == level


# ---------------------------------------------------------------------------
# P2-B: "full" coverage says what it does not mean
# ---------------------------------------------------------------------------

CLAUSE = ("every module ran and gave a usable answer; this is not a statement that the target "
          "is secure (see scope limits)")


def _everything():
    check = {"status": "CLEAN", "per_model": {}}
    return {
        "infra_scan": {"auth": {"status": "ok"}, "version": {"status": "ok"}},
        "model_verify": {"models": ["m"], "findings": [], "sha256_results": [{"model": "m", "status": "NEW"}]},
        "ssrf_probe": _probes(*["ok"] * 5),
        "agent_audit": {"running_models": ["m"], "tool_audit": dict(check),
                        "inter_agent_trust": dict(check), "injection_surface": dict(check)},
        "config_harden": {"binding": {"status": "ok"}},
    }


def test_full_coverage_is_qualified_in_markdown_and_html_but_not_in_json(capsys):
    findings = _everything()
    cov = report.coverage(findings)
    assert cov["coverage"] == "full"
    assert f"**Coverage:** full — {CLAUSE}  " in report._render_markdown(findings, cov)
    assert f"<strong>Coverage:</strong> full — {CLAUSE}</p>" in report._render_html(findings, cov)
    report.render(findings, fmt="json", meta={})
    doc = json.loads(capsys.readouterr().out)
    assert doc["coverage"] == "full"
    assert [n.split(":")[0] for n in doc["coverage_notes"]] == ["model_verify", "ssrf_probe", "agent_audit"]
    assert "/api/pull only" in doc["module_status"]["ssrf_probe"]["scope_limit"]
    assert "not a registry" in doc["module_status"]["model_verify"]["scope_limit"]


def test_partial_coverage_points_at_the_scope_limits():
    findings = {"ssrf_probe": _probes(*["ok"] * 5)}
    cov = report.coverage(findings)
    for text in (report._render_markdown(findings, cov), report._render_html(findings, cov)):
        assert "(see scope limits)" in text and "every module ran" not in text
    none = {"ssrf_probe": _probes(*["unknown"] * 5)}
    assert "see scope limits" not in report._render_markdown(none, report.coverage(none))  # nothing to point at


def test_clean_labels_name_their_limit():
    findings = _everything()
    assert report._module_label(findings["ssrf_probe"], "ssrf_probe") == "✅ OK (/api/pull only)"
    assert report._module_label(findings["model_verify"], "model_verify") == "✅ OK (baseline + template keywords)"


def test_ascii_report_has_no_non_ascii(tmp_path):
    result = _scan_model_only()
    assert not result.stdout.isascii()  # the control: without --ascii there is something to translate
    with patch.object(model_verify, "_fetch_models", return_value=([_model()], None)), \
            patch.object(model_verify, "_get_model_info", return_value={"template": "t"}), \
            patch.object(cli, "_probe_reachable", return_value=None):
        argv = ["--ascii", "scan"]
        for module in ("infra", "ssrf", "agent", "harden"):
            argv += ["--skip", module]
        plain = CliRunner().invoke(cli.app, argv)
    assert plain.exit_code == 0 and "OK (baseline + template keywords)" in plain.stdout
    assert plain.stdout.isascii(), [c for c in plain.stdout if not c.isascii()]


def test_ssrf_module_does_not_call_itself_read_only():
    from ollama_scan.modules import ssrf_probe
    text = ssrf_probe.__doc__ + ssrf_probe._probe_pull_endpoint.__doc__
    assert "Read-Only" not in text and "non-destructive" not in text and "POST" in text


# ---------------------------------------------------------------------------
# P2-C: a skipped bogus-token control is mentioned
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("control, mentioned", [("skipped", True), ("passed", False)])
def test_skipped_negative_control_is_in_the_detail(control, mentioned):
    anon = MagicMock(status_code=401, headers={})
    with patch.object(infra_scan, "_get_tags", return_value=MagicMock(status_code=200)), \
            patch.object(infra_scan, "_negative_control", return_value=control):
        result = infra_scan._challenged_result("http://x", anon, {"Authorization": "Bearer t"})
    assert result["negative_control"] == control
    assert result["auth_enforced_verified"] is True and result["status"] == "ok"
    assert result["detail"].endswith("; bogus-token control could not run") is mentioned


# ---------------------------------------------------------------------------
# P3-A: --report-file without html says it was ignored
# ---------------------------------------------------------------------------

IGNORED = "--report-file applies to --output html only; ignored"


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_report_file_is_announced_as_ignored_on_stderr(tmp_path, fmt):
    target_file = tmp_path / "out.txt"
    result = _scan_model_only("-o", fmt, "--report-file", str(target_file))
    assert result.exit_code == 0, (result.output, result.exception)
    assert result.stderr.count(IGNORED) == 1 and IGNORED not in result.stdout
    assert not target_file.exists()
    if fmt == "json":
        json.loads(result.stdout)
    else:
        assert result.stdout.startswith("# ") and not any("\u2500" <= c <= "\u257f" for c in result.stdout)


def test_no_warning_without_report_file_or_with_html(tmp_path):
    assert IGNORED not in _scan_model_only("-o", "json").stderr
    out = tmp_path / "r.html"
    assert IGNORED not in _scan_model_only("-o", "html", "--report-file", str(out)).output
    assert out.exists()


# ---------------------------------------------------------------------------
# P3-B: the HTML report lists the SSRF probes, with target text escaped
# ---------------------------------------------------------------------------

HTML_HOSTILE = [*HOSTILE_HEADERS, "<script>alert(1)</script>", "\"'><img src=x>"]


@pytest.mark.parametrize("hostile", HTML_HOSTILE)
def test_html_probe_table_escapes_target_text(tmp_path, hostile):
    probe = {"endpoint": "POST /api/pull", "payload": "http://127.0.0.1:1/nonexistent", "result": "ok",
             "status_code": 400, "server_header": hostile, "response_body": hostile}
    out = tmp_path / "r.html"
    report.render({"ssrf_probe": {"probes": [probe]}}, fmt="html", report_file=str(out), meta={})
    page = out.read_text(encoding="utf-8")
    assert "<h2>SSRF Probes</h2>" in page
    for heading in ("Endpoint", "Payload", "Result", "HTTP", "Server header", "Response body"):
        assert f"<th>{heading}</th>" in page
    assert "<td>http://127.0.0.1:1/nonexistent</td>" in page and "<td>400</td>" in page
    assert "<script" not in page and "<img" not in page
    assert "\x1b" not in page and "\x07" not in page
    assert page.count(f"<td>{html.escape(target.clean(hostile))}</td>") == 2


def test_html_probe_table_shows_missing_values_as_a_dash_and_is_absent_without_probes():
    probe = {"endpoint": "POST /api/pull", "payload": "p", "result": "WARN",
             "status_code": None, "server_header": None, "response_body": None}
    assert "<td>—</td><td>—</td><td>—</td>" in report._render_html({"ssrf_probe": {"probes": [probe]}})
    assert "SSRF Probes" not in report._render_html({"ssrf_probe": {"probes": []}})


@pytest.mark.parametrize("depth", [1_200, 5_000, 60_000])
def test_a_deeply_nested_entry_is_never_a_traceback(baseline, depth):
    content = '{"bad": ' + "[" * depth + "]" * depth + "}"
    baseline.write_text(content, encoding="utf-8")
    result = _verify(_model("fresh"))
    assert _statuses(result)["fresh"] in ("BASELINE_NOT_SAVED", "BASELINE_UNREADABLE")
    assert baseline.read_text(encoding="utf-8") == content
    assert [p.name for p in baseline.parent.iterdir()] == [baseline.name]


def test_an_unreadable_baseline_alone_turns_a_full_scan_into_exit_3(baseline, serve, monkeypatch):
    """Every module runs, so exit 3 can only come from the baseline, unlike the module-skipping scans above."""
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "OLLAMA_SCAN_BEARER_TOKEN"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    host, _ = serve(ollama())

    def full_scan():
        with patch.object(target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "test"}), \
                patch.object(infra_scan, "_check_port_exposure", return_value=[]), \
                patch.object(advisories, "lookup", return_value=[]):  # no OSV request
            result = CliRunner().invoke(
                cli.app, ["scan", "--host", host, "--fail-on", "never", "--require-full-coverage", "-o", "json"])
        return result, json.loads(result.stdout)

    result, doc = full_scan()  # the control: with a readable baseline nothing else is partial
    assert (result.exit_code, doc["coverage"]) == (0, "full"), doc["coverage_reasons"]

    baseline.write_bytes(b"{not json")
    result, doc = full_scan()
    assert result.exit_code == 3, (result.output, result.exception)
    assert doc["coverage_reasons"] == [
        "model_verify: partially assessed (model baseline is unreadable; integrity not assessed for 1 model(s))"]
    assert baseline.read_bytes() == b"{not json"
