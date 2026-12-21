"""
Tests for ollama_scan.cli exit codes and JSON output.
"""
from __future__ import annotations

import json
from unittest.mock import patch

from typer.testing import CliRunner

from ollama_scan.cli import app

runner = CliRunner()

REACHABLE_INFRA = {
    "version": {"status": "ok", "version": "0.5.0"},
    "auth": {"status": "ok"},
    "tls": {"status": "ok"},
    "cves": [],
    "port_exposure": [],
}
UNREACHABLE_INFRA = {
    "version": {"status": "unreachable", "version": None},
    "auth": {"status": "unreachable"},
    "tls": {"status": "WARN"},
    "cves": [],
    "port_exposure": [],
}


def _patch_modules(infra):
    stack = [patch("ollama_scan.cli.infra_scan.run", return_value=infra)]
    for name in ("model_verify", "ssrf_probe", "agent_audit", "config_harden"):
        stack.append(patch(f"ollama_scan.cli.{name}.run", return_value={}))
    return stack


def _invoke(infra, *args):
    patches = _patch_modules(infra)
    for p in patches:
        p.start()
    try:
        return runner.invoke(app, ["scan", *args])
    finally:
        for p in patches:
            p.stop()


def test_unreachable_target_exits_2_and_skips_other_modules():
    with patch("ollama_scan.cli.model_verify.run") as mv:
        with patch("ollama_scan.cli.infra_scan.run", return_value=UNREACHABLE_INFRA):
            result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2
    mv.assert_not_called()


def test_clean_scan_exits_0():
    assert _invoke(REACHABLE_INFRA).exit_code == 0


def test_critical_finding_exits_1_by_default():
    infra = {**REACHABLE_INFRA, "auth": {"status": "VULNERABLE", "scope": "beyond_loopback"}}
    assert _invoke(infra).exit_code == 1


def test_fail_on_never_exits_0_despite_findings():
    infra = {**REACHABLE_INFRA, "auth": {"status": "VULNERABLE", "scope": "beyond_loopback"}}
    assert _invoke(infra, "--fail-on", "never").exit_code == 0


def test_fail_on_medium_trips_on_port_warning():
    infra = {**REACHABLE_INFRA, "port_exposure": [{"status": "WARN", "port": 8000}]}
    assert _invoke(infra).exit_code == 0
    assert _invoke(infra, "--fail-on", "medium").exit_code == 1


def test_invalid_output_format_rejected():
    assert _invoke(REACHABLE_INFRA, "--output", "xml").exit_code != 0


def test_invalid_fail_on_rejected():
    assert _invoke(REACHABLE_INFRA, "--fail-on", "bogus").exit_code != 0


def test_json_stdout_is_pure_json():
    patches = _patch_modules(REACHABLE_INFRA)
    for p in patches:
        p.start()
    try:
        result = CliRunner().invoke(app, ["scan", "--output", "json"])
    finally:
        for p in patches:
            p.stop()
    data = json.loads(result.stdout)
    assert data["overall_severity"] == "INFO"
    assert "infra_scan" in data


# ---------------------------------------------------------------------------
# Credentials, coverage, single-module exit codes
# ---------------------------------------------------------------------------

SECRET = "tok-SuperSecret-123"


def _invoke_capture(infra, *args, env=None):
    patches = _patch_modules(infra)
    mocks = [p.start() for p in patches]
    try:
        result = CliRunner().invoke(app, ["scan", *args], env=env)
    finally:
        for p in patches:
            p.stop()
    return result, mocks


def test_token_never_in_stdout_or_json_and_reaches_modules():
    result, mocks = _invoke_capture(REACHABLE_INFRA, "--output", "json", "--bearer-token", SECRET)
    assert result.exit_code == 0
    assert SECRET not in result.output
    assert SECRET not in result.stdout
    data = json.loads(result.stdout)
    assert data["scan"]["credentials"] == "supplied"
    assert SECRET not in json.dumps(data)
    infra_mock = mocks[0]
    assert infra_mock.call_args.kwargs["headers"] == {"Authorization": f"Bearer {SECRET}"}


def test_token_from_environment_variable():
    result, mocks = _invoke_capture(
        REACHABLE_INFRA, "--bearer-token-env", "MY_TOK", env={"MY_TOK": SECRET})
    assert result.exit_code == 0
    assert mocks[0].call_args.kwargs["headers"] == {"Authorization": f"Bearer {SECRET}"}
    assert SECRET not in result.output


def test_default_env_var_supplies_token():
    result, mocks = _invoke_capture(REACHABLE_INFRA, env={"OLLAMA_SCAN_BEARER_TOKEN": SECRET})
    assert mocks[0].call_args.kwargs["headers"] == {"Authorization": f"Bearer {SECRET}"}
    assert SECRET not in result.output


def test_missing_token_env_var_is_a_usage_error():
    result, _ = _invoke_capture(REACHABLE_INFRA, "--bearer-token-env", "NOPE_NOT_SET")
    assert result.exit_code != 0


def test_no_credentials_means_no_headers():
    result, mocks = _invoke_capture(REACHABLE_INFRA)
    assert mocks[0].call_args.kwargs["headers"] == {}
    assert "Credentials: none" in result.output


def test_cleartext_credential_to_remote_refused_unless_overridden():
    host = ["--host", "http://ollama.lan:11434", "--bearer-token", SECRET]
    refused, mocks = _invoke_capture(REACHABLE_INFRA, *host)
    assert refused.exit_code != 0
    assert SECRET not in refused.output
    mocks[0].assert_not_called()
    allowed, _ = _invoke_capture(REACHABLE_INFRA, *host, "--allow-insecure-token")
    assert allowed.exit_code == 0


def test_header_option_repeatable_and_no_dash_h_alias():
    result, mocks = _invoke_capture(REACHABLE_INFRA, "--header", "X-A: 1", "--header", "X-B: 2")
    assert mocks[0].call_args.kwargs["headers"] == {"X-A": "1", "X-B": "2"}
    # -H is --host, not --header
    result, mocks = _invoke_capture(REACHABLE_INFRA, "-H", "http://localhost:11434")
    assert mocks[0].call_args.args[0] == "http://localhost:11434"


def test_bad_header_rejected_without_echo():
    result, _ = _invoke_capture(REACHABLE_INFRA, "--header", f"nocolon-{SECRET}")
    assert result.exit_code != 0
    assert SECRET not in result.output


def test_userinfo_in_host_not_printed():
    result, _ = _invoke_capture(REACHABLE_INFRA, "--host", "http://user:hunter2@localhost:11434")
    assert "hunter2" not in result.output


NOT_ASSESSED = {"status": "NOT_ASSESSED"}


def _coverage_invoke(*args):
    patches = _patch_modules(REACHABLE_INFRA)
    patches[1] = patch("ollama_scan.cli.model_verify.run", return_value=NOT_ASSESSED)
    for p in patches:
        p.start()
    try:
        return CliRunner().invoke(app, ["scan", *args])
    finally:
        for p in patches:
            p.stop()


def test_partial_coverage_default_exit_0_and_reported_in_json():
    result = _coverage_invoke("--output", "json")
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["coverage"] == "partial"
    assert any("model_verify" in r for r in data["coverage_reasons"])
    assert "reasons" in data


def test_require_full_coverage_exits_3_on_partial():
    assert _coverage_invoke("--require-full-coverage").exit_code == 3


def test_require_full_coverage_ok_when_full():
    patches = _patch_modules(REACHABLE_INFRA)
    for p in patches:
        p.start()
    try:
        result = runner.invoke(app, ["scan", "--require-full-coverage"])
    finally:
        for p in patches:
            p.stop()
    assert result.exit_code == 0


def test_findings_exit_beats_partial_coverage():
    infra = {**REACHABLE_INFRA, "auth": {"status": "VULNERABLE", "scope": "beyond_loopback"}}
    patches = _patch_modules(infra)
    for p in patches:
        p.start()
    try:
        result = runner.invoke(app, ["scan", "--require-full-coverage"])
    finally:
        for p in patches:
            p.stop()
    assert result.exit_code == 1


def test_unreachable_message_includes_target_and_kind():
    infra = {
        "version": {"status": "unreachable", "failure": "refused"},
        "auth": {"status": "unreachable", "failure": "refused"},
    }
    with patch("ollama_scan.cli.infra_scan.run", return_value=infra):
        result = runner.invoke(app, ["scan", "--host", "http://localhost:9"])
    assert result.exit_code == 2
    assert "localhost:9" in result.output and "refused" in result.output


def test_skip_infra_still_probes_reachability():
    import requests

    with patch("ollama_scan.cli.requests.get", side_effect=requests.ConnectionError(ConnectionRefusedError(111, "x"))):
        with patch("ollama_scan.cli.model_verify.run") as mv:
            result = runner.invoke(app, ["scan", "--skip", "infra"])
    assert result.exit_code == 2
    mv.assert_not_called()


def test_single_module_commands_set_exit_codes():
    import requests

    with patch("ollama_scan.cli.infra_scan.run", return_value=UNREACHABLE_INFRA):
        assert runner.invoke(app, ["infra"]).exit_code == 2
    crit = {**REACHABLE_INFRA, "auth": {"status": "VULNERABLE", "scope": "beyond_loopback"}}
    with patch("ollama_scan.cli.infra_scan.run", return_value=crit):
        assert runner.invoke(app, ["infra"]).exit_code == 1
        assert runner.invoke(app, ["infra", "--fail-on", "never"]).exit_code == 0
    with patch("ollama_scan.cli.requests.get", side_effect=requests.ConnectionError("x")):
        assert runner.invoke(app, ["ssrf"]).exit_code == 2
    with patch("ollama_scan.cli.requests.get", return_value=object()):
        with patch("ollama_scan.cli.ssrf_probe.run", return_value={"probes": [{"result": "VULNERABLE"}]}):
            assert runner.invoke(app, ["ssrf"]).exit_code == 1


def test_loopback_only_open_ollama_is_not_critical():
    infra = {**REACHABLE_INFRA, "auth": {"status": "INFO", "scope": "loopback_only"}}
    assert _invoke(infra).exit_code == 0
