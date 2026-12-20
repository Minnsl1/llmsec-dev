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
    infra = {**REACHABLE_INFRA, "auth": {"status": "VULNERABLE"}}
    assert _invoke(infra).exit_code == 1


def test_fail_on_never_exits_0_despite_findings():
    infra = {**REACHABLE_INFRA, "auth": {"status": "VULNERABLE"}}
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
    assert data["overall_severity"] == "LOW"
    assert "infra_scan" in data
