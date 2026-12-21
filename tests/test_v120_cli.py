"""v1.2.0: --version (C7), ASCII fallback (C6), hostname consistency (B7)."""
from __future__ import annotations

import re
import io
import os
import shutil
import subprocess
import sys
import tomllib
import zipfile
from importlib import metadata
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests
from typer.testing import CliRunner

import ollama_scan
from ollama_scan import console_encoding
from ollama_scan.cli import app
from ollama_scan.modules import config_harden, infra_scan, report

from tests.conftest import REAL_HOSTNAME_CHECK

runner = CliRunner()
ROOT = Path(__file__).parent.parent
PROJECT_VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


# ---------------------------------------------------------------------------
# C7 — --version
# ---------------------------------------------------------------------------


def test_every_version_string_agrees():
    assert ollama_scan.__version__ == PROJECT_VERSION == metadata.version("ollama-scan") == "1.2.2"
    from ollama_scan import cli
    with cli.console.capture() as capture:
        cli._banner()
    assert f"v{PROJECT_VERSION}" in capture.get()


@pytest.mark.parametrize("args", [["--version"], ["-V"], ["--version", "scan", "--fail-on", "bogus"],
                                  ["--version", "scan", "--offline"]])
def test_version_flag_exits_before_anything_else(args):
    boom = MagicMock(side_effect=AssertionError("no network for --version"))
    with patch.object(requests, "get", boom), patch.object(requests, "post", boom):
        result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert result.output == f"ollama-scan {PROJECT_VERSION}\n"
    boom.assert_not_called()


def test_version_in_help():
    # CI forces colour, which puts escape codes inside option names
    assert "--version" in re.sub(r"\x1b\[[0-9;]*m", "", runner.invoke(app, ["--help"]).output)


def test_version_falls_back_without_package_metadata():
    with patch.object(metadata, "version", side_effect=metadata.PackageNotFoundError):
        assert ollama_scan.get_version() == ollama_scan.__version__


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv not installed; wheel not built")
def test_version_from_a_built_wheel(tmp_path):
    subprocess.run([shutil.which("uv"), "build", "--wheel", "--out-dir", str(tmp_path / "dist")],
                   cwd=ROOT, check=True, capture_output=True)
    (wheel,) = (tmp_path / "dist").glob("*.whl")
    site = tmp_path / "site"
    zipfile.ZipFile(wheel).extractall(site)
    res = subprocess.run(
        [sys.executable, "-c",
         "import ollama_scan, sys; print(ollama_scan.__file__, file=sys.stderr); "
         "from ollama_scan.cli import app; app()", "--version"],
        cwd=tmp_path, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(site)})
    assert res.returncode == 0, res.stderr
    assert str(site) in res.stderr  # the wheel's copy ran, not the checkout
    assert res.stdout.strip() == f"ollama-scan {PROJECT_VERSION}"


# ---------------------------------------------------------------------------
# C6 — ASCII output for legacy Windows pipes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("platform,isatty,codepage,expected", [
    ("win32", False, 437, True),
    ("win32", False, 850, True),
    ("win32", False, 65001, False),
    ("win32", False, 0, False),
    ("win32", True, 437, False),   # interactive console: leave it alone
    ("linux", False, 437, False),
])
def test_auto_ascii_only_for_legacy_windows_pipes(platform, isatty, codepage, expected):
    assert console_encoding.should_use_ascii(None, platform=platform, isatty=isatty, codepage=codepage) is expected


def test_explicit_choice_wins():
    assert console_encoding.should_use_ascii(True, platform="linux", isatty=True, codepage=65001) is True
    assert console_encoding.should_use_ascii(False, platform="win32", isatty=False, codepage=437) is False


def test_ascii_stream_output_is_pure_ascii_and_readable():
    buffer = io.StringIO()
    stream = console_encoding.AsciiStream(buffer)
    stream.write("┌─┬─┐│ ✅ OK — a → b ⚠ ➖ ◐ … ✗ 🔐 é")
    text = buffer.getvalue()
    assert text.isascii()
    for piece in ("+-+-+|", "[OK] OK - a -> b", "[!]", "...", "?"):
        assert piece in text


def test_ascii_flag_makes_a_run_pure_ascii():
    result = runner.invoke(app, ["--ascii", "harden", "--host", "http://10.255.255.1:11434"])
    assert result.output.isascii()


# ---------------------------------------------------------------------------
# B7 — the front end must answer the same on every loopback name
# ---------------------------------------------------------------------------


def _answers(codes):
    """requests.get fake: hostname -> status code, or None for 'nothing listening'."""
    def get(url, **kw):
        assert "headers" not in kw, "alternate probes must be anonymous"
        assert kw["allow_redirects"] is False
        host = url.split("//")[1].rsplit(":", 1)[0]
        if codes.get(host) is None:
            raise requests.ConnectionError("refused")
        return MagicMock(status_code=codes[host])
    return get


def _check(codes, host="http://localhost:11434"):
    with patch.object(infra_scan.requests, "get", side_effect=_answers(codes)):
        return REAL_HOSTNAME_CHECK(host)


def test_the_caddy_incident_is_a_warning():
    out = _check({"localhost": 200, "127.0.0.1": 401, "[::1]": 200})
    assert out["status"] == "WARN"
    assert "inconsistently across hostnames" in out["detail"]
    assert out["observed"] == {"localhost": 200, "127.0.0.1": 401, "[::1]": 200}


def test_same_answer_everywhere_is_ok_and_a_missing_listener_is_ignored():
    assert _check({"localhost": 401, "127.0.0.1": 401, "[::1]": None})["status"] == "ok"


def test_single_answer_cannot_be_compared():
    assert _check({"127.0.0.1": 401})["status"] == "NOT_APPLICABLE"


def test_remote_target_is_not_probed_on_loopback():
    get = MagicMock()
    with patch.object(infra_scan.requests, "get", get):
        assert REAL_HOSTNAME_CHECK("http://10.0.0.5:11434") is None
    get.assert_not_called()


def test_inconsistency_reaches_severity_summary_and_remediation(capsys):
    infra = {"auth": {"status": "ok", "scope": "loopback_only"}, "tls": {"status": "INFO"},
             "version": {"status": "challenged"}, "cves": [], "port_exposure": [],
             "hostname_consistency": {"status": "WARN", "detail": "x"}}
    sev, reasons = report._severity_with_reasons({"infra_scan": infra})
    assert sev == "MEDIUM" and "hostnames" in reasons[0]
    assert "Issues Found" in report._module_label(infra, "infra_scan")
    assert "front end answers inconsistently across hostnames" in config_harden._remediation_triggers(
        {"status": "ok"}, infra)


def test_infra_run_includes_the_hostname_check(capsys):
    finding = {"status": "WARN", "detail": "front end answers inconsistently across hostnames", "observed": {}}
    with patch.object(infra_scan, "_check_hostname_consistency", return_value=finding), \
         patch.object(infra_scan, "_check_version", return_value={"status": "challenged", "version": None}), \
         patch.object(infra_scan, "_check_auth", return_value={"status": "ok", "detail": "d"}), \
         patch.object(infra_scan, "_check_port_exposure", return_value=[]), \
         patch.object(infra_scan.target, "classify_scope",
                      return_value={"scope": "loopback_only", "evidence": "e"}):
        out = infra_scan.run("http://localhost:11434")
    assert out["hostname_consistency"] == finding
    assert "Hostnames" in capsys.readouterr().out
