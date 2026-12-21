"""
v1.1.1 regressions from the live v1.1.0 test (B1-B6): a front end that answers
200 with a non-Ollama body, raw parser errors, coverage/summary agreement, TLS
vs scope, NOT_ASSESSED instead of CLEAN, and platform-aware remediation.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from ollama_scan.cli import app
from ollama_scan.modules import config_harden, infra_scan, report, target

runner = CliRunner()

TAGS = json.dumps({"models": []}).encode()
VERSION = json.dumps({"version": "0.30.5"}).encode()

# mode -> (content-type, body) served for every GET
FRONT_ENDS = {
    "empty": ("text/plain", b""),
    "html": ("text/html", b"<html><body>hello</body></html>"),
    "text": ("text/plain", b"not json at all"),
    "json_no_models": ("application/json", b'{"hello": "world"}'),
    "json_list": ("application/json", b"[1, 2, 3]"),
}


def _serve(handler_cls):
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    return server


@pytest.fixture(autouse=True)
def _no_network_probing():
    """Keep tests fast and deterministic: no probing of this machine's real interfaces."""
    with patch.object(target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "test"}),             patch.object(infra_scan, "_check_port_exposure", return_value=[]):
        yield


@pytest.fixture
def front_end():
    servers = []

    def make(mode):
        if mode == "ollama":
            def body_for(path):
                return "application/json", (VERSION if path == "/api/version" else TAGS)
        else:
            ctype, body = FRONT_ENDS[mode]

            def body_for(path):
                return ctype, body

        class H(BaseHTTPRequestHandler):
            server_version = "Caddy"
            sys_version = ""

            def _send(self):
                ctype, body = body_for(self.path)
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _send

            def log_message(self, *a):
                pass

        server = _serve(H)
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield make
    for s in servers:
        s.shutdown()


# ---------------------------------------------------------------------------
# B1 / B2 — a 200 that is not Ollama is never "unauthenticated Ollama"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", list(FRONT_ENDS))
@pytest.mark.parametrize("scope", ["beyond_loopback", "loopback_only", "unknown"])
def test_non_ollama_200_is_unexpected_not_vulnerable(front_end, mode, scope):
    host = front_end(mode)
    out = infra_scan._check_auth(host, scope=scope)
    assert out["status"] == "unknown"
    assert out["challenge"] == "unexpected"
    assert "not an Ollama response" in out["detail"]
    assert "Expecting value" not in json.dumps(out)


def test_empty_body_detail_mentions_length_and_server(front_end):
    out = infra_scan._check_auth(front_end("empty"), scope="beyond_loopback")
    assert "len=0" in out["detail"] and "Server: Caddy" in out["detail"]


def test_genuine_open_ollama_is_still_vulnerable(front_end):
    host = front_end("ollama")
    assert infra_scan._check_auth(host, scope="beyond_loopback")["status"] == "VULNERABLE"
    assert infra_scan._check_auth(host, scope="loopback_only")["status"] == "INFO"


@pytest.mark.parametrize("mode", list(FRONT_ENDS))
def test_version_invalid_body_has_no_parser_error(front_end, mode):
    out = infra_scan._check_version(front_end(mode))
    assert out["status"] == "unknown"
    assert out["challenge"] == "unexpected"
    assert "Expecting value" not in json.dumps(out)
    assert out["version"] is None


def test_version_reads_real_ollama(front_end):
    assert infra_scan._check_version(front_end("ollama")) == {"status": "ok", "version": "0.30.5"}


def test_every_module_survives_non_json_bodies(front_end):
    """No module may leak a parser error or crash on a 200 that is not Ollama."""
    from ollama_scan.modules import agent_audit, model_verify, ssrf_probe

    for mode in FRONT_ENDS:
        host = front_end(mode)
        results = [
            model_verify.run(host),
            ssrf_probe.run(host),
            agent_audit.run(host),
        ]
        blob = json.dumps(results, default=str)
        assert "Expecting value" not in blob and "Traceback" not in blob


@pytest.mark.parametrize("mode", ["empty", "html", "json_no_models"])
def test_scan_against_unmatched_host_front_end(front_end, mode):
    host = front_end(mode)
    with patch.object(infra_scan, "_lookup_cve", return_value=[]):
        result = runner.invoke(app, ["scan", "--host", host, "--output", "json", "--fail-on", "never"])
    doc = json.loads(result.stdout)
    assert doc["overall_severity"] != "CRITICAL"
    assert doc["infra_scan"]["auth"]["status"] == "unknown"
    assert doc["coverage"] == "partial"
    assert "Expecting value" not in result.output
    assert "VULNERABLE" not in json.dumps(doc["infra_scan"])
    # every module that assessed nothing is flagged the same way everywhere
    status = doc["module_status"]
    for name in ("infra_scan", "model_verify", "ssrf_probe", "agent_audit"):
        assert status[name]["assessment"] in ("none", "na"), name
    assert not any("critical" in r.lower() for r in doc["reasons"])


def test_open_ollama_end_to_end_stays_critical_when_beyond_loopback(front_end):
    host = front_end("ollama")
    with patch.object(infra_scan, "_lookup_cve", return_value=[]), patch.object(
        target, "classify_scope", return_value={"scope": "beyond_loopback", "evidence": "test"}
    ):
        result = runner.invoke(app, ["scan", "--host", host, "--output", "json", "--fail-on", "never",
                                     "--skip", "model", "--skip", "ssrf", "--skip", "agent", "--skip", "harden"])
    doc = json.loads(result.stdout)
    assert doc["infra_scan"]["auth"]["status"] == "VULNERABLE"
    assert doc["overall_severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# B3 — coverage, summary table, Not-assessed list share one source of truth
# ---------------------------------------------------------------------------

NO_DATA_FINDINGS = {
    "infra_scan": {
        "version": {"status": "unknown", "version": None, "challenge": "unexpected"},
        "auth": {"status": "unknown", "challenge": "unexpected", "scope": "beyond_loopback", "detail": "x"},
        "tls": {"status": "WARN"},
        "cves": [], "port_exposure": [], "scope": {"scope": "beyond_loopback"},
    },
    "model_verify": {"status": "NOT_APPLICABLE", "reason": "No models present; model checks not applicable",
                     "models": [], "findings": [], "sha256_results": [], "cve_results": []},
    "ssrf_probe": {"probes": [{"result": "unknown"}, {"result": "unknown"}, {"result": "unknown"}]},
    "agent_audit": {"status": "NOT_APPLICABLE", "reason": "No running models; agent checks not applicable",
                    "tool_audit": {"status": "SKIPPED"}, "inter_agent_trust": {"status": "SKIPPED"},
                    "injection_surface": {"status": "SKIPPED"}},
    "config_harden": {"binding": {"status": "ok"}},
}


def test_no_data_modules_are_never_ok_and_coverage_is_partial():
    cov = report.coverage(NO_DATA_FINDINGS)
    assert cov["coverage"] == "partial"
    for name in ("infra_scan", "model_verify", "ssrf_probe", "agent_audit"):
        assert any(r.startswith(f"{name}:") for r in cov["reasons"]), name
        assert "✅" not in report._module_label(NO_DATA_FINDINGS[name], name)
    assert "No models present; model checks not applicable" in report._module_label(NO_DATA_FINDINGS["model_verify"])


def test_compliance_flat_findings_agree_with_summary():
    flat = report._extract_compliance_findings(NO_DATA_FINDINGS)
    for key in ("auth_posture", "ssrf", "template_injection", "tool_schema", "inter_agent_trust", "injection_surface"):
        assert flat[key] == "NOT_ASSESSED", key
    assert "network_exposure" not in flat  # an unrecognised front end is not rated as exposed Ollama


def test_markdown_and_json_agree(capsys):
    sev = report.render(NO_DATA_FINDINGS, fmt="markdown", profile="general", meta={})
    out = capsys.readouterr().out
    assert sev != "CRITICAL"
    assert "Coverage:** partial" in out
    assert "✅ OK" not in out.split("OWASP")[0].replace("config_harden | ✅ OK", "")


def test_json_carries_module_status(capsys):
    report.render(NO_DATA_FINDINGS, fmt="json", profile="general", meta={})
    doc = json.loads(capsys.readouterr().out)
    assert doc["coverage"] == "partial"
    assert doc["module_status"]["model_verify"]["assessment"] == "na"
    assert doc["module_status"]["ssrf_probe"]["assessment"] == "none"


def test_html_shows_coverage(tmp_path):
    f = tmp_path / "r.html"
    report.render(NO_DATA_FINDINGS, fmt="html", report_file=str(f), meta={})
    html = f.read_text(encoding="utf-8")
    assert "Coverage:</strong> partial" in html
    assert html.count("✅") == 1  # only config_harden, whose templates need no target data


def test_fully_assessed_scan_is_full():
    findings = {
        "infra_scan": {"version": {"status": "ok"}, "auth": {"status": "ok"}, "tls": {"status": "ok"},
                       "cves": [], "port_exposure": [], "scope": {"scope": "loopback_only"}},
        "model_verify": {"models": ["a"], "findings": [], "sha256_results": [], "cve_results": []},
        "ssrf_probe": {"probes": [{"result": "ok"}]},
        "agent_audit": {"running_models": ["a"], "tool_audit": {"status": "CLEAN"}},
        "config_harden": {"binding": {"status": "ok"}},
    }
    assert report.coverage(findings)["coverage"] == "full"


def test_ssrf_all_unknown_is_not_assessed(front_end):
    from ollama_scan.modules import ssrf_probe
    out = ssrf_probe.run(front_end("empty"))
    assert out["status"] == "NOT_ASSESSED"


# ---------------------------------------------------------------------------
# B4 — TLS consumes scope; scope row carries its own severity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scope,status", [
    ("loopback_only", "INFO"), ("beyond_loopback", "WARN"), ("unknown", "WARN"), (None, "INFO"),
])
def test_tls_plaintext_loopback_target_follows_scope(scope, status):
    assert infra_scan._check_tls("http://localhost:11434", scope)["status"] == status


def test_tls_remote_plaintext_still_warns():
    assert infra_scan._check_tls("http://10.0.0.5:11434", "beyond_loopback")["status"] == "WARN"


def test_tls_https_ok():
    assert infra_scan._check_tls("https://x:443", "beyond_loopback")["status"] == "ok"


def test_plaintext_beyond_loopback_raises_medium():
    findings = {"infra_scan": {"auth": {"status": "ok", "scope": "beyond_loopback"},
                               "tls": {"status": "WARN"}, "scope": {"scope": "beyond_loopback"}}}
    assert report._severity(findings) == "MEDIUM"


def test_scope_severity_in_infra_result(front_end):
    host = front_end("ollama")
    with patch.object(infra_scan, "_lookup_cve", return_value=[]), patch.object(
        target, "classify_scope", return_value={"scope": "beyond_loopback", "evidence": "e"}
    ):
        out = infra_scan.run(host)
    assert out["scope"]["severity"] == "WARN"
    assert out["tls"]["status"] == "WARN"


# ---------------------------------------------------------------------------
# B5 — missing data is NOT_ASSESSED, never CLEAN
# ---------------------------------------------------------------------------


def test_cve_check_not_assessed_without_version(front_end, capsys):
    with patch.object(infra_scan, "_lookup_cve", return_value=[]):
        out = infra_scan.run(front_end("empty"))
    assert out["cve_check"]["status"] == "NOT_ASSESSED"
    table = capsys.readouterr().out
    assert "NOT_ASSESSED" in table
    assert "CLEAN" not in table.split("CVEs")[1].split("Port Exposure")[0]


def test_cve_check_absent_when_version_known(front_end):
    with patch.object(infra_scan, "_lookup_cve", return_value=[]):
        out = infra_scan.run(front_end("ollama"))
    assert "cve_check" not in out


def test_port_exposure_not_assessed_when_unreachable(capsys):
    down = {"status": "unreachable", "version": None, "failure": "refused", "detail": "refused"}
    with patch.object(infra_scan, "_check_version", return_value=down), patch.object(
        infra_scan, "_check_auth", return_value={"status": "unreachable", "detail": "refused"}
    ), patch.object(infra_scan, "_lookup_cve", return_value=[]):
        out = infra_scan.run("http://127.0.0.1:9")
    assert out["port_exposure_check"]["status"] == "NOT_ASSESSED"
    assert "CLEAN" not in capsys.readouterr().out.split("Port Exposure")[1]


# ---------------------------------------------------------------------------
# B6 — platform-aware remediation, ports from the observed target
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("system,expected", [("Windows", "windows"), ("Linux", "linux"), ("Darwin", "macos")])
def test_detect_platform_loopback_uses_local_os(system, expected):
    with patch.object(config_harden.platform, "system", return_value=system):
        assert config_harden.detect_platform("http://localhost:11434") == expected


def test_detect_platform_remote_is_unknown():
    assert config_harden.detect_platform("http://10.1.2.3:11434") == "unknown"


def test_ports_derived_from_target():
    assert config_harden.front_and_upstream_ports("http://localhost:8123") == (8123, 8124)
    assert config_harden.front_and_upstream_ports("http://localhost") == (11434, 11435)
    assert config_harden.front_and_upstream_ports("https://example.org") == (443, 444)
    assert config_harden.front_and_upstream_ports("http://h:65535") == (65535, 65534)


def _run_harden(host, system):
    with patch.object(config_harden.platform, "system", return_value=system), patch.object(
        config_harden, "_check_binding", return_value={"status": "ok", "detail": "d"}
    ):
        return config_harden.run(host)


def test_windows_hides_linux_blocks(capsys):
    out = _run_harden("http://localhost:11434", "Windows")
    text = capsys.readouterr().out
    assert out["platform"] == "windows"
    assert "systemd" not in text.lower() and "ufw" not in text.lower()
    assert "Windows:" in text and "reverse_proxy" in text
    assert out["templates"] == ["caddy_reverse_proxy", "windows_note"]


def test_linux_hides_windows_note(capsys):
    out = _run_harden("http://localhost:11434", "Linux")
    text = capsys.readouterr().out
    assert "systemd" in text.lower() and "ufw" in text.lower()
    assert "Windows:" not in text
    assert out["templates"] == ["systemd_unit", "caddy_reverse_proxy", "ufw_rules"]


def test_remediation_uses_observed_port_not_hardcoded(capsys):
    out = _run_harden("http://localhost:9000", "Linux")
    text = capsys.readouterr().out
    assert out["ports"] == {"front": 9000, "upstream_suggested": 9001}
    assert "11434" not in text and "11435" not in text
    assert ":9000" in text and "127.0.0.1:9001" in text


def test_remote_target_shows_both_with_notice(capsys):
    out = _run_harden("http://10.0.0.5:11434", "Linux")
    text = capsys.readouterr().out
    assert out["platform"] == "unknown"
    assert "platform could not be determined" in text
    assert "Windows:" in text and "systemd" in text.lower()


def test_caddy_template_warns_about_host_matching():
    assert "Host" in config_harden.caddy_reverse_proxy(11434, 11435)
