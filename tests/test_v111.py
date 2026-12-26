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
_REAL_PORT_EXPOSURE = infra_scan._check_port_exposure  # the autouse fixture below stubs the module attribute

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
    rows = {}
    for line in out.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and len(cells) == 2:
            rows[cells[0]] = cells[1]
    report.render(NO_DATA_FINDINGS, fmt="json", profile="general", meta={})
    doc = json.loads(capsys.readouterr().out)
    for name in ("infra_scan", "model_verify", "ssrf_probe", "agent_audit"):
        assert doc["module_status"][name]["assessment"] in ("none", "na"), name
        assert "OK" not in rows[name], (name, rows[name])
    assert rows["config_harden"] == "✅ OK"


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


EXPOSED_INFRA = {"auth": {"status": "VULNERABLE"}, "tls": {"status": "WARN"}}


def _run_harden(host, system, infra=EXPOSED_INFRA):
    with patch.object(config_harden.platform, "system", return_value=system), patch.object(
        config_harden, "_check_binding", return_value={"status": "ok", "detail": "d"}
    ):
        return config_harden.run(host, infra=infra)


def test_windows_hides_linux_blocks(capsys):
    out = _run_harden("http://localhost:11434", "Windows")
    text = capsys.readouterr().out
    assert out["platform"] == "windows"
    assert "systemd" not in text.lower() and "ufw" not in text.lower()
    assert "Windows:" in text and "reverse_proxy" in text
    assert out["templates"] == ["caddy_reverse_proxy", "nginx_reverse_proxy", "traefik_reverse_proxy", "windows_note", "container_note"]


def test_linux_hides_windows_note(capsys):
    out = _run_harden("http://localhost:11434", "Linux")
    text = capsys.readouterr().out
    assert "systemd" in text.lower() and "ufw" in text.lower()
    assert "Windows:" not in text
    assert out["templates"] == ["systemd_unit", "caddy_reverse_proxy", "nginx_reverse_proxy", "traefik_reverse_proxy", "ufw_rules", "container_note"]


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


# ---------------------------------------------------------------------------
# B10 — the Caddy template must not itself listen on all interfaces
# ---------------------------------------------------------------------------


def _directives(text):
    """Non-comment lines of a Caddyfile snippet."""
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def test_caddy_template_binds_to_loopback_as_a_directive():
    lines = _directives(config_harden.caddy_reverse_proxy(11434, 11435))
    assert "bind 127.0.0.1 ::1" in lines  # a real directive, not a comment
    assert "admin off" in lines
    assert ":11434 {" in lines  # port-only site: every Host name is authenticated
    assert "@authorized {" in lines and "handle @authorized {" in lines
    assert 'respond "Unauthorized" 401' in lines
    assert not any(ln.startswith("@unauthorized") for ln in lines)  # positive match, not negative
    assert "reverse_proxy 127.0.0.1:11435" in lines
    assert not any(ln.startswith("tls") for ln in lines)


def test_caddy_exposed_variant_has_tls_and_no_bind():
    text = config_harden.caddy_reverse_proxy(11434, 11435, expose=True)
    lines = _directives(text)
    assert not any(ln.startswith("bind") for ln in lines)
    assert "tls internal" in lines
    assert "firewall" in text


def test_caddy_token_comes_from_env_not_inline():
    assert "{env.PROXY_TOKEN}" in config_harden.caddy_reverse_proxy(1, 2)


def _caddy_binary():
    import glob, os, shutil
    found = shutil.which("caddy")
    if found:
        return found
    pattern = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\CaddyServer.Caddy*\caddy.exe")
    hits = glob.glob(pattern)
    return hits[0] if hits else None


@pytest.mark.skipif(_caddy_binary() is None, reason="caddy not installed; template not validated")
@pytest.mark.parametrize("expose", [False, True])
def test_caddy_template_passes_caddy_validate(tmp_path, expose):
    import subprocess
    cf = tmp_path / "Caddyfile"
    cf.write_text(config_harden.caddy_reverse_proxy(11434, 11435, expose), encoding="utf-8")
    res = subprocess.run([_caddy_binary(), "validate", "--config", str(cf), "--adapter", "caddyfile"],
                         capture_output=True, text=True, env={**__import__("os").environ, "PROXY_TOKEN": "x"})
    assert res.returncode == 0, res.stderr


def test_windows_note_does_not_claim_firewall_filters_loopback():
    note = config_harden.windows_note(11434, 11435)
    assert "netsh" not in note and "does not filter loopback" not in note and "bind 127.0.0.1 ::1" in note


# ---------------------------------------------------------------------------
# B6 extension — remediation only when something triggered it
# ---------------------------------------------------------------------------

CLEAN_INFRA = {"auth": {"status": "ok"}, "tls": {"status": "INFO"}}


def test_no_remediation_on_clean_protected_loopback_scan(capsys):
    out = _run_harden("http://localhost:11434", "Linux", CLEAN_INFRA)
    text = capsys.readouterr().out
    assert "No hardening actions required for the assessed checks" in text
    assert "systemd" not in text.lower() and "reverse_proxy" not in text
    assert out["templates"] == [] and out["remediation"] == []


def test_remediation_names_its_trigger(capsys):
    out = _run_harden("http://localhost:11434", "Linux", {"auth": {"status": "VULNERABLE"}, "tls": {"status": "INFO"}})
    assert out["remediation"] == ["authentication posture needs attention"]
    assert "triggered by" in capsys.readouterr().out


def test_vulnerable_binding_triggers_remediation(capsys):
    with patch.object(config_harden, "_check_binding", return_value={"status": "VULNERABLE", "detail": "d"}), patch.object(
        config_harden.platform, "system", return_value="Linux"
    ):
        out = config_harden.run("http://localhost:11434", infra=CLEAN_INFRA)
    assert "port reachable beyond loopback" in out["remediation"]
    assert out["templates"]


def test_exposed_variant_used_for_remote_target(capsys):
    _run_harden("http://10.0.0.5:11434", "Linux")
    assert "tls internal" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# SSRF — only an Ollama-shaped error is evidence
# ---------------------------------------------------------------------------


def test_ssrf_html_with_dialog_is_not_vulnerable(front_end):
    from ollama_scan.modules import ssrf_probe
    out = ssrf_probe.run(front_end("html"))
    assert all(p["result"] == "unknown" for p in out["probes"])
    assert out["status"] == "NOT_ASSESSED"
    assert report._severity({"ssrf_probe": out}) == "INFO"


def test_ssrf_dialog_keyword_in_html_body_directly():
    from unittest.mock import MagicMock
    from ollama_scan.modules.ssrf_probe import _probe_pull_endpoint
    r = MagicMock()
    r.status_code = 200
    r.content = b"<div role='dialog'>"
    r.headers = {}
    r.json.side_effect = ValueError("x")
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=r):
        assert _probe_pull_endpoint("http://h", "p")["result"] == "unknown"


@pytest.mark.parametrize("mode", ["empty", "html", "text", "json_no_models"])
def test_ssrf_non_ollama_400_is_not_ok(front_end, mode):
    from unittest.mock import MagicMock
    from ollama_scan.modules.ssrf_probe import _probe_pull_endpoint
    r = MagicMock()
    r.status_code = 400
    r.content = FRONT_ENDS[mode][1] or b""
    r.headers = {}
    r.json.side_effect = ValueError("x") if mode in ("empty", "html", "text") else None
    r.json.return_value = {"hello": "world"}
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=r):
        assert _probe_pull_endpoint("http://h", "p")["result"] == "unknown"


def test_ssrf_real_ollama_error_shape_is_ok_and_dial_error_is_vulnerable():
    from unittest.mock import MagicMock
    from ollama_scan.modules.ssrf_probe import _probe_pull_endpoint
    ok = MagicMock(status_code=400)
    ok.json.return_value = {"error": "invalid model name"}  # captured from a real Ollama
    bad = MagicMock(status_code=500)
    bad.json.return_value = {"error": "pull model manifest: dial tcp 127.0.0.1:1: connect: connection refused"}
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=ok):
        assert _probe_pull_endpoint("http://h", "p")["result"] == "ok"
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=bad):
        assert _probe_pull_endpoint("http://h", "p")["result"] == "VULNERABLE"


# ---------------------------------------------------------------------------
# B8 — OWASP section lists only what applies to this scan
# ---------------------------------------------------------------------------

PROTECTED_CLEAN = {
    "infra_scan": {"version": {"status": "ok", "version": "0.30.5"}, "auth": {"status": "ok", "scope": "loopback_only", "challenge": True},
                   "tls": {"status": "INFO"}, "cves": [], "port_exposure": [], "scope": {"scope": "loopback_only"}},
    "model_verify": {"models": ["m"], "findings": [], "sha256_results": [{"status": "BASELINE_MATCH"}], "cve_results": []},
    "ssrf_probe": {"probes": [{"result": "ok"}]},
    "agent_audit": {"running_models": ["m"], "tool_audit": {"status": "CLEAN"},
                    "inter_agent_trust": {"status": "CLEAN"}, "injection_surface": {"status": "CLEAN"}},
    "config_harden": {"binding": {"status": "ok"}},
}
OPEN_BEYOND = {
    **PROTECTED_CLEAN,
    "infra_scan": {"version": {"status": "ok"}, "auth": {"status": "VULNERABLE", "scope": "beyond_loopback"},
                   "tls": {"status": "WARN"}, "cves": [], "port_exposure": [], "scope": {"scope": "beyond_loopback"}},
}
UNAUTH_TEXT = "Unauthenticated API = any caller"


def test_owasp_omitted_on_clean_protected_scan(capsys):
    report.render(PROTECTED_CLEAN, fmt="markdown", meta={})
    out = capsys.readouterr().out
    assert UNAUTH_TEXT not in out and "Plaintext HTTP exposes" not in out
    # LLM03 stays after a clean agent audit, as a scope statement rather than a finding (v1.2.4)
    assert "Excessive Agency (assessed within Ollama-visible scope only)" in out
    assert "Agents with unrestricted tool access" not in out


def test_owasp_present_on_open_beyond_loopback_scan(capsys):
    report.render(OPEN_BEYOND, fmt="markdown", meta={})
    out = capsys.readouterr().out
    assert UNAUTH_TEXT in out and "Plaintext HTTP exposes" in out
    assert "Sensitive Information Disclosure" in out
    assert "Agents with unrestricted tool access" not in out


def test_owasp_html_conditional(tmp_path):
    clean, bad = tmp_path / "c.html", tmp_path / "b.html"
    report.render(PROTECTED_CLEAN, fmt="html", report_file=str(clean), meta={})
    report.render(OPEN_BEYOND, fmt="html", report_file=str(bad), meta={})
    assert UNAUTH_TEXT not in clean.read_text(encoding="utf-8")
    assert UNAUTH_TEXT in bad.read_text(encoding="utf-8")


def test_owasp_json_and_not_assessed_labelled(capsys):
    report.render(NO_DATA_FINDINGS, fmt="json", meta={})
    doc = json.loads(capsys.readouterr().out)
    states = {e["name"]: e["state"] for e in doc["owasp"]}
    # Checks with no usable data are labelled not assessed, never presented as detected issues.
    assert states["Unauthenticated API"] == states["SSRF via /api/pull"] == "not_assessed"
    assert states["Supply Chain"] == states["Excessive Agency"] == "not_assessed"
    assert states["Sensitive Information Disclosure"] == "triggered"  # plaintext HTTP beyond loopback really was observed


def test_owasp_not_assessed_markdown_wording(capsys):
    report.render(NO_DATA_FINDINGS, fmt="markdown", meta={})
    out = capsys.readouterr().out
    assert "(not assessed)" in out and UNAUTH_TEXT not in out


def test_severity_drivers_shown(capsys):
    report.render(PROTECTED_CLEAN, fmt="markdown", meta={})
    assert "no findings above INFO" in capsys.readouterr().out
    report.render(OPEN_BEYOND, fmt="markdown", meta={})
    assert "unauthenticated API reachable beyond loopback" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# B9 — port-exposure wording follows the other port's scope
# ---------------------------------------------------------------------------


def _port_findings(scope):
    with patch.object(infra_scan, "_port_open", side_effect=lambda h, p: p == 11435), patch.object(
        target, "classify_scope", return_value={"scope": scope, "evidence": "e"}
    ):
        return _REAL_PORT_EXPOSURE("http://localhost:11434")


def test_alt_port_loopback_only_is_info_and_expected():
    (f,) = _port_findings("loopback_only")
    assert f["status"] == "INFO" and f["scope"] == "loopback_only"
    assert "expected behind an authenticating proxy" in f["detail"]
    assert "confirm it is intended and authenticated" not in f["detail"]


def test_alt_port_beyond_loopback_is_warn():
    (f,) = _port_findings("beyond_loopback")
    assert f["status"] == "WARN" and "must be authenticated or blocked" in f["detail"]


def test_alt_port_unknown_scope_is_info_with_hint():
    (f,) = _port_findings("unknown")
    assert f["status"] == "INFO" and "could not be determined" in f["detail"]


def test_alt_port_scope_probed_on_that_port():
    with patch.object(infra_scan, "_port_open", side_effect=lambda h, p: p == 11435), patch.object(
        target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "e"}
    ) as cs:
        _REAL_PORT_EXPOSURE("http://localhost:11434")
    cs.assert_called_once_with("http://localhost:11435")


# ---------------------------------------------------------------------------
# Compliance Not-assessed list agrees with the summary (CVE / port items)
# ---------------------------------------------------------------------------


def test_compliance_not_assessed_lists_cve_and_port_items():
    findings = {"infra_scan": {
        "version": {"status": "unreachable"}, "auth": {"status": "unreachable"}, "tls": {"status": "INFO"},
        "cves": [], "port_exposure": [], "scope": {"scope": "loopback_only"},
        "cve_check": {"status": "NOT_ASSESSED"}, "port_exposure_check": {"status": "NOT_ASSESSED"},
    }}
    flat = report._extract_compliance_findings(findings)
    assert flat["cve_lookup"] == "NOT_ASSESSED" and flat["port_exposure"] == "NOT_ASSESSED"
    from ollama_scan.modules.compliance_export import not_assessed_findings
    names = {n["finding"] for n in not_assessed_findings(flat)}
    assert {"cve_lookup", "port_exposure"} <= names


# ---------------------------------------------------------------------------
# Redirect to a login page
# ---------------------------------------------------------------------------


def test_redirect_is_flagged_as_likely_auth_front_end():
    from unittest.mock import MagicMock
    r = MagicMock(status_code=302)
    r.headers = {"Location": "/login"}
    with patch.object(infra_scan.requests, "get", return_value=r):
        out = infra_scan._check_auth("http://h:11434", scope="beyond_loopback")
    assert out["status"] == "unknown" and out["challenge"] == "redirect"
    assert "login" in out["detail"] and "/login" not in out["detail"]


@pytest.mark.parametrize("error", ["invalid dialog box", "cordial greeting required", "radial dialect not supported"])
def test_ssrf_json_error_containing_dial_substring_is_not_vulnerable(error):
    from unittest.mock import MagicMock
    from ollama_scan.modules.ssrf_probe import _probe_pull_endpoint
    for code in (200, 400, 500):
        r = MagicMock(status_code=code)
        r.json.return_value = {"error": error}
        with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=r):
            assert _probe_pull_endpoint("http://h", "p")["result"] != "VULNERABLE", (error, code)


def test_ssrf_genuine_dial_tcp_error_is_still_vulnerable():
    from unittest.mock import MagicMock
    from ollama_scan.modules.ssrf_probe import _probe_pull_endpoint
    r = MagicMock(status_code=500)
    r.json.return_value = {"error": "pull model manifest: Get \"http://127.0.0.1:1/v2/\": dial tcp 127.0.0.1:1: connect: connection refused"}
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=r):
        assert _probe_pull_endpoint("http://h", "p")["result"] == "VULNERABLE"
    r.json.return_value = {"error": "dial tcp 127.0.0.1:1: connect: connection refused"}
    with patch("ollama_scan.modules.ssrf_probe.requests.post", return_value=r):
        assert _probe_pull_endpoint("http://h", "p")["result"] == "VULNERABLE"
