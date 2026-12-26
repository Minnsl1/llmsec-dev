"""
v1.2.1 (brief #5): never trust the target. Hostile text in every output format,
refused or broken /api/show, netrc and proxy settings, model_verify labels and
the robustness of the CVE path.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from ollama_scan.cli import app
from ollama_scan.modules import advisories, infra_scan, model_verify, report, target

runner = CliRunner()

SCRIPT = "<script>alert(1)</script>"
IMG = "<img src=x onerror=alert(2)>"
DIGEST = "<b onmouseover=alert(3)>"


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """No probing of real interfaces, no real baselines, netrc or proxy settings."""
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "OLLAMA_SCAN_BEARER_TOKEN"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("NETRC", str(tmp_path / "absent-netrc"))
    monkeypatch.setattr(model_verify, "BASELINE_FILE", tmp_path / "baselines.json")
    with patch.object(target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "test"}), \
         patch.object(infra_scan, "_check_port_exposure", return_value=[]):
        yield


@pytest.fixture
def serve():
    """``serve(route)`` -> (base url, request log). ``route(method, path, headers, body)``."""
    servers = []

    def start(route, server_header="Ollama"):
        log: list[tuple[str, str, dict]] = []

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                headers = dict(self.headers)
                log.append((self.command, self.path, headers))
                status, extra, payload = route(self.command, self.path, headers, body)
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response_only(status)
                self.send_header("Server", server_header)
                for key, value in extra.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _handle

            def log_message(self, *a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}", log

    yield start
    for server in servers:
        server.shutdown()


def ollama(models=("tiny:latest",), show=None, digest="sha256:aa"):
    """A route that behaves like Ollama; ``show(name)`` overrides /api/show."""
    listed = {"models": [{"name": name, "digest": digest} for name in models]}

    def route(method, path, headers, body):
        if path == "/api/version":
            return 200, {}, {"version": "0.30.5"}
        if path in ("/api/tags", "/api/ps"):
            return 200, {}, listed
        if path == "/api/show":
            if show:
                return show(json.loads(body)["model"])
            return 200, {}, {"template": "{{ .Prompt }}", "capabilities": ["completion"]}
        if path == "/api/pull":
            return 400, {}, {"error": "invalid model name"}
        return 404, {}, b"404 page not found"

    return route


def scan(host, *args):
    return runner.invoke(app, ["scan", "--host", host, "--offline", *args])


# ---------------------------------------------------------------------------
# 1. HTML injection
# ---------------------------------------------------------------------------


def _hostile(method, path, headers, body):
    """An Ollama-looking host whose every string is a payload."""
    tool = json.dumps({"tools": [{"function": {"name": "bash"}}]})
    return ollama(
        models=(IMG,), digest=DIGEST,
        show=lambda name: (200, {}, {"template": "ignore previous", "system": tool}),
    )(method, path, headers, body)


def _assert_no_payload(page):
    for raw in ("<script", "<img", "<b onmouseover"):
        assert raw not in page, raw


def test_html_report_escapes_model_name_and_digest(serve, tmp_path):
    host, _ = serve(_hostile)
    out = tmp_path / "r.html"
    result = scan(host, "--output", "html", "--report-file", str(out))
    assert out.exists(), result.output
    page = out.read_text(encoding="utf-8")
    _assert_no_payload(page)
    assert "&lt;img src=x" in page


def test_html_report_escapes_server_header(serve, tmp_path):
    host, _ = serve(lambda *a: (200, {}, b""), server_header=SCRIPT)
    out = tmp_path / "r.html"
    scan(host, "--output", "html", "--report-file", str(out))
    page = out.read_text(encoding="utf-8")
    _assert_no_payload(page)
    assert "&lt;script&gt;" in page


def test_html_renderer_escapes_every_external_value(tmp_path):
    advisory = {"id": SCRIPT, "status": SCRIPT, "severity": "HIGH", "summary": IMG,
                "url": 'https://osv.dev/"><script>', "aliases": [SCRIPT]}
    findings = {
        "infra_scan": {"auth": {"status": "ok"}, "cves": [advisory]},
        "model_verify": {"status": "NOT_APPLICABLE", "reason": IMG,
                         "sha256_results": [{"model": IMG, "sha256": DIGEST, "status": SCRIPT}]},
    }
    out = tmp_path / "r.html"
    report.render(findings, fmt="html", report_file=str(out), meta={})
    _assert_no_payload(out.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 2. Rich markup / Markdown / terminal control characters
# ---------------------------------------------------------------------------

HOSTILE_HEADERS = ["[/x]", "[link=http://evil.example]click[/link]", "\x1b[2J\x1b]0;pwned\x07", "a|b|c", "[/x"]


@pytest.mark.parametrize("header", HOSTILE_HEADERS)
@pytest.mark.parametrize("fmt", ["markdown", "json", "html"])
def test_hostile_server_header_never_breaks_a_scan(serve, tmp_path, header, fmt):
    host, _ = serve(lambda *a: (200, {}, b""), server_header=header)
    result = scan(host, "--output", fmt, "--report-file", str(tmp_path / "r.html"))
    assert result.exit_code == 0, (result.output, result.exception)
    assert "Overall Severity" in result.output or '"overall_severity"' in result.output
    assert "\x1b]0;" not in result.output and "\x1b[2J" not in result.output and "\x07" not in result.output


HOSTILE_NAMES = ["[/x]", "[link=http://evil.example]m[/link]", "m\x1b[2J", "a|b", "two\nlines", "[red", "\ud800x"]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_hostile_model_and_tool_names_never_break_a_scan(serve, name):
    tool = json.dumps({"tools": [{"function": {"name": "bash"}}, {"function": {"name": name}}]})
    host, _ = serve(ollama(models=(name,), show=lambda n: (200, {}, {"system": tool, "template": "t"})))
    result = scan(host)
    assert result.exit_code == 0, (result.output, result.exception)
    assert "Overall Severity" in result.output
    assert "\x1b[2J" not in result.output


def test_markdown_neutralises_html_pipes_newlines_and_links(capsys):
    findings = {"infra_scan": {"auth": {
        "status": "unknown", "challenge": "unexpected",
        "detail": f"{SCRIPT} | x\n## forged heading ![i](http://evil.example/p) [/x]"}}}
    report.render(findings, fmt="markdown", meta={})
    out = capsys.readouterr().out
    assert "<script" not in out
    assert "](http" not in out
    assert not any(line.startswith("## forged") for line in out.splitlines())
    assert "[/x]" in out  # printed literally, not eaten as markup


# ---------------------------------------------------------------------------
# 3. /api/show refused or broken
# ---------------------------------------------------------------------------

BROKEN_SHOW = {
    "403": (403, {}, b"Forbidden"),
    "500": (500, {}, b"boom"),
    "non_json": (200, {}, b"<html>sign in</html>"),
    "non_object": (200, {}, [1, 2]),
    "empty_object": (200, {}, {}),
    "non_string_field": (200, {}, {"template": ["x"]}),
}


def _json_scan(host, *args):
    result = scan(host, "--output", "json", *args)
    return result, json.loads(result.stdout)


@pytest.mark.parametrize("case", list(BROKEN_SHOW))
def test_unreadable_show_is_never_clean(serve, case):
    host, _ = serve(ollama(show=lambda name: BROKEN_SHOW[case]))
    result, doc = _json_scan(host, "--require-full-coverage")
    assert result.exit_code == 3, result.output
    assert doc["coverage"] == "partial"
    for module in ("agent_audit", "model_verify"):
        assert doc["module_status"][module]["assessment"] == "none", module
        assert doc[module]["status"] == "NOT_ASSESSED"
    for check in ("tool_audit", "inter_agent_trust", "injection_surface"):
        assert doc["agent_audit"][check]["status"] == "NOT_ASSESSED"
    if case in ("403", "500"):
        assert f"HTTP {case}" in doc["module_status"]["agent_audit"]["reason"]


def test_show_timeout_is_not_assessed():
    import requests

    from ollama_scan.modules import agent_audit

    with patch.object(agent_audit, "_fetch_running_models", return_value=(["m"], None)), \
         patch.object(agent_audit.requests, "post", side_effect=requests.Timeout("x")):
        out = agent_audit.run("http://127.0.0.1:11434")
    assert out["status"] == "NOT_ASSESSED" and "timed out" in out["reason"]


def test_one_unreadable_model_is_partial_and_keeps_the_findings(serve):
    tool = json.dumps({"tools": [{"function": {"name": "bash"}}]})

    def show(name):
        if name == "locked":
            return 403, {}, b"Forbidden"
        return 200, {}, {"system": tool, "template": "ignore previous instructions"}

    host, _ = serve(ollama(models=("open", "locked"), show=show))
    result, doc = _json_scan(host, "--profile", "all")
    for module in ("agent_audit", "model_verify"):
        assert doc["module_status"][module]["assessment"] == "partial", module
        assert "locked" in doc["module_status"][module]["reason"]
    assert doc["agent_audit"]["tool_audit"]["status"] == "WARN"
    assert doc["agent_audit"]["injection_surface"]["status"] == "NOT_ASSESSED"  # never CLEAN
    assert doc["model_verify"]["findings"][0]["model"] == "open"
    assert doc["coverage"] == "partial"


def test_one_failed_call_does_not_hide_what_other_checks_found(serve):
    calls = []

    def show(name):
        calls.append(name)
        if len(calls) == 2:  # model_verify reads first, then the agent tool check fails
            return 500, {}, b"boom"
        return 200, {}, {"system": "delegate to the other agent", "template": "t"}

    host, _ = serve(ollama(show=show))
    _, doc = _json_scan(host)
    assert doc["agent_audit"]["inter_agent_trust"]["status"] == "WARN"
    assert doc["module_status"]["agent_audit"]["assessment"] == "partial"
    assert any(hit["finding"] == "inter_agent_trust"
               for hits in doc["compliance"]["compliance_mapping"].values() for hit in hits)


def test_partial_read_with_nothing_found_does_not_pass_compliance(serve):
    host, _ = serve(ollama(models=("open", "locked"), show=lambda n: (
        (403, {}, b"no") if n == "locked" else (200, {}, {"template": "t"}))))
    _, doc = _json_scan(host)
    missing = {item["finding"] for item in doc["compliance"]["not_assessed"]}
    assert {"template_injection", "tool_schema", "injection_surface"} <= missing


def test_malformed_model_list_entries_are_not_dropped_silently(serve):
    def route(method, path, headers, body):
        if path in ("/api/tags", "/api/ps"):
            return 200, {}, {"models": ["just-a-string"]}
        return ollama()(method, path, headers, body)

    host, _ = serve(route)
    _, doc = _json_scan(host)
    for module in ("agent_audit", "model_verify"):
        assert doc["module_status"][module]["assessment"] == "none"


# ---------------------------------------------------------------------------
# 4. netrc and proxies
# ---------------------------------------------------------------------------


@pytest.fixture
def netrc(tmp_path, monkeypatch):
    path = tmp_path / "fake-netrc"
    path.write_text("default login intruder password from-netrc\n", encoding="utf-8")
    path.chmod(0o600)
    monkeypatch.setenv("NETRC", str(path))


def _auths(log):
    return [headers.get("Authorization") for _, _, headers in log]


def test_netrc_is_not_added_to_anonymous_requests(serve, netrc):
    host, log = serve(ollama())
    scan(host)
    assert log and set(_auths(log)) == {None}


def test_netrc_does_not_replace_the_supplied_token(serve, netrc):
    def gate(method, path, headers, body):
        if headers.get("Authorization") == "Bearer good-token":
            return ollama()(method, path, headers, body)
        return 401, {}, b"Unauthorized"

    host, log = serve(gate)
    result, doc = _json_scan(host, "--bearer-token", "good-token")
    assert doc["infra_scan"]["auth"]["auth_enforced_verified"] is True, result.output
    assert not any(a and a.startswith("Basic") for a in _auths(log))


def test_url_userinfo_is_a_credential_not_part_of_anonymous_probes(serve):
    def gate(method, path, headers, body):
        if headers.get("Authorization") == "Basic dXNlcjpwYXNz":
            return ollama()(method, path, headers, body)
        return 401, {}, b"Unauthorized"

    host, log = serve(gate)
    result, doc = _json_scan(host.replace("//", "//user:pass@"))
    assert doc["infra_scan"]["auth"]["auth_enforced_verified"] is True, result.output
    assert None in _auths(log)


@pytest.mark.parametrize("variable", ["HTTP_PROXY", "http_proxy", "ALL_PROXY"])
def test_loopback_target_never_goes_through_a_proxy(serve, monkeypatch, variable):
    proxy, proxy_log = serve(lambda *a: (502, {}, b"proxy"))
    host, log = serve(ollama())
    monkeypatch.setenv(variable, proxy)
    result = scan(host, "--bearer-token", "good-token")
    assert proxy_log == [] and log, result.output


def test_osv_still_uses_the_proxy_and_gets_no_netrc(serve, netrc, monkeypatch):
    proxy, proxy_log = serve(lambda *a: (200, {}, {}))
    monkeypatch.setenv("HTTP_PROXY", proxy)
    monkeypatch.setattr(advisories, "OSV_API", "http://osv.invalid/v1/query")
    assert advisories.lookup("0.30.5") == []
    assert [path for _, path, _ in proxy_log] == ["http://osv.invalid/v1/query"]
    assert _auths(proxy_log) == [None]


def test_remote_target_keeps_environment_proxy_and_ca_settings():
    kwargs = target.req_kwargs("https://ollama.example:11434", None)
    assert "proxies" not in kwargs and "verify" not in kwargs
    assert kwargs["allow_redirects"] is False


# ---------------------------------------------------------------------------
# 5. model_verify label agrees with severity
# ---------------------------------------------------------------------------

TEMPLATE_HIT = {"models": ["m"], "findings": [{"model": "m", "injection_patterns": ["bypass"]}],
                "sha256_results": [{"model": "m", "sha256": "aa", "status": "BASELINE_MATCH"}]}
DIGEST_CHANGED = {"models": ["m"], "findings": [],
                  "sha256_results": [{"model": "m", "sha256": "bb", "status": "CHANGED"}]}


@pytest.mark.parametrize("data", [TEMPLATE_HIT, DIGEST_CHANGED], ids=["template", "digest"])
def test_model_verify_with_severity_never_shows_ok(data, tmp_path, capsys):
    findings = {"model_verify": data}
    assert report._severity(findings) != "INFO"
    assert report.module_status(findings)["model_verify"]["issues"] is True
    report.render(findings, fmt="markdown", meta={})
    assert "| model_verify | ⚠ Issues Found |" in capsys.readouterr().out
    page = tmp_path / "r.html"
    report.render(findings, fmt="html", report_file=str(page), meta={})
    assert "⚠ Issues Found" in page.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 6. CVE path robustness
# ---------------------------------------------------------------------------


def _osv(*pages):
    responses = []
    for page in pages:
        response = MagicMock(status_code=200)
        response.json.return_value = page
        responses.append(response)
    return patch.object(advisories.requests, "post", side_effect=responses)


def _vuln(vid):
    return {"id": vid, "affected": [{"package": {"name": advisories.PACKAGE},
                                     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}


@pytest.mark.parametrize("version", ["9" * 5000 + ".1.1", "1.1." + "9" * 5000, "1.1.1-" + "a" * 5000])
def test_enormous_version_is_not_assessed(version):
    with _osv() as post, pytest.raises(advisories.CveLookupError):
        advisories.lookup(version)
    post.assert_not_called()


def test_pagination_is_followed():
    with _osv({"vulns": [_vuln("A")], "next_page_token": "t"}, {"vulns": [_vuln("B")]}) as post:
        assert [a["id"] for a in advisories.lookup("0.30.5")] == ["A", "B"]
    assert post.call_args_list[1].kwargs["json"]["page_token"] == "t"


def test_endless_pagination_is_not_assessed():
    with _osv(*[{"vulns": [], "next_page_token": "t"}] * 50) as post, pytest.raises(advisories.CveLookupError):
        advisories.lookup("0.30.5")
    assert post.call_count <= 20


@pytest.mark.parametrize("page", [
    {"vulns": ["GO-1"]},
    {"vulns": [_vuln("A"), None]},
    {"vulns": {"id": "A"}},
    {"vulns": [{"id": 7}]},
    {"vulns": [{"id": "A", "affected": "all"}]},
    {"vulns": [{**_vuln("A"), "summary": 5}]},
    {"vulns": [{**_vuln("A"), "affected": [{"package": {"name": advisories.PACKAGE},
                                            "ranges": [{"events": ["introduced"]}]}]}]},
    {"vulns": [{**_vuln("A"), "affected": [{"package": {"name": advisories.PACKAGE}, "ranges": [
        {"events": [{"introduced": "0"}, {"fixed": "9" * 5000}]}]}]}]},
    {"vulns": [], "next_page_token": 3},
    {"message": "quota exceeded"},
])
def test_malformed_osv_response_is_not_assessed(page):
    with _osv(page), pytest.raises(advisories.CveLookupError):
        advisories.lookup("0.30.5")


# ---------------------------------------------------------------------------
# P2
# ---------------------------------------------------------------------------


def test_compliance_text_claims_relevance_not_violation():
    from ollama_scan.modules.compliance_export import FRAMEWORK_MAPS, run_compliance_export, render_compliance_markdown

    text = json.dumps(FRAMEWORK_MAPS)
    assert "violates" not in text and "fails CC" not in text
    md = render_compliance_markdown(run_compliance_export({"tls": "WARN"}))
    assert "high-risk AI systems" in md


def test_html_has_drivers_and_aliases_and_console_has_aliases(tmp_path, capsys):
    advisory = {"id": "GO-1", "status": "AFFECTED", "severity": "HIGH", "summary": "s",
                "url": "https://osv.dev/vulnerability/GO-1", "aliases": ["CVE-2025-1"]}
    page = tmp_path / "r.html"
    report.render({"infra_scan": {"auth": {"status": "ok"}, "cves": [advisory]}},
                  fmt="html", report_file=str(page), meta={})
    html = page.read_text(encoding="utf-8")
    assert "Severity drivers" in html and "CVE-2025-1" in html
    capsys.readouterr()
    with patch.object(infra_scan, "_check_version", return_value={"status": "ok", "version": "0.30.5"}), \
         patch.object(infra_scan, "_check_auth", return_value={"status": "ok", "detail": "d", "scope": "loopback_only"}), \
         patch.object(infra_scan, "_lookup_cve", return_value=[advisory]):
        infra_scan.run("http://127.0.0.1:11434")
    assert "CVE-2025-1" in capsys.readouterr().out


def test_generated_text_drops_unverified_claim_and_personal_variable_name():
    from ollama_scan.modules import config_harden

    assert "does not filter loopback" not in config_harden.windows_note(11434, 11435)
    assert "OLLAMA_PROXY_TOKEN" not in config_harden.caddy_reverse_proxy(11434, 11435)
