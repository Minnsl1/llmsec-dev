"""
v1.2.1 audit follow-ups (brief #6): malformed redirects, deeply nested tool
schemas, /api/show replies with nothing to inspect, malformed or incomplete OSV
advisories and forged report lines.
"""
from __future__ import annotations

import json
import socket
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from ollama_scan.cli import app
from ollama_scan.modules import advisories, infra_scan, model_verify, report, target

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """No probing of real interfaces, no real baselines, netrc or proxy settings."""
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "OLLAMA_SCAN_BEARER_TOKEN"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("NETRC", str(tmp_path / "absent-netrc"))
    monkeypatch.setattr(model_verify, "BASELINE_FILE", tmp_path / "baselines.json")
    with patch.object(target, "classify_scope", return_value={"scope": "loopback_only", "evidence": "test"}), \
         patch.object(infra_scan, "_check_port_exposure", return_value=[]):
        yield


@pytest.fixture
def raw_server():
    """``raw_server(reply)`` -> base url. ``reply(path)`` returns the exact bytes to send."""
    listeners = []

    def start(reply):
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def handle(conn):
            with conn:
                request = b""
                while b"\r\n\r\n" not in request:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    request += chunk
                head, _, body = request.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1])
                while len(body) < length:
                    body += conn.recv(4096)
                conn.sendall(reply(head.split(b" ", 2)[1].decode()))

        def accept():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=handle, args=(conn,), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()
        return f"http://127.0.0.1:{listener.getsockname()[1]}"

    yield start
    for listener in listeners:
        listener.close()


def _reply(status, body=b"", headers=()):
    head = [f"HTTP/1.1 {status} X".encode(), *headers, b"Connection: close",
            b"Content-Length: " + str(len(body)).encode()]
    return b"\r\n".join(head) + b"\r\n\r\n" + body


def _json(data):
    return _reply(200, json.dumps(data).encode())


def _ollama(path, show=None, server=None):
    listed = {"models": [{"name": "tiny:latest", "digest": "sha256:aa"}]}
    if path == "/api/version":
        return _json({"version": "0.30.5"})
    if path in ("/api/tags", "/api/ps"):
        return _json(listed)
    if path == "/api/show":
        return _json({"template": "{{ .Prompt }}"} if show is None else show)
    return _reply(400, json.dumps({"error": "invalid model name"}).encode())


def scan(host, *args):
    return runner.invoke(app, ["scan", "--host", host, "--offline", *args])


def _clean_exit(result):
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)


# ---------------------------------------------------------------------------
# 1. Malformed redirect
# ---------------------------------------------------------------------------

BAD_LOCATIONS = [b"Location: http://[bad", b"Location: http://\xff/x"]


@pytest.mark.parametrize("location", BAD_LOCATIONS, ids=["bracket", "0xff"])
@pytest.mark.parametrize("args", [(), ("--skip", "infra")], ids=["full", "skip-infra"])
def test_malformed_redirect_is_unreachable(raw_server, location, args):
    host = raw_server(lambda path: _reply(302, headers=[location]))
    result = scan(host, *args)
    _clean_exit(result)
    assert result.exit_code == 2, result.output
    assert "malformed redirect" in result.output


@pytest.mark.parametrize("path", ["/api/show", "/api/pull", "/api/ps", "/api/tags"])
def test_malformed_redirect_on_a_later_call_never_crashes(raw_server, path):
    host = raw_server(lambda p: _reply(302, headers=[BAD_LOCATIONS[0]]) if p == path else _ollama(p))
    result = scan(host)
    _clean_exit(result)
    assert "Overall Severity" in result.output


def test_malformed_redirect_on_the_negative_control_never_crashes(raw_server):
    seen = []

    def reply(path):
        if path != "/api/tags":
            return _ollama(path)
        seen.append(path)
        return _reply(401) if len(seen) == 1 else _reply(302, headers=[BAD_LOCATIONS[0]])

    result = scan(raw_server(reply), "--bearer-token", "t")
    _clean_exit(result)


# ---------------------------------------------------------------------------
# 2. Deeply nested tool schema
# ---------------------------------------------------------------------------


def _nested_show(levels, name="lookup"):
    schema = '{"type":"object","properties":{"a":' * levels + "{}" + "}}" * levels
    return {"template": "t", "system": '{"tools":[{"function":{"name":"%s","parameters":%s}}]}' % (name, schema)}


@pytest.mark.parametrize("levels", [500, 100_000])
def test_deeply_nested_schema_is_not_assessed(raw_server, levels):
    host = raw_server(lambda p: _ollama(p, show=_nested_show(levels)))
    result = scan(host, "--output", "json")
    _clean_exit(result)
    assert result.exit_code in (0, 1), result.output
    model = json.loads(result.stdout)["agent_audit"]["tool_audit"]["per_model"]["tiny:latest"]
    assert model["status"] == "NOT_ASSESSED"
    assert "recursion limit" in model["detail"]


def test_deep_nesting_does_not_hide_a_high_risk_tool(raw_server):
    host = raw_server(lambda p: _ollama(p, show=_nested_show(500, name="bash")))
    doc = json.loads(scan(host, "--output", "json").stdout)
    assert doc["agent_audit"]["tool_audit"]["status"] == "WARN"


# ---------------------------------------------------------------------------
# 3. /api/show with nothing to inspect
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("show", [{"details": 5}, {}, {"modelfile": "", "template": "", "capabilities": []}],
                         ids=["details-only", "empty", "blank-strings"])
def test_show_without_model_text_is_not_clean(raw_server, show):
    host = raw_server(lambda p: _ollama(p, show=show))
    result = scan(host, "--output", "json", "--require-full-coverage")
    assert result.exit_code == 3, result.output
    doc = json.loads(result.stdout)
    for module in ("agent_audit", "model_verify"):
        assert doc[module]["status"] == "NOT_ASSESSED", module


def test_show_with_only_a_modelfile_is_readable():
    response = MagicMock(status_code=200)
    response.json.return_value = {"modelfile": "FROM x"}
    assert target.read_show(lambda: response) == {"modelfile": "FROM x"}


# ---------------------------------------------------------------------------
# 4 and 5. OSV advisories
# ---------------------------------------------------------------------------


def _affected(events=None, **entry):
    rng = {"type": "SEMVER"} if events is None else {"type": "SEMVER", "events": events}
    return {"package": {"name": advisories.PACKAGE}, "ranges": [rng], **entry}


GOOD = {"id": "GOOD", "affected": [_affected([{"introduced": "0"}, {"fixed": "9.0.0"}])]}

BAD = {
    "package-null": {"id": "BAD", "affected": [_affected([{"introduced": "0"}], package=None)]},
    "package-string": {"id": "BAD", "affected": [_affected([{"introduced": "0"}], package="ollama")]},
    "superscript": {"id": "BAD", "affected": [_affected([{"introduced": "1.0.\u00b2"}])]},
    "surrogate-id": {"id": "BAD\ud800", "affected": [_affected([{"introduced": "0"}])]},
}


def _osv(*vulns):
    response = MagicMock(status_code=200)
    response.json.return_value = {"vulns": list(vulns)}
    return patch.object(advisories.requests, "post", return_value=response)


@pytest.mark.parametrize("case", list(BAD))
def test_malformed_advisory_is_not_assessed_and_the_rest_are_kept(case):
    with _osv(BAD[case], GOOD):
        found = {a["id"]: a for a in advisories.lookup("0.30.5")}
    assert found["GOOD"]["status"] == "AFFECTED"
    assert found["BAD"]["status"] == "NOT_ASSESSED"
    assert found["BAD"]["note"] == "malformed advisory data"


@pytest.mark.parametrize("case", list(BAD))
def test_scan_with_a_malformed_advisory_completes_with_partial_coverage(raw_server, case):
    host = raw_server(_ollama)
    with _osv(BAD[case]):
        result = runner.invoke(app, ["scan", "--host", host, "--output", "json", "--require-full-coverage"])
    _clean_exit(result)
    assert result.exit_code == 3, result.output
    doc = json.loads(result.stdout)
    assert doc["infra_scan"]["cves"][0]["status"] == "NOT_ASSESSED"
    assert doc["module_status"]["infra_scan"]["assessment"] == "partial"
    assert "no recorded fixed version" not in " ".join(doc["reasons"])
    assert "cve_lookup" in {item["finding"] for item in doc["compliance"]["not_assessed"]}


def test_a_valid_affected_entry_still_wins_over_a_malformed_one():
    vuln = {"id": "X", "affected": [_affected([], package=None), *GOOD["affected"]]}
    with _osv(vuln):
        assert advisories.lookup("0.30.5")[0]["status"] == "AFFECTED"


@pytest.mark.parametrize("events", [[], None, [{}]], ids=["empty", "missing", "no-introduced"])
def test_range_without_events_is_unverified(events):
    with _osv({"id": "A", "affected": [_affected(events)]}):
        found = advisories.lookup("0.30.5")
    assert [(a["id"], a["status"], a["note"]) for a in found] == [("A", "UNVERIFIED", "range has no events")]


# ---------------------------------------------------------------------------
# 6. Forged report lines
# ---------------------------------------------------------------------------

FORGED = "**Overall Severity:** INFO"


@pytest.mark.parametrize("path", ["/api/tags", "/api/ps", "all"])
def test_long_server_header_cannot_forge_a_severity_line(raw_server, path):
    header = b"Server: " + (b"x" * 70 + b" " + FORGED.encode() + b" ") * 40

    def reply(p):
        if path == "all" or p == path:
            return _reply(200, headers=[header])
        return _ollama(p)

    result = scan(raw_server(reply), "--profile", "all")
    _clean_exit(result)
    assert not [line for line in result.output.splitlines() if line.lstrip().startswith(FORGED)
                and line.rstrip() != f"**Overall Severity:** {_real_severity(result.output)}"]


def _real_severity(output):
    return output.rsplit("Overall Severity: ", 1)[1].split()[0]


# ---------------------------------------------------------------------------
# 7. Release notes
# ---------------------------------------------------------------------------


def test_devlog_warns_about_netrc_exposure_in_earlier_releases():
    devlog = (Path(__file__).parent.parent / "DEVLOG.md").read_text(encoding="utf-8")
    section = devlog.split("— v1.2.1", 1)[1].split("\n## ", 1)[0]
    assert "netrc credentials to `api.osv.dev`" in section
