"""
G1 scenario matrix: real stdlib HTTP servers, the real CLI and real scope
detection, asserting verdict, severity, exit code and coverage for each.

"Beyond loopback" is simulated with 127.0.0.2 standing in for a second network
interface, so no fixture is ever reachable from the network.
"""
from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from ollama_scan.cli import app
from ollama_scan.modules import advisories, infra_scan, model_verify, target
from tests.conftest import REAL_HOSTNAME_CHECK

runner = CliRunner()
TOKEN = "matrix-test-token"
BASIC = "Basic dXNlcjpwYXNz"
MODEL = {"name": "tiny:latest", "digest": "sha256:aa"}
MODULES = ("model_verify", "ssrf_probe", "agent_audit")


def ollama(path, headers):
    """A healthy Ollama with one model loaded."""
    if path == "/api/version":
        return 200, {}, {"version": "0.30.5"}
    if path in ("/api/tags", "/api/ps"):
        return 200, {}, {"models": [MODEL]}
    if path == "/api/show":
        return 200, {}, {"template": "{{ .Prompt }}", "capabilities": ["completion"]}
    if path == "/api/pull":
        return 400, {}, {"error": "invalid model name"}
    return 404, {}, b"404 page not found"


def gate(status=401, scheme=None, expected=f"Bearer {TOKEN}"):
    def route(path, headers):
        if headers.get("Authorization") == expected:
            return ollama(path, headers)
        return status, ({"WWW-Authenticate": scheme} if scheme else {}), b"Unauthorized"
    return route


def unmatched_host(path, headers):
    """The incident: only Host 127.0.0.1 is gated; any other name gets an empty 200."""
    if headers.get("Host", "").startswith("127.0.0.1"):
        return 401, {}, b"Unauthorized"
    return 200, {}, b""


def login_redirect(path, headers):
    if path == "/login":
        return 200, {"Content-Type": "text/html"}, b"<html>sign in</html>"
    return 302, {"Location": "/login"}, b""


def openai_only(path, headers):
    if path == "/v1/models":
        return 200, {}, {"object": "list", "data": [{"id": "x"}]}
    return 404, {}, b"404 page not found"


class _IPv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


@pytest.fixture
def serve():
    servers = []

    def start(route, address="127.0.0.1", port=0, tls=None):
        class Handler(BaseHTTPRequestHandler):
            def _send(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                status, headers, body = route(self.path, self.headers)
                if not isinstance(body, bytes):
                    body = json.dumps(body).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _send

            def log_message(self, *a):
                pass

        cls = _IPv6Server if ":" in address else ThreadingHTTPServer
        server = cls((address, port), Handler)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        servers.append(server)
        return server.server_address[1]

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture(autouse=True)
def _controlled_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("OLLAMA_SCAN_BEARER_TOKEN", raising=False)
    with patch.object(target, "local_addresses", return_value=["127.0.0.2"]), \
         patch.object(infra_scan, "_check_port_exposure", return_value=[]), \
         patch.object(infra_scan, "_check_hostname_consistency", REAL_HOSTNAME_CHECK), \
         patch.object(advisories, "lookup", return_value=[]), \
         patch.object(model_verify, "BASELINE_FILE", tmp_path / "baselines.json"):
        yield


def scan(url, *args):
    result = runner.invoke(app, ["scan", "--host", url, "--output", "json", *args])
    doc = json.loads(result.stdout) if result.stdout.strip().startswith("{") else None
    return result, doc


def assessment(doc):
    return {name: doc["module_status"][name]["assessment"] for name in MODULES}


def assert_protected_not_assessed(result, doc):
    assert result.exit_code == 0, result.output
    assert doc["overall_severity"] == "INFO"
    assert doc["infra_scan"]["auth"]["status"] == "ok"
    assert doc["coverage"] == "partial"
    assert set(assessment(doc).values()) == {"none"}


def test_open_on_loopback(serve):
    result, doc = scan(f"http://127.0.0.1:{serve(ollama)}")
    assert result.exit_code == 0, result.output
    assert doc["infra_scan"]["auth"]["status"] == "INFO"
    assert doc["infra_scan"]["scope"]["scope"] == "loopback_only"
    assert doc["overall_severity"] == "INFO"
    assert doc["coverage"] == "full", doc["coverage_reasons"]


def test_open_beyond_loopback(serve):
    port = serve(ollama)
    serve(ollama, "127.0.0.2", port)
    result, doc = scan(f"http://127.0.0.1:{port}")
    assert result.exit_code == 1, result.output
    assert doc["infra_scan"]["auth"]["status"] == "VULNERABLE"
    assert doc["overall_severity"] == "CRITICAL"
    assert doc["coverage"] == "full"


@pytest.mark.parametrize("status,scheme", [(401, "Bearer"), (401, None), (403, None)])
def test_challenged_without_credential(serve, status, scheme):
    result, doc = scan(f"http://127.0.0.1:{serve(gate(status, scheme))}")
    assert_protected_not_assessed(result, doc)
    assert doc["infra_scan"]["auth"]["status_code"] == status
    assert doc["infra_scan"]["auth"]["www_authenticate"] == scheme


def test_valid_token_verifies_auth_and_assesses_everything(serve):
    result, doc = scan(f"http://127.0.0.1:{serve(gate())}", "--bearer-token", TOKEN)
    assert result.exit_code == 0, result.output
    assert doc["infra_scan"]["auth"]["auth_enforced_verified"] is True
    assert doc["infra_scan"]["auth"]["negative_control"] == "passed"
    assert doc["overall_severity"] == "INFO" and doc["coverage"] == "full", doc["coverage_reasons"]
    assert TOKEN not in result.output


def test_bogus_token_is_rejected_and_nothing_is_assessed(serve):
    result, doc = scan(f"http://127.0.0.1:{serve(gate())}", "--bearer-token", "wrong-token")
    assert result.exit_code == 0, result.output
    assert doc["infra_scan"]["auth"]["auth_enforced_verified"] is False
    assert doc["infra_scan"]["auth"]["credential_rejected"] is True
    assert set(assessment(doc).values()) == {"none"} and doc["coverage"] == "partial"
    assert "wrong-token" not in result.output
    assert doc["overall_severity"] == "INFO"


def test_basic_auth_via_header(serve):
    route = gate(401, "Basic", expected=BASIC)
    result, doc = scan(f"http://127.0.0.1:{serve(route)}", "--header", f"Authorization: {BASIC}")
    assert result.exit_code == 0, result.output
    assert doc["infra_scan"]["auth"]["auth_enforced_verified"] is True
    assert doc["coverage"] == "full", doc["coverage_reasons"]
    assert BASIC not in result.output
    assert doc["overall_severity"] == "INFO"


def test_unmatched_host_incident(serve):
    port = serve(unmatched_host)
    try:
        serve(unmatched_host, "::1", port)  # like the real proxy, listen on both loopbacks
    except OSError:
        pass
    result, doc = scan(f"http://localhost:{port}")
    assert result.exit_code == 0, result.output
    assert doc["infra_scan"]["auth"]["challenge"] == "unexpected"
    assert doc["infra_scan"]["hostname_consistency"]["status"] == "WARN"
    assert doc["overall_severity"] == "MEDIUM"
    assert doc["coverage"] == "partial"
    assert "VULNERABLE" not in json.dumps(doc["infra_scan"])


def test_redirect_to_login(serve):
    result, doc = scan(f"http://127.0.0.1:{serve(login_redirect)}")
    assert result.exit_code == 0, result.output
    auth = doc["infra_scan"]["auth"]
    assert auth["challenge"] == "redirect" and "HTTP 302 redirect" in auth["detail"]
    assert doc["overall_severity"] == "INFO" and doc["coverage"] == "partial"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not available to make a certificate")
def test_https_with_self_signed_certificate(serve, tmp_path):
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run([shutil.which("openssl"), "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    result, doc = scan(f"https://127.0.0.1:{serve(ollama, tls=(cert, key))}")
    assert result.exit_code == 2 and doc is None
    assert "TLS/SSL error" in result.output


def test_non_loopback_hostname_target(serve):
    port = serve(ollama)
    real = socket.getaddrinfo

    def resolve(host, *args, **kwargs):
        return real("127.0.0.1" if host == "ollama.test" else host, *args, **kwargs)

    with patch.object(socket, "getaddrinfo", resolve):
        result, doc = scan(f"http://ollama.test:{port}")
    assert result.exit_code == 1, result.output
    assert doc["infra_scan"]["auth"]["status"] == "VULNERABLE"
    assert doc["overall_severity"] == "CRITICAL" and doc["coverage"] == "full"
    assert "hostname_consistency" not in doc["infra_scan"]


def test_ipv6_literal_target(serve):
    try:
        port = serve(ollama, "::1")
    except OSError:
        pytest.skip("IPv6 loopback not available")
    result, doc = scan(f"http://[::1]:{port}")
    assert result.exit_code == 0, result.output
    assert doc["infra_scan"]["auth"]["status"] == "INFO" and doc["coverage"] == "full"
    assert doc["overall_severity"] == "INFO"


def test_connection_refused():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    result, _ = scan(f"http://127.0.0.1:{port}")
    assert result.exit_code == 2 and "connection refused" in result.output


def test_timeout():
    with socket.socket() as silent:  # accepts the TCP handshake and never answers
        silent.bind(("127.0.0.1", 0))
        silent.listen(16)
        result, _ = scan(f"http://127.0.0.1:{silent.getsockname()[1]}")
    assert result.exit_code == 2 and "timed out" in result.output


def test_dns_failure():
    real = socket.getaddrinfo

    def resolve(host, *args, **kwargs):
        if host == "no-such-host.test":
            raise socket.gaierror(socket.EAI_NONAME, "not found")
        return real(host, *args, **kwargs)

    with patch.object(socket, "getaddrinfo", resolve):
        result, _ = scan("http://no-such-host.test:11434")
    assert result.exit_code == 2 and "could not resolve" in result.output


@pytest.mark.parametrize("beyond", [False, True])
def test_openai_compatible_server_is_not_ollama(serve, beyond):
    port = serve(openai_only)
    if beyond:
        serve(openai_only, "127.0.0.2", port)
    result, doc = scan(f"http://127.0.0.1:{port}")
    assert result.exit_code == 0, result.output
    assert "not an Ollama API" in doc["infra_scan"]["auth"]["detail"]
    assert set(assessment(doc).values()) == {"none"}, doc["module_status"]
    assert doc["coverage"] == "partial"
    assert "VULNERABLE" not in json.dumps(doc["infra_scan"])
    assert doc["overall_severity"] == ("MEDIUM" if beyond else "INFO")  # beyond: plaintext HTTP
