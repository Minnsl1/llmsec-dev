"""
Tests for ollama_scan.modules.target: failure classification, scope,
credential building and display redaction.
"""
from __future__ import annotations

import socket
import ssl
from unittest.mock import MagicMock, patch

import pytest
import requests
import urllib3

from ollama_scan.modules import target


# ---------------------------------------------------------------------------
# classify_failure
# ---------------------------------------------------------------------------


def _wrapped(reason):
    """How requests really wraps a low-level failure: ConnectionError(MaxRetryError(reason=...))."""
    return requests.ConnectionError(urllib3.exceptions.MaxRetryError(None, "/", reason))


def test_classify_refused():
    assert target.classify_failure(_wrapped(ConnectionRefusedError(111, "refused"))) == "refused"


def test_classify_refused_windows_errno():
    err = OSError(10061, "actively refused")
    assert target.classify_failure(_wrapped(err)) == "refused"


def test_classify_dns():
    assert target.classify_failure(_wrapped(socket.gaierror(-2, "Name or service not known"))) == "dns"


def test_classify_tls():
    assert target.classify_failure(requests.exceptions.SSLError(ssl.SSLError("bad cert"))) == "tls"


def test_classify_connect_timeout():
    assert target.classify_failure(requests.exceptions.ConnectTimeout("t/o")) == "timeout"


def test_classify_read_timeout_is_timeout():
    """Deliberate: a peer that accepts the connection but never answers is unassessable."""
    assert target.classify_failure(requests.exceptions.ReadTimeout("t/o")) == "timeout"


def test_classify_unknown_is_other():
    assert target.classify_failure(RuntimeError("boom")) == "other"


def test_failure_message_names_target_and_kind():
    msg = target.failure_message("refused", "http://localhost:11434")
    assert "localhost:11434" in msg and "refused" in msg
    assert "resolve" in target.failure_message("dns", "http://nope.invalid")
    assert "TLS" in target.failure_message("tls", "https://x")
    assert "timed out" in target.failure_message("timeout", "http://x")


# ---------------------------------------------------------------------------
# scope
# ---------------------------------------------------------------------------


def test_scope_wildcard_host_is_beyond_loopback():
    assert target.classify_scope("http://0.0.0.0:11434")["scope"] == "beyond_loopback"


def test_scope_remote_host_is_beyond_loopback_without_probing():
    with patch("ollama_scan.modules.target.tcp_connect") as conn:
        assert target.classify_scope("http://ollama.example.com:11434")["scope"] == "beyond_loopback"
    conn.assert_not_called()


def test_scope_loopback_with_closed_lan_ports():
    with patch("ollama_scan.modules.target.local_addresses", return_value=["10.0.0.5"]), \
         patch("ollama_scan.modules.target.tcp_connect", return_value=False):
        info = target.classify_scope("http://127.0.0.1:11435")
    assert info["scope"] == "loopback_only"
    assert "not proof" in info["evidence"]


def test_scope_loopback_probes_the_target_port_on_every_address():
    calls = []

    def fake(addr, port, timeout=1.0):
        calls.append((addr, port))
        return False

    with patch("ollama_scan.modules.target.local_addresses", return_value=["10.0.0.5", "fd00::5"]), \
         patch("ollama_scan.modules.target.tcp_connect", side_effect=fake):
        target.classify_scope("http://localhost:11435")
    assert sorted(calls) == [("10.0.0.5", 11435), ("fd00::5", 11435)]


def test_scope_loopback_open_on_lan_is_beyond():
    with patch("ollama_scan.modules.target.local_addresses", return_value=["10.0.0.5"]), \
         patch("ollama_scan.modules.target.tcp_connect", return_value=True):
        assert target.classify_scope("http://localhost:11434")["scope"] == "beyond_loopback"


def test_local_addresses_skips_loopback_and_dedupes():
    infos = [
        (0, 0, 0, "", ("127.0.0.1", 0)),
        (0, 0, 0, "", ("192.168.1.9", 0)),
        (0, 0, 0, "", ("192.168.1.9", 0)),
        (0, 0, 0, "", ("fe80::1%eth0", 0, 0, 2)),
    ]
    with patch("ollama_scan.modules.target.socket.getaddrinfo", return_value=infos):
        assert target.local_addresses() == ["192.168.1.9", "fe80::1"]


# ---------------------------------------------------------------------------
# challenge evidence
# ---------------------------------------------------------------------------


def test_challenge_evidence_records_scheme_only_not_realm():
    r = MagicMock(status_code=401, headers={"WWW-Authenticate": 'Bearer realm="secret-realm"', "Server": "Caddy"})
    ev = target.challenge_evidence(r)
    assert ev == {"challenge": True, "status_code": 401, "www_authenticate": "Bearer", "server": "Caddy"}


def test_challenge_evidence_without_headers():
    r = MagicMock(status_code=403, headers={})
    ev = target.challenge_evidence(r)
    assert ev["www_authenticate"] is None and ev["server"] is None


# ---------------------------------------------------------------------------
# credentials
# ---------------------------------------------------------------------------


def test_build_headers_parses_header_and_bearer():
    h = target.build_headers(["X-Api-Key: abc", "X-Other:  v "], "tok")
    assert h == {"X-Api-Key": "abc", "X-Other": "v", "Authorization": "Bearer tok"}


def test_build_headers_empty_is_empty():
    assert target.build_headers([], None) == {}


@pytest.mark.parametrize("bad", ["nocolon", ": novalue", "Name:", "Bad Name: v"])
def test_build_headers_rejects_malformed_without_echoing(bad):
    with pytest.raises(target.CredentialError) as e:
        target.build_headers([bad], None)
    assert "Name: value" in str(e.value)  # generic usage message


def test_build_headers_rejects_newline_injection():
    with pytest.raises(target.CredentialError):
        target.build_headers(["X: a\r\nInjected: 1"], None)
    with pytest.raises(target.CredentialError):
        target.build_headers([], "tok\nInjected: 1")


def test_build_headers_rejects_duplicate_authorization():
    with pytest.raises(target.CredentialError) as e:
        target.build_headers(["authorization: Basic zzSECRETzz"], "yySECRETyy")
    assert "SECRET" not in str(e.value)


def test_cleartext_credential_to_remote_refused():
    with pytest.raises(target.CredentialError):
        target.require_secure_transport("http://ollama.lan:11434", {"Authorization": "Bearer t"}, False)


def test_cleartext_credential_allowed_with_override_loopback_or_https():
    h = {"Authorization": "Bearer t"}
    target.require_secure_transport("http://ollama.lan:11434", h, True)
    target.require_secure_transport("http://127.0.0.1:11434", h, False)
    target.require_secure_transport("http://[::1]:11434", h, False)
    target.require_secure_transport("https://ollama.lan", h, False)
    target.require_secure_transport("http://ollama.lan:11434", {}, False)  # no credential, nothing to protect


def test_req_kwargs_always_disables_redirects():
    for headers in (None, {}):
        kw = target.req_kwargs("https://ollama.lan", headers)
        assert kw == {"allow_redirects": False, "auth": target.NO_NETRC}
    kw = target.req_kwargs("https://ollama.lan", {"Authorization": "Bearer t"})
    assert kw["allow_redirects"] is False and kw["headers"]["Authorization"] == "Bearer t"


def test_display_host_strips_userinfo():
    assert target.display_host("http://user:pw@localhost:11434") == "http://localhost:11434"
    assert target.display_host("http://localhost:11434") == "http://localhost:11434"
