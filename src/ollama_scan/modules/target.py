"""
Shared target helpers: scope detection, failure classification, and
per-target credential handling.

Credentials are carried as an explicit ``headers`` dict passed to each module
call and attached to target requests only via :func:`req_kwargs`. They are
never stored on a session, never attached to third-party requests (OSV), and
never echoed — callers show :func:`credentials_label` instead.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}

SCOPE_LOOPBACK = "loopback_only"
SCOPE_BEYOND = "beyond_loopback"
SCOPE_UNKNOWN = "unknown"

# HTTP statuses meaning "a credential is required/refused" (not an error).
CHALLENGE_STATUSES = (401, 403)

NOT_ASSESSED = "NOT_ASSESSED"


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------


def _parse(host: str):
    return urlparse(host if "://" in host else f"http://{host}")


def hostname_of(host: str) -> str:
    return (_parse(host).hostname or "").lower()


def display_host(host: str) -> str:
    """Target URL with any userinfo (user:password@) removed, safe to print."""
    parsed = _parse(host)
    if parsed.username is None and parsed.password is None:
        return host
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    return parsed._replace(netloc=netloc).geturl()


def is_loopback_host(hostname: str) -> bool:
    hostname = (hostname or "").lower()
    if hostname in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Scope: how far beyond loopback is the target port listening?
# ---------------------------------------------------------------------------


def tcp_connect(addr: str, port: int, timeout: float = 1.0) -> bool:
    """TCP connect only (no HTTP) — True when something accepts the connection."""
    try:
        with socket.create_connection((addr, port), timeout=timeout):
            return True
    except OSError:
        return False


def local_addresses() -> list[str]:
    """All non-loopback addresses this machine resolves for its own hostname."""
    addrs: list[str] = []
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None)
    except OSError:
        return addrs
    for info in infos:
        addr = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified or addr in addrs:
            continue
        addrs.append(addr)
    return addrs


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _describe_address(addr: str) -> str:
    try:
        cgnat = ipaddress.ip_address(addr) in _CGNAT
    except ValueError:
        cgnat = False
    return f"{addr} (CGNAT range, used by Tailscale)" if cgnat else addr


def classify_scope(host: str) -> dict:
    """
    Classify how widely the target port is bound.

    Returns ``{"scope", "evidence"}`` where scope is ``loopback_only``,
    ``beyond_loopback`` or ``unknown``. For a loopback target, a TCP connect
    to every non-loopback local address on the target port decides it. This is
    an upper bound on the bind address, not proof of external reachability —
    a host firewall may still block outside callers.
    """
    parsed = _parse(host)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 11434)

    if hostname in ("0.0.0.0", "::"):
        return {"scope": SCOPE_BEYOND, "evidence": f"target host {hostname} is a wildcard address"}
    if not is_loopback_host(hostname):
        return {"scope": SCOPE_BEYOND, "evidence": f"target host {hostname} is not a loopback address"}

    addrs = local_addresses()
    if not addrs:
        return {
            "scope": SCOPE_UNKNOWN,
            "evidence": "no non-loopback local addresses could be enumerated to test",
        }
    with ThreadPoolExecutor(max_workers=min(len(addrs), 8)) as pool:
        flags = list(pool.map(lambda a: tcp_connect(a, port), addrs))
    open_on = [a for a, ok in zip(addrs, flags) if ok]
    if open_on:
        return {
            "scope": SCOPE_BEYOND,
            "evidence": f"port {port} accepts TCP connections on non-loopback address(es): {', '.join(_describe_address(a) for a in open_on)}",
        }
    return {
        "scope": SCOPE_LOOPBACK,
        "evidence": (
            f"port {port} refused TCP connections on {len(addrs)} non-loopback local address(es) tested; "
            "upper bound on the bind address, not proof of external reachability"
        ),
    }


# ---------------------------------------------------------------------------
# Failure classification
# ---------------------------------------------------------------------------

_FAILURE_PRIORITY = ("tls", "dns", "refused", "timeout")
_REFUSED_ERRNOS = {111, 61, 10061}  # Linux, macOS, Windows


def classify_failure(exc: BaseException) -> str:
    """
    Name the kind of connection failure by walking the exception chain:
    ``tls | dns | refused | timeout | other``.

    ReadTimeout counts as ``timeout``: the peer accepted the connection but
    never answered, so nothing could be assessed there either.
    """
    kinds: set[str] = set()
    seen: set[int] = set()
    stack: list = [exc]
    while stack:
        e = stack.pop()
        if not isinstance(e, BaseException) or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, (ssl.SSLError, requests.exceptions.SSLError)):
            kinds.add("tls")
        if isinstance(e, socket.gaierror) or type(e).__name__ == "NameResolutionError":
            kinds.add("dns")
        if isinstance(e, ConnectionRefusedError) or (
            isinstance(e, OSError) and getattr(e, "errno", None) in _REFUSED_ERRNOS
        ):
            kinds.add("refused")
        if isinstance(e, (requests.exceptions.Timeout, TimeoutError, socket.timeout)):
            kinds.add("timeout")
        stack.extend([e.__cause__, e.__context__, getattr(e, "reason", None)])
        stack.extend(a for a in e.args if isinstance(a, BaseException))
    for kind in _FAILURE_PRIORITY:
        if kind in kinds:
            return kind
    return "other"


def failure_message(kind: str, host: str) -> str:
    h = display_host(host)
    return {
        "refused": f"connection refused — nothing is listening at {h}",
        "timeout": f"timed out — {h} did not answer",
        "tls": f"TLS/SSL error talking to {h}",
        "dns": f"could not resolve the hostname in {h}",
    }.get(kind, f"connection to {h} failed")


# ---------------------------------------------------------------------------
# Challenge evidence
# ---------------------------------------------------------------------------


def challenge_evidence(response) -> dict:
    """Evidence for a 401/403 answer. Records the auth scheme only, never the realm/params."""
    headers = getattr(response, "headers", None) or {}
    www = headers.get("WWW-Authenticate")
    server = headers.get("Server")
    return {
        "challenge": True,
        "status_code": response.status_code,
        "www_authenticate": (www.split(None, 1)[0] if isinstance(www, str) and www.strip() else None),
        "server": server if isinstance(server, str) else None,
    }


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------


class CredentialError(ValueError):
    """Bad credential input. Messages never contain the credential value."""


def build_headers(header_args: list[str] | None, bearer_token: str | None) -> dict[str, str]:
    """Parse repeatable ``"Name: value"`` headers plus an optional bearer token."""
    headers: dict[str, str] = {}
    for raw in header_args or []:
        name, sep, value = raw.partition(":")
        name, value = name.strip(), value.strip()
        if not sep or not name or not value or any(c in name for c in " \t\r\n"):
            raise CredentialError("--header must look like 'Name: value'")
        if "\r" in value or "\n" in value:
            raise CredentialError("--header value must not contain newlines")
        headers[name] = value
    if bearer_token:
        token = bearer_token.strip()
        if not token or any(c in token for c in "\r\n"):
            raise CredentialError("bearer token is empty or contains newlines")
        if any(k.lower() == "authorization" for k in headers):
            raise CredentialError("Authorization was given both as --header and as a bearer token")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def require_secure_transport(host: str, headers: dict | None, allow_insecure: bool) -> None:
    """Refuse to send a credential in cleartext to a non-loopback target."""
    if not headers or allow_insecure:
        return
    parsed = _parse(host)
    if parsed.scheme == "http" and not is_loopback_host(parsed.hostname or ""):
        raise CredentialError(
            "refusing to send a credential over cleartext http:// to a non-loopback target; "
            "use https:// or pass --allow-insecure-token"
        )


def req_kwargs(headers: dict | None) -> dict:
    """
    requests kwargs for a target request. Redirects are never followed: they can
    lead off the target (a login provider, say) and would hide the challenge.
    """
    if not headers:
        return {"allow_redirects": False}
    return {"headers": headers, "allow_redirects": False}


def credentials_label(headers: dict | None) -> str:
    return "supplied" if headers else "none"


def is_challenged(response) -> bool:
    return getattr(response, "status_code", None) in CHALLENGE_STATUSES


# ---------------------------------------------------------------------------
# Response validation: is this actually Ollama?
# ---------------------------------------------------------------------------

NOT_APPLICABLE = "NOT_APPLICABLE"


def safe_json(response):
    """Decode a response body as JSON. Returns ``(data, None)`` or ``(None, reason)``.

    Never raises and never leaks the parser's message: an empty body and a
    non-JSON body each get a plain-language reason.
    """
    try:
        return response.json(), None
    except ValueError:
        return None, "empty body" if _body_len(response) == 0 else "response is not valid JSON"
    except Exception:
        return None, "response could not be read"


def _body_len(response) -> int:
    try:
        return len(response.content or b"")
    except Exception:
        return -1


def unexpected_detail(response, what: str, reason: str) -> str:
    """Human detail for a 200 whose body is not Ollama (no parser text, no body content)."""
    headers = getattr(response, "headers", None) or {}
    server = headers.get("Server")
    parts = [f"len={_body_len(response)}"]
    if isinstance(server, str) and server:
        parts.append(f"Server: {server}")
    return f"HTTP {response.status_code} but {what} is not an Ollama response ({reason}; {', '.join(parts)})"


def not_ollama_detail(response, what: str) -> str:
    """Plain-language reason for a status code that no Ollama endpoint should give."""
    code = response.status_code
    if code in (301, 302, 303, 307, 308):
        return f"HTTP {code} redirect (not followed) — likely a login page or auth front end"
    if code == 404:
        return f"HTTP 404 from {what} — reachable, but not an Ollama API"
    return f"HTTP {code} from {what}"


def parse_ollama(response, key: str, kind: type):
    """Validate a 200 body as an Ollama response with ``key`` of type ``kind``.

    Returns ``(data, None)`` when valid, else ``(None, reason)``.
    """
    data, err = safe_json(response)
    if err:
        return None, err
    if not isinstance(data, dict):
        return None, "JSON body is not an object"
    if not isinstance(data.get(key), kind):
        return None, f"JSON body has no '{key}' {kind.__name__}"
    return data, None
