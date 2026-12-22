"""
Shared target helpers: scope detection, failure classification, and
per-target credential handling.

Credentials are carried as an explicit ``headers`` dict passed to each module
call and attached to target requests only via :func:`req_kwargs`. They are
never stored on a session, never attached to third-party requests (OSV), and
never echoed — callers show :func:`credentials_label` instead.
"""
from __future__ import annotations

import base64
import ipaddress
import re
import socket
import ssl
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote, urlparse

import requests
from rich.text import Text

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


class HostError(ValueError):
    """Bad ``--host`` input. Messages never contain the host, which may carry a password."""


_HOST_RE = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?")
MAX_HOST_CHARS = 2048


def check_host(host: str) -> str:
    """
    Validate ``--host`` once and return it ready to use: surrounding blanks and a
    trailing slash removed, ``http://`` added when there is no scheme. Raises
    :class:`HostError` for anything that cannot be a http(s) address.
    """
    host = (host or "").strip()
    if not host:
        raise HostError("it is empty")
    if len(host) > MAX_HOST_CHARS:
        raise HostError(f"it is longer than {MAX_HOST_CHARS} characters")
    if any(ord(c) < 33 and c != " " or ord(c) == 127 for c in host) or " " in host:
        raise HostError("it contains spaces or control characters")
    if "://" not in host:
        host = f"http://{host}"
    try:
        parsed = urlparse(host)
        hostname, _ = parsed.hostname, parsed.port  # reading .port is what rejects a bad port
    except ValueError:
        raise HostError("it is not a valid URL (check brackets and the port number)") from None
    if parsed.scheme not in ("http", "https"):
        raise HostError("the scheme must be http or https")
    if not hostname:
        raise HostError("it has no host name")
    if ":" in hostname:  # an IPv6 literal
        try:
            ipaddress.ip_address(hostname.split("%", 1)[0])
        except ValueError:
            raise HostError("it has an invalid IPv6 address") from None
    else:
        name = hostname[:-1] if hostname.endswith(".") else hostname  # one trailing dot (an absolute name) is fine
        if not name.isascii():
            raise HostError(
                "non-ASCII host names are not supported; use the IP address or a Punycode host name "
                "(for example xn--mnchen-3ya.de)")
        labels = name.split(".")
        if "" in labels:
            raise HostError("the host name contains an empty label (two dots in a row, or a leading dot)")
        if any(len(label) > 63 for label in labels):
            raise HostError("a host name label exceeds 63 characters")
        if len(name) > 253 or not _HOST_RE.fullmatch(name):
            raise HostError("the host name is too long or has characters a host name cannot have")
        if name != hostname:  # keep userinfo, port and path; drop only the dot, so the name matches loopback checks
            netloc = parsed.netloc
            at = netloc.rfind("@") + 1
            host_part = re.sub(r"\.(?=(?::[0-9]+)?$)", "", netloc[at:], count=1)
            host = parsed._replace(netloc=netloc[:at] + host_part).geturl()
    return host.rstrip("/")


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


class RequestRejected(requests.ConnectionError):
    """
    A request that could not be made or whose answer could not be used, for a
    reason that is not an ordinary network failure. ``kind`` names the cause so
    the user is told the truth. Messages never contain a header or credential.
    """

    kind = "other"


class MalformedRedirect(RequestRejected):
    """A 3xx whose Location header cannot be parsed, so the exchange is unusable."""

    kind = "redirect"


class BadCredentialText(RequestRejected):
    """A header or credential holds characters that cannot be sent in an HTTP header."""

    kind = "credential"


class BadProxySetting(RequestRejected):
    """The proxy setting (environment or configuration) is not a usable URL."""

    kind = "proxy"


def _raised_in(exc: BaseException, *, requests_function: tuple[str, ...] = (), name_part: str = "") -> bool:
    """True if the traceback passes through the named requests function, or any function whose name has ``name_part``."""
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        if code.co_filename.replace("\\", "/").find("/requests/") >= 0 and code.co_name in requests_function:
            return True
        if name_part and name_part in code.co_name:
            return True
        tb = tb.tb_next
    return False


def send(call, url: str, **kwargs):
    """
    ``call(url, **kwargs)`` for any outbound request, with the cause of an odd
    failure named correctly. requests parses the Location header even when
    redirects are not followed, so a hostile one raises a bare ValueError, which
    must not be confused with a bad proxy setting or a header that cannot be sent.
    """
    try:
        return call(url, **kwargs)
    except (ValueError, requests.exceptions.InvalidURL) as e:
        if _raised_in(e, requests_function=("get_redirect_target", "resolve_redirects")):
            raise MalformedRedirect("malformed redirect") from None
        if isinstance(e, requests.exceptions.InvalidProxyURL) or _raised_in(e, name_part="prox"):
            raise BadProxySetting("proxy setting is invalid") from None
        if isinstance(e, UnicodeEncodeError):
            raise BadCredentialText("header or credential cannot be sent") from None
        if isinstance(e, requests.exceptions.InvalidURL):
            try:
                requests.Request("GET", url).prepare()
            except requests.RequestException:
                raise e from None  # the URL itself is bad
            raise BadProxySetting("proxy setting is invalid") from None  # the URL is fine, so the proxy is not
        if isinstance(e, requests.RequestException):
            raise
        raise RequestRejected("request could not be made") from None


def classify_failure(exc: BaseException) -> str:
    """
    Name the kind of connection failure by walking the exception chain:
    ``redirect | credential | proxy | tls | dns | refused | timeout | other``.

    ReadTimeout counts as ``timeout``: the peer accepted the connection but
    never answered, so nothing could be assessed there either.
    """
    if isinstance(exc, RequestRejected):
        return exc.kind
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
        "redirect": f"malformed redirect: {h} sent a Location header that cannot be parsed",
        "credential": "a request header or credential contains characters that cannot be sent in an HTTP header",
        "proxy": "the proxy setting is invalid (check HTTP_PROXY, HTTPS_PROXY and ALL_PROXY)",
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


_UNSENDABLE = "{} contains characters that cannot be sent in an HTTP header (only Latin-1 text can); check for a pasted curly quote or similar"


def _sendable(text: str) -> bool:
    """HTTP header text is sent as Latin-1."""
    try:
        text.encode("latin-1")
    except UnicodeEncodeError:
        return False
    return True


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
        if not (_sendable(name) and _sendable(value)):
            raise CredentialError(_UNSENDABLE.format("--header"))
        headers[name] = value
    if bearer_token:
        token = bearer_token.strip()
        if not token or any(c in token for c in "\r\n"):
            raise CredentialError("bearer token is empty or contains newlines")
        if not _sendable(token):
            raise CredentialError(_UNSENDABLE.format("the bearer token"))
        if any(k.lower() == "authorization" for k in headers):
            raise CredentialError("Authorization was given both as --header and as a bearer token")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def with_url_credentials(host: str, headers: dict[str, str]) -> dict[str, str]:
    """``user:password@`` in the target URL, turned into a Basic header."""
    parsed = _parse(host)
    if parsed.username is None and parsed.password is None:
        return headers
    if any(k.lower() == "authorization" for k in headers):
        raise CredentialError("Authorization was given both in the URL and as a header or token")
    pair = f"{unquote(parsed.username or '')}:{unquote(parsed.password or '')}"
    return {**headers, "Authorization": "Basic " + base64.b64encode(pair.encode("utf-8")).decode("ascii")}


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


class _NoNetrc(requests.auth.AuthBase):
    """
    Changes nothing. Passing any ``auth`` stops requests from reading netrc,
    which would add an Authorization header or replace the supplied one.
    """

    def __call__(self, request):
        return request


NO_NETRC = _NoNetrc()


def req_kwargs(host: str, headers: dict | None) -> dict:
    """
    requests kwargs for a target request. Redirects are never followed: they can
    lead off the target (a login provider, say) and would hide the challenge.
    A loopback target never goes through a proxy; a remote one keeps the
    environment's proxy and CA bundle settings.
    """
    kwargs: dict = {"allow_redirects": False, "auth": NO_NETRC}
    hostname = hostname_of(host)
    if is_loopback_host(hostname) or hostname in ("0.0.0.0", "::"):
        kwargs["proxies"] = {"http": None, "https": None, "all": None}
    if headers:
        kwargs["headers"] = headers
    return kwargs


def credentials_label(headers: dict | None) -> str:
    return "supplied" if headers else "none"


def is_challenged(response) -> bool:
    return getattr(response, "status_code", None) in CHALLENGE_STATUSES


# ---------------------------------------------------------------------------
# Response validation: is this actually Ollama?
# ---------------------------------------------------------------------------

NOT_APPLICABLE = "NOT_APPLICABLE"

_BIDI = {chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))}


def clean(value) -> str:
    """
    One line of printable text, for anything the target or a third party sent:
    control characters (ESC sequences included), lone surrogates and bidi
    overrides are removed, and line breaks become spaces.
    """
    out = []
    for ch in str(value):
        if ch in "\r\n\t\u2028\u2029":
            out.append(" ")
        elif unicodedata.category(ch) not in ("Cc", "Cs") and ch not in _BIDI:
            out.append(ch)
    return "".join(out)


def scrub(data):
    """:func:`clean` applied to every string in a findings structure."""
    if isinstance(data, str):
        return clean(data)
    if isinstance(data, dict):
        return {scrub(k): scrub(v) for k, v in data.items()}
    if isinstance(data, list):
        return [scrub(v) for v in data]
    return data


def plain(value, style: str = "") -> Text:
    """For console output: shown literally, never parsed as Rich markup."""
    return Text(clean(value), style=style)


_SHOW_KEYS = ("modelfile", "template", "system", "details", "capabilities", "model_info", "parameters", "license")


class Unreadable(Exception):
    """A model could not be read, so nothing about it was checked."""


def read_show(send) -> dict:
    """
    Run ``send()`` (a POST to /api/show) and return the body, or raise
    :class:`Unreadable`. A refusal, timeout or odd body is never an empty model.
    """
    try:
        r = send()
    except requests.Timeout:
        raise Unreadable("/api/show timed out") from None
    except requests.RequestException:
        raise Unreadable("/api/show request failed") from None
    if r.status_code != 200:
        raise Unreadable(f"/api/show returned HTTP {r.status_code}")
    data, why = safe_json(r)
    if why:
        raise Unreadable(f"/api/show: {why}")
    if not isinstance(data, dict) or not any(key in data for key in _SHOW_KEYS):
        raise Unreadable("/api/show: not an Ollama model description")
    for key in ("modelfile", "template", "system"):
        if data.get(key) is not None and not isinstance(data[key], str):
            raise Unreadable(f"/api/show: '{key}' is not text")
    if not any(data.get(key) for key in ("modelfile", "template", "system")):
        raise Unreadable("/api/show: show response missing modelfile")
    return data


def unreadable_summary(unreadable: dict[str, str], total: int) -> str:
    seen = "; ".join(f"{name}: {why}" for name, why in list(unreadable.items())[:3])
    more = f"; and {len(unreadable) - 3} more" if len(unreadable) > 3 else ""
    return f"could not read {len(unreadable)} of {total} model(s) ({seen}{more})"


def model_names(entries: list) -> list[str] | None:
    """Names from a model list, or None if any entry is not a named model."""
    if all(isinstance(m, dict) and isinstance(m.get("name"), str) and m["name"] for m in entries):
        return [m["name"] for m in entries]
    return None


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
