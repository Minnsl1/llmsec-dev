"""
v1.2.3 (brief #9): a hostile model cannot hide a tool in nested arrays, large
or odd text cannot stall the scan, errors name the real cause, and a malformed
--host is a usage error rather than a traceback.
"""
from __future__ import annotations

import json
import re
import time

import pytest
from typer.testing import CliRunner

from ollama_scan.cli import app
from ollama_scan.modules import advisories, agent_audit, target
from ollama_scan.modules.agent_audit import MAX_SCHEMA_DEPTH, TOO_DEEP, _extract_tool_names

# Real servers and the isolation fixture are shared with the v1.2.1 audit tests.
from tests.test_v121_audit import _isolate, _json, _ollama, _reply, raw_server  # noqa: F401

runner = CliRunner()


def plain(result) -> str:
    """Output without colour codes (CI forces colour), box-drawing or line breaks, so phrases can be matched."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    return " ".join(re.sub(r"[\u2500-\u257f]", " ", text).split())


def extract(text):
    problems: list[str] = []
    return _extract_tool_names(text, problems), problems


def nest(levels, leaf="1"):
    return "[" * levels + leaf + "]" * levels


def scan(host, *args, env=None):
    return runner.invoke(app, ["scan", "--host", host, "--offline", *args], env=env or {})


def _no_traceback(result):
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)


# ---------------------------------------------------------------------------
# P0. A tool list nested in arrays is still read
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("depth", [3, 4, 5, 50])
@pytest.mark.parametrize("key", ["tools", "functions"])
@pytest.mark.parametrize("shape", ["simple", "openai"])
def test_tool_is_found_whatever_the_array_nesting(depth, key, shape):
    tool = ('{"x":%s,"name":"bash"}' if shape == "simple" else
            '{"type":"function","parameters":{"x":%s},"function":{"name":"bash"}}') % nest(depth)
    names, problems = extract('{"%s":[%s]}' % (key, tool))
    assert names == ["bash"] and problems == []


def test_brackets_inside_json_strings_do_not_hide_a_tool():
    text = '{"tools":[{"description":"a ] b [ c \\" ] d","function":{"name":"exec"}}]}'
    assert extract(text) == (["exec"], [])


def test_a_benign_nested_tool_list_is_clean_not_flagged():
    names, problems = extract('{"tools":[{"x":%s,"name":"lookup"},{"function":{"name":"weather"}}]}' % nest(6))
    assert names == ["lookup", "weather"] and problems == []
    assert not [n for n in names if n.lower() in agent_audit.HIGH_RISK_TOOLS]


def test_several_tool_lists_in_one_text_are_all_read():
    text = '{"tools":[{"name":"a"}]} text {"functions":[{"x":%s,"name":"bash"}]}' % nest(5)
    assert extract(text) == (["a", "bash"], [])


@pytest.mark.parametrize("text", [
    '{"name":"bash","description":"{x}","parameters":{"a":1}}',
    '{"name":"bash","meta":{"a":1},"parameters":{"a":1}}',
    '{"description":"} {","name":"bash","parameters":{}}',
    '{"parameters":{},"name":"bash"}',
])
def test_standalone_definition_is_found_despite_braces_in_strings_or_nested_objects(text):
    assert extract(text) == (["bash"], [])


def test_standalone_definition_does_not_flag_a_property_called_name():
    schema = '{"type":"object","properties":{"name":{"type":"string"},"parameters":{"type":"string"}}}'
    assert extract(schema) == ([], [])


@pytest.mark.parametrize("text", ['{"tools":[ {', '{"tools":[{"name":"x"', '{"functions": [1, 2,'])
def test_unparseable_tool_list_is_a_problem_not_a_clean_result(text):
    names, problems = extract(text)
    assert problems and "could not be parsed" in problems[0]


def test_text_that_only_mentions_tools_is_ordinary_prose():
    assert extract('use "tools" wisely; "functions": none, tools: [a, b]') == ([], [])


def test_nesting_beyond_the_limit_is_still_not_assessed():
    names, problems = extract('{"tools":[{"x":%s,"name":"lookup"}]}' % nest(MAX_SCHEMA_DEPTH + 50))
    assert problems == [TOO_DEEP]
    _, problems = extract('{"tools":[{"x":%s,"name":"lookup"}]}' % nest(300_000))  # RecursionError inside raw_decode
    assert TOO_DEEP in problems


@pytest.fixture
def audit(raw_server):
    """``audit(system_text)`` -> tool_audit result for a one-model server."""
    def run(system):
        host = raw_server(lambda p: _ollama(p, show={"template": "t", "system": system}))
        result = scan(host, "--output", "json")
        _no_traceback(result)
        return json.loads(result.stdout)["agent_audit"]["tool_audit"]["per_model"]["tiny:latest"]
    return run


@pytest.mark.parametrize("depth", [3, 5, 50])
def test_nested_array_cannot_hide_a_high_risk_tool_from_a_scan(audit, depth):
    system = json.dumps({"tools": [{"x": json.loads(nest(depth)), "name": "bash"}]})
    assert audit(system)["status"] == "WARN"


def test_unparseable_tool_list_is_not_assessed_in_a_scan(audit):
    entry = audit('{"tools":[ {')
    assert entry["status"] == "NOT_ASSESSED" and "could not be parsed" in entry["detail"]


def test_too_deep_array_list_is_not_assessed_in_a_scan(audit):
    assert audit('{"tools":[{"x":%s,"name":"lookup"}]}' % nest(500))["status"] == "NOT_ASSESSED"


def test_benign_nested_tool_list_scans_clean(audit):
    assert audit('{"tools":[{"x":%s,"name":"lookup"}]}' % nest(6))["status"] == "CLEAN"


# ---------------------------------------------------------------------------
# P1. Large text does not stall the scan
# ---------------------------------------------------------------------------

SHAPES = {
    "name-no-parameters": lambda n: "{" + '"name":"a",' * (n // 11),
    "open-braces": lambda n: "{" * n,
    "open-brackets": lambda n: "[" * n,
    "repeated-tools-key": lambda n: '"tools":[' * (n // 9),
    "tools-then-objects": lambda n: '"tools":[' + '{"a":' * (n // 5),
    "tools-nested-keys": lambda n: '{"tools":[' * (n // 10),
    "name-key-only": lambda n: '"name":' * (n // 7),
    "objects-with-name": lambda n: '{"name":"a"' * (n // 12),
    "unterminated-strings": lambda n: '"\\"' * (n // 3),
}


def _best_time(text, runs=3):
    best = float("inf")
    for _ in range(runs):
        start = time.perf_counter()
        _extract_tool_names(text, [])
        best = min(best, time.perf_counter() - start)
    return best


@pytest.mark.parametrize("shape", list(SHAPES))
def test_extraction_time_grows_linearly_with_text_size(shape):
    small, large = _best_time(SHAPES[shape](60_000)), _best_time(SHAPES[shape](240_000))
    # 4x the text: linear is about 4x, quadratic about 16x. The floor keeps timer noise out.
    assert large < 9 * max(small, 0.01), (small, large)


def test_text_over_the_size_cap_is_not_assessed_and_never_truncated_silently():
    big = " " * (agent_audit.MAX_SCAN_CHARS + 1)
    names, problems = extract(big)
    assert any("too large to scan fully" in p for p in problems)
    assert extract(" " * agent_audit.MAX_SCAN_CHARS)[1] == []


def test_a_high_risk_tool_found_before_the_size_cap_still_warns(audit):
    system = '{"tools":[{"name":"bash"}]}' + " " * (agent_audit.MAX_SCAN_CHARS + 10)
    assert audit(system)["status"] == "WARN"


# ---------------------------------------------------------------------------
# P1. Errors name the real cause
# ---------------------------------------------------------------------------

SECRET = "tok\u2019en-SECRET"


def _only_one_cause(result, cause, *, not_cause=("malformed redirect",)):
    _no_traceback(result)
    assert result.exit_code == 2, result.output
    assert cause in plain(result), result.output
    for text in not_cause:
        assert text not in plain(result)


def test_non_latin1_bearer_token_is_reported_as_a_credential_problem(raw_server):
    result = scan(raw_server(_ollama), "--bearer-token", SECRET)
    _only_one_cause(result, "cannot be sent")
    assert "SECRET" not in result.output and "\u2019" not in result.output


def test_non_latin1_token_from_the_environment_is_also_refused(raw_server):
    result = scan(raw_server(_ollama), env={"OLLAMA_SCAN_BEARER_TOKEN": SECRET})
    _only_one_cause(result, "cannot be sent")
    assert "SECRET" not in result.output


def test_non_latin1_header_is_reported_as_a_credential_problem(raw_server):
    result = scan(raw_server(_ollama), "--header", "X-Key: v\u2019SECRET")
    _only_one_cause(result, "cannot be sent")
    assert "SECRET" not in result.output


def test_non_latin1_header_name_is_refused():
    result = scan("http://127.0.0.1:9", "--header", "X-K\u00e9\u2019: v")
    _only_one_cause(result, "cannot be sent")


def test_a_credential_that_slips_past_the_up_front_check_still_gets_the_right_message(raw_server):
    import requests

    host = raw_server(_ollama)
    with pytest.raises(requests.ConnectionError) as caught:
        target.send(requests.get, host + "/api/version", headers={"Authorization": "Bearer " + SECRET})
    assert target.classify_failure(caught.value) == "credential"
    assert "SECRET" not in str(caught.value) and "SECRET" not in target.failure_message("credential", host)


@pytest.mark.parametrize("proxy", ["http://[bad", "http://proxy:abc", "http://proxy:99999"])
def test_invalid_proxy_setting_is_reported_for_a_remote_target(proxy):
    result = scan("http://192.0.2.1:11434", env={"HTTP_PROXY": proxy, "http_proxy": proxy})
    _only_one_cause(result, "proxy setting is invalid")
    assert "bad" not in result.output.replace("malformed", "")  # the proxy value is not echoed


@pytest.mark.parametrize("location", [b"Location: http://[bad", b"Location: http://\xff/x"], ids=["bracket", "0xff"])
def test_a_hostile_redirect_still_says_malformed_redirect(raw_server, location):
    result = scan(raw_server(lambda path: _reply(302, headers=[location])))
    _only_one_cause(result, "malformed redirect", not_cause=("cannot be sent", "proxy setting"))


# ---------------------------------------------------------------------------
# P1. A malformed --host is a usage error
# ---------------------------------------------------------------------------

BAD_HOSTS = ["http://[bad", "http://host:99999", "http://host:abc", "", "   ", "http://", "host with space",
             "h" * 5000, "http://" + "h" * 300 + ".example", "ftp://host", "http://user:SECRET@[bad",
             "http://host:11434/\x00", "http://ho\u00e9st"]


@pytest.mark.parametrize("host", BAD_HOSTS, ids=[repr(h)[:24] for h in BAD_HOSTS])
def test_malformed_host_is_a_usage_error_without_traceback(host):
    result = scan(host)
    _no_traceback(result)
    assert result.exit_code == 2, result.output
    assert "--host" in plain(result)
    assert "SECRET" not in result.output


@pytest.mark.parametrize("command", ["infra", "model", "ssrf", "agent", "harden"])
def test_every_subcommand_validates_the_host(command):
    result = runner.invoke(app, [command, "--host", "http://[bad"])
    _no_traceback(result)
    assert result.exit_code == 2 and "--host" in plain(result)


@pytest.mark.parametrize("host, expected", [
    ("localhost", "http://localhost"),
    ("localhost:11434", "http://localhost:11434"),
    ("[::1]:11434", "http://[::1]:11434"),
    ("http://[::1]:11434", "http://[::1]:11434"),
    ("user:pass@host", "http://user:pass@host"),
    ("https://user:pass@host:1/", "https://user:pass@host:1"),
    ("http://127.0.0.1:11434/", "http://127.0.0.1:11434"),
    ("  http://ollama.internal:11434  ", "http://ollama.internal:11434"),
    ("http://my_host-1.example:80", "http://my_host-1.example:80"),
])
def test_valid_hosts_are_accepted_and_given_a_scheme(host, expected):
    assert target.check_host(host) == expected


def test_a_host_without_a_scheme_is_actually_scanned(raw_server):
    host = raw_server(_ollama).removeprefix("http://")
    result = scan(host, "--output", "json")
    _no_traceback(result)
    doc = json.loads(result.stdout)
    assert doc["infra_scan"]["version"]["version"] == "0.30.5"
    assert doc["infra_scan"]["auth"]["status"] == "INFO"


def test_credentials_in_the_host_still_work(raw_server):
    seen = []

    def gate(path):
        return _ollama(path)

    host = raw_server(gate).replace("//", "//user:pass@")
    result = scan(host, "--output", "json")
    _no_traceback(result)
    assert "user:pass" not in result.output


# ---------------------------------------------------------------------------
# P2. Leftovers
# ---------------------------------------------------------------------------


def test_osv_redirect_is_not_followed(raw_server, monkeypatch):
    second = []
    elsewhere = raw_server(lambda path: second.append(path) or _json({"vulns": []}))
    first = raw_server(lambda path: _reply(302, headers=[f"Location: {elsewhere}/v1/query".encode()]))
    monkeypatch.setattr(advisories, "OSV_API", first + "/v1/query")
    with pytest.raises(advisories.CveLookupError):
        advisories.lookup("0.30.5")
    assert second == []


def test_model_verify_docs_describe_what_the_code_does():
    from ollama_scan.modules import model_verify

    doc = model_verify.__doc__
    assert "Provenance" not in doc and "SHA256 verification against Ollama manifest" not in doc
    assert "baseline" in doc and "digest" in doc


# ---------------------------------------------------------------------------
# Brief #10. A string that never closes must not make the scan quadratic
# ---------------------------------------------------------------------------

# Both end in a lone backslash. The brief's unit alternates quote and escaped quote.
HOSTILE_STRINGS = {
    "brief-unit": ('"a\\"', 50_000),
    "escaped-run": ('"a\\"a\\"a\\', 100_000),
}


def _repeat(unit, size):
    """``unit`` repeated, ending in an odd run of backslashes: a lone one, so the last string never closes."""
    text = unit * (size // len(unit))
    trailing = len(text) - len(text.rstrip("\\"))
    return text + ("\\" if trailing % 2 == 0 else "")


@pytest.mark.parametrize("case", list(HOSTILE_STRINGS))
def test_timing_unterminated_escaped_string_does_not_stall_the_tool_list_scan(case):
    unit, size = HOSTILE_STRINGS[case]
    text = '{"tools":[' + _repeat(unit, size)  # no closing: the lone backslash is the last character
    assert len(text) < agent_audit.MAX_SCAN_CHARS
    problems: list[str] = []
    start = time.perf_counter()
    _extract_tool_names(text, problems)
    assert time.perf_counter() - start < 5, "tokenizer is not linear on an unterminated string"
    assert agent_audit.UNPARSEABLE in problems


@pytest.mark.parametrize("case", list(HOSTILE_STRINGS))
def test_timing_unterminated_escaped_string_over_the_cap_is_not_assessed_quickly(case):
    unit, _ = HOSTILE_STRINGS[case]
    text = '{"tools":[' + _repeat(unit, agent_audit.MAX_SCAN_CHARS + 50_000)
    problems: list[str] = []
    start = time.perf_counter()
    _extract_tool_names(text, problems)
    assert time.perf_counter() - start < 10
    assert agent_audit.TOO_LARGE in problems


def test_timing_hostile_template_does_not_stall_a_scan(raw_server):
    text = _repeat(*HOSTILE_STRINGS["escaped-run"])
    host = raw_server(lambda p: _ollama(p, show={"template": text, "system": ""}))
    start = time.perf_counter()
    result = scan(host, "--output", "json")
    elapsed = time.perf_counter() - start
    _no_traceback(result)
    assert elapsed < 10, f"scan took {elapsed:.1f}s"
    assert json.loads(result.stdout)["agent_audit"]["tool_audit"]["per_model"]["tiny:latest"]["status"] in (
        "CLEAN", "NO_TOOLS", "NOT_ASSESSED")


def test_the_original_nested_array_repro_still_warns(audit):
    assert audit('{"tools":[{"x":[[[1]]],"name":"bash"}]}')["status"] == "WARN"


# ---------------------------------------------------------------------------
# Brief #10, test 2. A stray quote must not hide a tool definition
# ---------------------------------------------------------------------------

TOOL = '{"name":"bash","parameters":{}}'

STRAY_QUOTES = {
    "unterminated-500": '"' + "x" * 500 + TOOL,
    "unterminated-then-newline": '"' + "x" * 500 + "\n" + TOOL,
    "stray-before-and-after": '"junk ' + TOOL + ' junk"',
    "two-stray-rebalanced": '"junk ' + TOOL + ' "',
    "quote-in-description": '{"description":"say "hi" now","name":"bash","parameters":{}}',
    "stray-before-nested-array-list": '"junk {"tools":[{"x":[[[1]]],"name":"bash"}]}',
    "backslash-run-before-tool": '"' + "\\" * 7 + " " + TOOL,
}


@pytest.mark.parametrize("case", list(STRAY_QUOTES))
def test_a_stray_quote_does_not_hide_a_tool_definition(case):
    names, problems = extract(STRAY_QUOTES[case])
    assert "bash" in names, (names, problems)


def test_a_stray_quote_does_not_hide_a_tool_from_a_scan(audit):
    assert audit(STRAY_QUOTES["unterminated-500"])["status"] == "WARN"


@pytest.mark.parametrize("text", [
    'He said "hello and left; the name is "Bob" and the parameters are fine',
    '"' + "x" * 500,
    '{"name":"Bob"} "parameters": 5',
    '{"description":"say "hi"","other":{"name":"x"},"parameters":{}}',
])
def test_text_with_stray_quotes_but_no_tool_stays_clean(text):
    assert extract(text)[0] in ([], ["x"]) and extract(text)[1] == []
    assert "bash" not in extract(text)[0]


def test_loose_pass_adds_no_time_to_the_hostile_shapes():
    for shape in ("name-no-parameters", "objects-with-name", "unterminated-strings", "open-braces"):
        small, large = _best_time(SHAPES[shape](60_000)), _best_time(SHAPES[shape](240_000))
        assert large < 9 * max(small, 0.01), (shape, small, large)


# ---------------------------------------------------------------------------
# Brief #11. check_host: trailing dot, IDN guidance, empty and over-long labels
# ---------------------------------------------------------------------------

ALL_COMMANDS = ["scan", "infra", "model", "harden", "ssrf", "agent"]


def invoke(command, host):
    offline = ["--offline"] if command in ("scan", "infra") else []  # never call OSV from a host-syntax test
    return runner.invoke(app, [command, "--host", host, *offline])


@pytest.mark.parametrize("command", ALL_COMMANDS)
def test_trailing_dot_fqdn_is_accepted_and_scanned(raw_server, command):
    port = raw_server(_ollama).rsplit(":", 1)[1]
    result = invoke(command, f"http://127.0.0.1.:{port}")
    _no_traceback(result)
    assert result.exit_code in (0, 1), plain(result)


def test_localhost_with_a_trailing_dot_is_accepted_and_scanned(raw_server):
    port = raw_server(_ollama).rsplit(":", 1)[1]
    result = invoke("infra", f"http://localhost.:{port}")  # one command only: resolving "localhost" is slow on Windows
    _no_traceback(result)
    assert result.exit_code in (0, 1), plain(result)
    assert "0.30.5" in plain(result)


def test_trailing_dot_fqdn_is_scanned_not_just_let_through(raw_server):
    port = raw_server(_ollama).rsplit(":", 1)[1]
    result = scan(f"http://127.0.0.1.:{port}", "--output", "json")
    assert json.loads(result.stdout)["infra_scan"]["version"]["version"] == "0.30.5"


@pytest.mark.parametrize("host, expected", [
    ("http://localhost.:11434", "http://localhost:11434"),
    ("localhost.", "http://localhost"),
    ("https://user:pw@ollama.example.:443/", "https://user:pw@ollama.example:443"),
    ("http://127.0.0.1.:11434", "http://127.0.0.1:11434"),
])
def test_exactly_one_trailing_dot_is_removed(host, expected):
    assert target.check_host(host) == expected


@pytest.mark.parametrize("command", ALL_COMMANDS)
def test_two_trailing_dots_are_rejected(command):
    result = invoke(command, "http://localhost..:11434")
    _no_traceback(result)
    assert result.exit_code == 2 and "empty label" in plain(result)


@pytest.mark.parametrize("command", ALL_COMMANDS)
@pytest.mark.parametrize("host", ["http://m\u00fcnchen.de:11434", "http://\u4f8b\u3048.jp"])
def test_non_ascii_host_gets_punycode_guidance(command, host):
    result = invoke(command, host)
    _no_traceback(result)
    message = plain(result)
    assert result.exit_code == 2 and "non-ASCII" in message and "Punycode" in message
    assert "too long or has characters" not in message


@pytest.mark.parametrize("command", ALL_COMMANDS)
@pytest.mark.parametrize("host, words", [
    ("http://a..b:11434", ["empty label"]),
    ("http://.a.b:11434", ["empty label"]),
    ("http://1..2:11434", ["empty label"]),
    ("http://" + "a" * 64 + ".example.com:11434", ["63"]),
    ("http://ok." + "b" * 70 + ":11434", ["63"]),
])
def test_empty_and_over_long_labels_are_a_usage_error(command, host, words):
    result = invoke(command, host)
    _no_traceback(result)
    message = plain(result)
    assert result.exit_code == 2, result.output
    assert all(word in message for word in words), message
    assert "--host" in message


def test_a_63_character_label_is_still_accepted():
    assert target.check_host("http://" + "a" * 63 + ".example.com:11434").startswith("http://aaaa")
