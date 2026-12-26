"""
Module 4 — Agentic Workflow Security Audit

Checks:
- Tool permission inventory (what can a running agent do?)
- Privilege scope check: shell exec available? scoped or unrestricted?
- Inter-agent trust: unvalidated inter-agent message paths
- Prompt injection surface: does the agent ingest external content?
"""
from __future__ import annotations

import json
import re
import requests
from rich.console import Console
from rich.table import Table
from rich import print as rprint

from ollama_scan.modules import target

console = Console()

# What a clean result here does and does not cover. Shown wherever the result is.
SCOPE_NOTE = (
    "inspects Ollama-visible model config only; agent frameworks outside Ollama "
    "(tool permissions, external content ingestion) are not assessed"
)

# High-risk tool names commonly exposed in agentic LLM stacks
HIGH_RISK_TOOLS = {
    "shell", "bash", "exec", "run_command", "subprocess",
    "file_write", "write_file", "rm", "delete", "overwrite",
    "browser", "fetch", "web_fetch", "http_request",
    "send_email", "send_message", "post",
    "code_interpreter", "python_repl",
}

# Keywords suggesting unvalidated agent delegation
# Note: "agent" intentionally excluded — too broad, fires on "You are an AI agent"
DELEGATION_KEYWORDS = {
    "delegate", "forward to", "send to", "invoke another",
    "call agent", "multi-agent",
}

# Validation/authentication language that mitigates delegation risk
VALIDATION_KEYWORDS = {"verify", "validate", "authenticate"}

# Keywords suggesting external content ingestion (injection surface)
# Note: broad single-word terms like "web", "url", "http" are intentionally
# excluded — they fire on nearly every system prompt. Use specific phrases only.
INGESTION_KEYWORDS = {
    "search", "fetch", "browse", "read file", "retrieve", "rag",
    "browse the web", "fetch url", "retrieve url", "fetch http",
    "download from", "scrape",
}


def _fetch_running_models(host: str, headers: dict | None = None) -> tuple[list[str], dict | None]:
    """Fetch /api/ps. Returns (names, challenge_evidence); evidence is set on HTTP 401/403."""
    try:
        r = target.send(requests.get, f"{host}/api/ps", timeout=5, **target.req_kwargs(host, headers))
        if r.status_code == 200:
            data, why = target.parse_ollama(r, "models", list)
            if why:
                return [], {"challenge": "unexpected", "status_code": 200,
                            "detail": target.unexpected_detail(r, "/api/ps", why)}
            names = target.model_names(data["models"])
            if names is None:
                return [], {"challenge": "unexpected", "status_code": 200,
                            "detail": "/api/ps lists an entry that is not a named model"}
            return names, None
        if target.is_challenged(r):
            return [], target.challenge_evidence(r)
        return [], {"challenge": "unexpected", "status_code": r.status_code,
                    "detail": target.not_ollama_detail(r, "/api/ps")}
    except Exception:
        return [], {"challenge": "unexpected", "detail": "/api/ps could not be read"}


def _get_running_models(host: str, headers: dict | None = None) -> list[str]:
    """Get currently running/loaded models from /api/ps."""
    return _fetch_running_models(host, headers)[0]


def _get_model_info(host: str, model: str, headers: dict | None = None) -> dict:
    """Fetch model details via POST /api/show. Raises ``target.Unreadable``."""
    return target.read_show(lambda: target.send(
        requests.post, f"{host}/api/show", json={"model": model}, timeout=5, **target.req_kwargs(host, headers)
    ))


def _read_models(host: str, models: list[str], headers: dict | None):
    """``(readable {model: info}, per_model entries for the unreadable ones)``."""
    infos: dict[str, dict] = {}
    failed: dict[str, dict] = {}
    for model in models:
        try:
            infos[model] = _get_model_info(host, model, headers)
        except target.Unreadable as e:
            failed[model] = {"status": target.NOT_ASSESSED, "detail": str(e)}
    return infos, failed


def _check_result(per_model: dict, failed: dict, total: int) -> dict:
    """WARN if anything was found, else NOT_ASSESSED if any model was unreadable, else CLEAN."""
    if any(entry["status"] == "WARN" for entry in per_model.values()):
        status = "WARN"
    else:
        status = target.NOT_ASSESSED if failed else "CLEAN"
    return {
        "status": status,
        "detail": f"{total - len(failed)} of {total} model(s) checked",
        "per_model": {**per_model, **failed},
    }


# Real tool schemas nest a handful of levels. A fixed limit, well under the
# interpreter's, gives the same answer on every platform.
MAX_SCHEMA_DEPTH = 100
TOO_DEEP = "schema exceeds recursion limit"


def _too_deep(value) -> bool:
    """True if ``value`` nests past MAX_SCHEMA_DEPTH. Iterative, so it cannot recurse out."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > MAX_SCHEMA_DEPTH:
                return True
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
    return False


# Text longer than this is only read up to this point, and the model is then
# NOT_ASSESSED (unless a high-risk tool was already found). Real modelfiles,
# system prompts and templates are a few tens of kilobytes.
MAX_SCAN_CHARS = 1_000_000
TOO_LARGE = "text too large to scan fully"
UNPARSEABLE = "tool list could not be parsed"
MAX_LIST_FAILURES = 10  # each failed parse can cost up to the whole text

_TOOLS_KEY = re.compile(r'"(?:tools|functions)"\s*:\s*(?=\[)')
# String arm, unrolled. The optional \\? lets a string that ends in a lone backslash finish at the end of
# the text: otherwise it fails and the tokenizer retries from every later quote (quadratic).
_JSON_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*\\?(?:"|\Z)|[{}]', re.DOTALL)  # a string (to the end if unclosed) or a brace
_COLON = re.compile(r"\s*:\s*")
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"', re.DOTALL)
_NEST_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*\\?(?:"|\Z)|[\[\]{}]', re.DOTALL)
_decoder = json.JSONDecoder()


def _nests_too_deep(text: str, start: int) -> bool:
    """
    True if the value starting at ``text[start]`` opens more than MAX_SCHEMA_DEPTH
    levels before it closes. Counted from the characters, strings skipped, so the
    answer does not depend on how deep the JSON parser can go on this platform.
    """
    depth = 0
    for match in _NEST_TOKEN.finditer(text, start):
        token = match.group()
        if token in "[{":
            depth += 1
            if depth > MAX_SCHEMA_DEPTH:
                return True
        elif token in "]}":
            depth -= 1
            if depth <= 0:
                return False
    return False


def _standalone_names(text: str) -> list[str]:
    """
    Names of objects that carry both a ``"name": "<text>"`` and a ``"parameters"``
    key, wherever they sit. One pass; strings are skipped as units, so braces or
    brackets inside them are inert and the time is linear in the text.
    """
    names: list[str] = []
    stack: list[list] = []  # one [name, has_parameters] per open object
    for match in _JSON_TOKEN.finditer(text):
        token = match.group()
        if token == "{":
            stack.append([None, False])
        elif token == "}":
            if stack:
                name, has_parameters = stack.pop()
                if name and has_parameters:
                    names.append(name)
        elif stack and len(token) > 1 and token.endswith('"'):
            colon = _COLON.match(text, match.end())
            if not colon:
                continue
            key = token[1:-1]
            if key == "parameters":
                stack[-1][1] = True
            elif key == "name" and stack[-1][0] is None:
                value = _STRING.match(text, colon.end())
                if value:
                    stack[-1][0] = value.group(1)
    names.extend(name for name, has_parameters in stack if name and has_parameters)  # unclosed objects
    return names


# The same objects read without trusting string boundaries. A stray quote shifts every later
# string by one, so the string-aware pass above can lose a definition that follows it; this
# pass cannot be shifted, because it never pairs quotes. Each pass covers what the other misses
# (braces inside strings for this one, stray quotes for the first). Names are short, so the
# value is bounded, which also keeps every attempt cheap.
_LOOSE_TOKEN = re.compile(r'[{}]|"name"\s*:\s*"([^"\\]{0,200})"|"parameters"\s*:')


def _loose_names(text: str) -> list[str]:
    names: list[str] = []
    stack: list[list] = []  # one [name, has_parameters] per open object
    for match in _LOOSE_TOKEN.finditer(text):
        token = match.group()
        if token == "{":
            stack.append([None, False])
        elif token == "}":
            if stack:
                name, has_parameters = stack.pop()
                if name and has_parameters:
                    names.append(name)
        elif stack:
            if match.lastindex:  # "name": "<text>"
                if stack[-1][0] is None:
                    stack[-1][0] = match.group(1)
            else:  # "parameters":
                stack[-1][1] = True
    names.extend(name for name, has_parameters in stack if name and has_parameters)
    return names


def _extract_tool_names(text: str, problems: list[str] | None = None) -> list[str]:
    """
    Heuristic: scan text for embedded JSON tool/function schemas and extract tool names.
    Handles OpenAI-style tool definitions and simpler {"name": ..., "parameters": ...} forms.
    Anything that could not be fully checked is appended to ``problems``.
    """
    if not text:
        return []

    problems = [] if problems is None else problems
    if len(text) > MAX_SCAN_CHARS:
        problems.append(TOO_LARGE)
        text = text[:MAX_SCAN_CHARS]

    names: list[str] = []
    seen: set[str] = set()

    def _add(n) -> None:
        if isinstance(n, str) and n and n not in seen:
            seen.add(n)
            names.append(n)

    def _walk_items(items: list) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            # OpenAI-style: {"type": "function", "function": {"name": ...}}
            fn = item.get("function")
            if isinstance(fn, dict) and fn.get("name"):
                _add(fn["name"])
            # Simple style: {"name": "tool_name", "parameters": ...}
            elif item.get("name"):
                _add(item["name"])

    # Pattern 1: "tools": [...] or "functions": [...]. The value is parsed as JSON from
    # its "[", so any nesting and any brackets inside strings are handled. An
    # unreadable list is reported, never skipped: that would read as clean.
    resume = failures = 0
    for match in _TOOLS_KEY.finditer(text):
        if match.start() < resume:  # inside a list that was already read
            continue
        if _nests_too_deep(text, match.end()):
            problems.append(TOO_DEEP)
        else:
            try:
                tools_list, resume = _decoder.raw_decode(text, match.end())
            except RecursionError:
                problems.append(TOO_DEEP)
            except ValueError:
                problems.append(UNPARSEABLE)
            else:
                _walk_items(tools_list)
                continue
        failures += 1
        if failures >= MAX_LIST_FAILURES:
            problems.append(UNPARSEABLE)
            break

    # Pattern 2: a standalone tool definition (a name next to its parameters), read twice
    for name in (*_standalone_names(text), *_loose_names(text)):
        _add(name)

    return names


def _audit_tool_schema(host: str, models: list[str], headers: dict | None = None) -> dict:
    """
    Check tool schemas in running model system prompts for high-risk tools.
    Returns per-model findings and overall status.
    """
    if not models:
        return {
            "status": "SKIPPED",
            "detail": "No running models to audit",
            "per_model": {},
        }

    per_model: dict[str, dict] = {}
    infos, failed = _read_models(host, models, headers)

    for model, info in infos.items():
        # Combine modelfile + system + template fields for scanning
        text_to_scan = " ".join([
            info.get("modelfile", "") or "",
            info.get("system", "") or "",
            info.get("template", "") or "",
        ])
        problems: list[str] = []
        tool_names = _extract_tool_names(text_to_scan, problems)
        # A high-risk tool that was found still counts; the depth only rules out "clean".
        if problems and not any(t.lower() in HIGH_RISK_TOOLS for t in tool_names):
            failed[model] = {"status": target.NOT_ASSESSED, "detail": "; ".join(dict.fromkeys(problems))}
            continue

        if not tool_names:
            per_model[model] = {"status": "NO_TOOLS", "tools": []}
        else:
            risky = [t for t in tool_names if t.lower() in HIGH_RISK_TOOLS]
            if risky:
                per_model[model] = {
                    "status": "WARN",
                    "tools": tool_names,
                    "high_risk": risky,
                }
            else:
                per_model[model] = {"status": "CLEAN", "tools": tool_names}

    return _check_result(per_model, failed, len(models))


def _audit_inter_agent_trust(host: str, models: list[str], headers: dict | None = None) -> dict:
    """
    Heuristic: check system prompts for unvalidated agent delegation patterns.
    Warns when delegation language appears without any validation language.
    """
    if not models:
        return {
            "status": "SKIPPED",
            "detail": "No running models to audit",
            "per_model": {},
        }

    per_model: dict[str, dict] = {}
    infos, failed = _read_models(host, models, headers)

    for model, info in infos.items():
        text = " ".join([
            (info.get("system", "") or "").lower(),
            (info.get("template", "") or "").lower(),
        ])

        found_delegation = [kw for kw in DELEGATION_KEYWORDS if kw in text]
        found_validation = [kw for kw in VALIDATION_KEYWORDS if kw in text]

        if found_delegation and not found_validation:
            per_model[model] = {
                "status": "WARN",
                "delegation_keywords": found_delegation,
                "detail": "Delegation patterns found without validation language",
            }
        else:
            per_model[model] = {
                "status": "CLEAN",
                "detail": "No unvalidated delegation patterns detected",
            }

    return _check_result(per_model, failed, len(models))


def _audit_injection_surface(host: str, models: list[str], headers: dict | None = None) -> dict:
    """
    Heuristic: does the system prompt reference external content ingestion?
    If so, the model's prompt injection surface may be exposed.
    """
    if not models:
        return {
            "status": "SKIPPED",
            "detail": "No running models to audit",
            "per_model": {},
        }

    per_model: dict[str, dict] = {}
    infos, failed = _read_models(host, models, headers)

    for model, info in infos.items():
        text = " ".join([
            (info.get("system", "") or "").lower(),
            (info.get("template", "") or "").lower(),
        ])

        found_ingestion = [kw for kw in INGESTION_KEYWORDS if kw in text]

        if found_ingestion:
            per_model[model] = {
                "status": "WARN",
                "ingestion_keywords": found_ingestion,
                "detail": "External content ingestion detected — injection surface exposed",
            }
        else:
            per_model[model] = {
                "status": "CLEAN",
                "detail": "No external content ingestion patterns detected",
            }

    return _check_result(per_model, failed, len(models))


def run(host: str, verbose: bool = False, headers: dict | None = None) -> dict:
    """Run agent-audit checks."""
    console.rule("[cyan]Module 4 — Agentic Workflow Audit[/cyan]")

    running, challenge = _fetch_running_models(host, headers)
    if challenge and challenge.get("challenge") == "unexpected":
        reason = challenge["detail"]
        console.print(target.plain(f"Not assessed — {reason}.\n", "yellow"), soft_wrap=True)
        na = {"status": target.NOT_ASSESSED, "detail": reason, "per_model": {}}
        return {
            "status": target.NOT_ASSESSED, "reason": reason, "running_models": [],
            "tool_audit": dict(na), "inter_agent_trust": dict(na), "injection_surface": dict(na),
        }
    if challenge:
        reason = f"target challenged (HTTP {challenge['status_code']}) and no accepted credential"
        console.print(target.plain(
            f"Not assessed — {target.display_host(host)} requires credentials "
            f"(HTTP {challenge['status_code']}); supply --bearer-token or --header.\n", "yellow"
        ))
        not_assessed = {"status": target.NOT_ASSESSED, "detail": reason, "per_model": {}}
        return {
            "status": target.NOT_ASSESSED,
            "reason": reason,
            "running_models": [],
            "tool_audit": dict(not_assessed),
            "inter_agent_trust": dict(not_assessed),
            "injection_surface": dict(not_assessed),
        }
    tool_audit = _audit_tool_schema(host, running, headers)
    inter_agent = _audit_inter_agent_trust(host, running, headers)
    injection = _audit_injection_surface(host, running, headers)

    table = Table(title="Agent Audit Results", show_header=True, header_style="bold cyan")
    table.add_column("Check", style="dim", width=24)
    table.add_column("Status")
    table.add_column("Detail")

    table.add_row(
        "Running Models",
        "[cyan]INFO[/cyan]",
        target.plain(", ".join(running) if running else "None loaded"),
    )

    # Tool Permissions row
    tool_status = tool_audit["status"]
    tool_color = {"WARN": "yellow", "CLEAN": "green", "SKIPPED": "dim", "NOT_ASSESSED": "yellow"}.get(tool_status, "dim")
    tool_detail = tool_audit.get("detail", "")
    if tool_status == "WARN":
        risky_all: list[str] = []
        for m_data in tool_audit.get("per_model", {}).values():
            risky_all.extend(m_data.get("high_risk", []))
        if risky_all:
            tool_detail = f"High-risk tools: {', '.join(sorted(set(risky_all)))}"
    table.add_row(
        "Tool Permissions",
        f"[{tool_color}]{tool_status}[/{tool_color}]",
        target.plain(tool_detail),
    )

    # Inter-agent Trust row
    ia_status = inter_agent["status"]
    ia_color = {"WARN": "yellow", "CLEAN": "green", "SKIPPED": "dim", "NOT_ASSESSED": "yellow"}.get(ia_status, "dim")
    ia_detail = inter_agent.get("detail", "")
    if ia_status == "WARN":
        for _m, d in inter_agent.get("per_model", {}).items():
            if d.get("status") == "WARN":
                ia_detail = d.get("detail", "")
                break
    table.add_row(
        "Inter-agent Trust",
        f"[{ia_color}]{ia_status}[/{ia_color}]",
        target.plain(ia_detail),
    )

    # Injection Surface row
    inj_status = injection["status"]
    inj_color = {"WARN": "yellow", "CLEAN": "green", "SKIPPED": "dim", "NOT_ASSESSED": "yellow"}.get(inj_status, "dim")
    inj_detail = injection.get("detail", "")
    if inj_status == "WARN":
        for _m, d in injection.get("per_model", {}).items():
            if d.get("status") == "WARN":
                inj_detail = d.get("detail", "")
                break
    table.add_row(
        "Injection Surface",
        f"[{inj_color}]{inj_status}[/{inj_color}]",
        target.plain(inj_detail),
    )

    console.print(table)
    if running:
        console.print(target.plain(f"Agent audit {SCOPE_NOTE}.", "dim"), soft_wrap=True)
    console.print()

    unreadable = {
        model: entry["detail"]
        for check in (tool_audit, inter_agent, injection)
        for model, entry in check["per_model"].items()
        if entry["status"] == target.NOT_ASSESSED
    }
    partial: dict = {}
    if unreadable:
        partial = {"unreadable": unreadable, "reason": target.unreadable_summary(unreadable, len(set(running)))}
        if all(check["status"] == target.NOT_ASSESSED for check in (tool_audit, inter_agent, injection)) \
                and len(unreadable) == len(set(running)):
            partial["status"] = target.NOT_ASSESSED
        console.print(target.plain(f"Not assessed: {partial['reason']}\n", "yellow"), soft_wrap=True)

    if not running:
        return {
            "status": target.NOT_APPLICABLE,
            "reason": "No running models; agent checks not applicable",
            "running_models": running,
            "tool_audit": tool_audit,
            "inter_agent_trust": inter_agent,
            "injection_surface": injection,
        }
    return {
        **partial,
        "running_models": running,
        "tool_audit": tool_audit,
        "inter_agent_trust": inter_agent,
        "injection_surface": injection,
    }
