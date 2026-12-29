"""
ollama-scan CLI — LLM infrastructure security scanner.
"""
import contextlib
import os
import sys
from typing import Annotated

import requests
import typer
from rich.console import Console
from rich.panel import Panel
from rich import print as rprint

from ollama_scan import console_encoding, get_version
from ollama_scan.modules import infra_scan, model_verify, ssrf_probe, agent_audit, config_harden, report, target

app = typer.Typer(
    name="ollama-scan",
    help="🔐 Security scanner for self-hosted LLM infrastructure.",
    no_args_is_help=True,
)

console = Console()


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"ollama-scan {get_version()}")
        raise typer.Exit()


@app.callback()
def _root(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", "-V", callback=_print_version, is_eager=True, help="Show the version and exit."),
    ascii_output: bool = typer.Option(
        None, "--ascii/--no-ascii", envvar="OLLAMA_SCAN_ASCII",
        help="Plain ASCII output. Default: automatic for piped output on a non-UTF-8 Windows console."),
) -> None:
    """🔐 Security scanner for self-hosted LLM infrastructure."""
    if console_encoding.should_use_ascii(ascii_output):
        ctx.call_on_close(console_encoding.install())

_FORMATS = ("markdown", "json", "html")
# Severity ordering for --fail-on; "never" disables severity-based failure.
_SEVERITY_RANK = {"INFO": -1, "LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
EXIT_FINDINGS = 1
EXIT_UNREACHABLE = 2
EXIT_PARTIAL_COVERAGE = 3
BEARER_ENV = "OLLAMA_SCAN_BEARER_TOKEN"

_CRED_HELP = "credential for a fronting reverse proxy; Ollama itself has no API-key auth."
HeaderOpt = Annotated[list[str], typer.Option(
    "--header", help=f"Extra request header 'Name: value' (repeatable); {_CRED_HELP}")]
TokenOpt = Annotated[str, typer.Option(
    "--bearer-token", envvar=BEARER_ENV, show_envvar=True,
    help=f"Bearer token sent as 'Authorization: Bearer ...'; {_CRED_HELP} "
         "Prefer the environment variable — command-line values land in shell history.")]
TokenEnvOpt = Annotated[str, typer.Option(
    "--bearer-token-env", help="Name of an environment variable holding the bearer token.")]
InsecureOpt = Annotated[bool, typer.Option(
    "--allow-insecure-token", help="Allow sending a credential over cleartext http:// to a non-loopback target.")]
OfflineOpt = Annotated[bool, typer.Option(
    "--offline", help="Make no third-party requests; the CVE check is reported as not assessed.")]
HostOpt = Annotated[str, typer.Option("--host", "-H", help="Ollama API base URL.")]
FailOnOpt = Annotated[str, typer.Option(
    "--fail-on", help="Exit 1 if overall severity is at least: low | medium | high | critical | never")]


def _target_unreachable(infra: dict) -> bool:
    """True when the infra module could not talk to Ollama at all."""
    return (
        infra.get("version", {}).get("status") == "unreachable"
        and infra.get("auth", {}).get("status") == "unreachable"
    )


def _unreachable_message(host: str, infra: dict | None = None, kind: str | None = None) -> str:
    kind = kind or (
        (infra or {}).get("version", {}).get("failure")
        or (infra or {}).get("auth", {}).get("failure")
        or "other"
    )
    return f"Could not reach Ollama — {target.failure_message(kind, host)}. Nothing scanned."


def _probe_reachable(host: str, headers: dict | None) -> str | None:
    """Light reachability probe for runs that skip the infra module. Returns a failure kind or None."""
    try:
        target.send(requests.get, f"{host}/api/version", timeout=3, **target.req_kwargs(host, headers))
        return None
    except (requests.ConnectionError, requests.Timeout) as e:
        return target.classify_failure(e)
    except requests.RequestException:
        return None  # reachable, just odd; modules report their own errors


def _check_host(host: str) -> str:
    """The validated, normalised ``--host``; a usage error (never echoing the host) when it cannot be used."""
    try:
        return target.check_host(host)
    except target.HostError as e:
        raise typer.BadParameter(str(e), param_hint="--host")


def _resolve_headers(host, header, bearer_token, bearer_token_env, allow_insecure_token) -> dict:
    """Build the per-target credential headers; usage error (never echoing values) on bad input."""
    token = bearer_token
    if bearer_token_env:
        token = os.environ.get(bearer_token_env)
        if not token:
            raise typer.BadParameter(
                f"environment variable {bearer_token_env} is not set or empty", param_hint="--bearer-token-env")
    try:
        headers = target.with_url_credentials(host, target.build_headers(header, token))
        target.require_secure_transport(host, headers, allow_insecure_token)
    except target.CredentialError as e:
        raise typer.BadParameter(str(e))
    return headers


def _banner():
    console.print(Panel.fit(
        f"[bold cyan]ollama-scan[/bold cyan]  [dim]v{get_version()}[/dim]\n"
        "[dim]LLM Infrastructure Security Scanner[/dim]",
        border_style="cyan",
    ))


def _validate_fail_on(fail_on: str) -> str:
    fail_on = fail_on.lower()
    if fail_on not in ("low", "medium", "high", "critical", "never"):
        raise typer.BadParameter("must be one of: low, medium, high, critical, never", param_hint="--fail-on")
    return fail_on


@app.command()
def scan(
    host: HostOpt = "http://localhost:11434",
    output: str = typer.Option("markdown", "--output", "-o", help="Report format: markdown | json | html"),
    report_file: str = typer.Option(None, "--report-file", "-f", help="Output file path (used with --output html)."),
    skip: list[str] = typer.Option([], "--skip", help="Skip a module: infra | model | ssrf | agent | harden"),
    profile: str = typer.Option("general", "--profile", "-p", help="Compliance profile: general | healthcare | enterprise | all"),
    fail_on: FailOnOpt = "high",
    header: HeaderOpt = [],
    bearer_token: TokenOpt = None,
    bearer_token_env: TokenEnvOpt = None,
    allow_insecure_token: InsecureOpt = False,
    offline: OfflineOpt = False,
    require_full_coverage: bool = typer.Option(
        False, "--require-full-coverage",
        help="Exit 3 if any module was skipped or could not assess the target (e.g. it requires credentials)."),
):
    """
    Run a full security scan of a local Ollama instance.

    Exit codes: 0 = below --fail-on threshold, 1 = findings at/above it,
    2 = target unreachable (nothing was scanned), 3 = partial coverage under
    --require-full-coverage (and nothing worse).
    """
    if output not in _FORMATS:
        raise typer.BadParameter(f"must be one of: {', '.join(_FORMATS)}", param_hint="--output")
    fail_on = _validate_fail_on(fail_on)
    host = _check_host(host)
    headers = _resolve_headers(host, header, bearer_token, bearer_token_env, allow_insecure_token)
    if report_file and output != "html":
        typer.echo("--report-file applies to --output html only; ignored", err=True)

    results = {}

    # In JSON and Markdown mode stdout must carry only the document: module/banner output goes to stderr.
    with contextlib.redirect_stdout(sys.stderr) if output != "html" else contextlib.nullcontext():
        _banner()
        console.print("[bold]Target:[/bold]", target.plain(target.display_host(host)))
        console.print(f"[bold]Credentials:[/bold] {target.credentials_label(headers)}\n")

        if "infra" not in skip:
            results["infra_scan"] = infra_scan.run(host, headers=headers, offline=offline)
            if _target_unreachable(results["infra_scan"]):
                console.print(target.plain(f"✗ {_unreachable_message(host, results['infra_scan'])}", "bold red"))
                raise typer.Exit(EXIT_UNREACHABLE)
        else:
            kind = _probe_reachable(host, headers)
            if kind:
                console.print(target.plain(f"✗ {_unreachable_message(host, kind=kind)}", "bold red"))
                raise typer.Exit(EXIT_UNREACHABLE)

        if "model" not in skip:
            results["model_verify"] = model_verify.run(host, headers=headers)

        if "ssrf" not in skip:
            results["ssrf_probe"] = ssrf_probe.run(host, headers=headers)

        if "agent" not in skip:
            results["agent_audit"] = agent_audit.run(host, headers=headers)

        if "harden" not in skip:
            results["config_harden"] = config_harden.run(host, headers=headers, infra=results.get("infra_scan"))

    meta = {
        "target": target.display_host(host),
        "credentials": target.credentials_label(headers),
        "skipped": list(skip),
    }
    severity = report.render(results, fmt=output, report_file=report_file, profile=profile, meta=meta)

    if fail_on != "never" and _SEVERITY_RANK[severity] >= _SEVERITY_RANK[fail_on.upper()]:
        raise typer.Exit(EXIT_FINDINGS)
    if require_full_coverage and report.coverage(results)["coverage"] != "full":
        raise typer.Exit(EXIT_PARTIAL_COVERAGE)


def _run_single(name, module, host, fail_on, header, bearer_token, bearer_token_env, allow_insecure_token,
                **module_options):
    """Run one module with the same credential handling and exit codes as ``scan``."""
    fail_on = _validate_fail_on(fail_on)
    host = _check_host(host)
    headers = _resolve_headers(host, header, bearer_token, bearer_token_env, allow_insecure_token)
    _banner()
    if name == "infra_scan":
        result = module.run(host, verbose=True, headers=headers, **module_options)
        if _target_unreachable(result):
            console.print(target.plain(f"✗ {_unreachable_message(host, result)}", "bold red"))
            raise typer.Exit(EXIT_UNREACHABLE)
    else:
        kind = _probe_reachable(host, headers)
        if kind:
            console.print(target.plain(f"✗ {_unreachable_message(host, kind=kind)}", "bold red"))
            raise typer.Exit(EXIT_UNREACHABLE)
        result = module.run(host, verbose=True, headers=headers)
    severity = report._severity({name: result})
    if fail_on != "never" and _SEVERITY_RANK[severity] >= _SEVERITY_RANK[fail_on.upper()]:
        raise typer.Exit(EXIT_FINDINGS)


@app.command("infra")
def cmd_infra(host: HostOpt = "http://localhost:11434", fail_on: FailOnOpt = "high", header: HeaderOpt = [],
              bearer_token: TokenOpt = None, bearer_token_env: TokenEnvOpt = None,
              allow_insecure_token: InsecureOpt = False, offline: OfflineOpt = False):
    """Run only the infra-scan module."""
    _run_single("infra_scan", infra_scan, host, fail_on, header, bearer_token, bearer_token_env, allow_insecure_token,
                offline=offline)


@app.command("model")
def cmd_model(host: HostOpt = "http://localhost:11434", fail_on: FailOnOpt = "high", header: HeaderOpt = [],
              bearer_token: TokenOpt = None, bearer_token_env: TokenEnvOpt = None,
              allow_insecure_token: InsecureOpt = False):
    """Run only the model-verify module."""
    _run_single("model_verify", model_verify, host, fail_on, header, bearer_token, bearer_token_env, allow_insecure_token)


@app.command("ssrf")
def cmd_ssrf(host: HostOpt = "http://localhost:11434", fail_on: FailOnOpt = "high", header: HeaderOpt = [],
             bearer_token: TokenOpt = None, bearer_token_env: TokenEnvOpt = None,
             allow_insecure_token: InsecureOpt = False):
    """Run only the SSRF probe module."""
    _run_single("ssrf_probe", ssrf_probe, host, fail_on, header, bearer_token, bearer_token_env, allow_insecure_token)


@app.command("agent")
def cmd_agent(host: HostOpt = "http://localhost:11434", fail_on: FailOnOpt = "high", header: HeaderOpt = [],
              bearer_token: TokenOpt = None, bearer_token_env: TokenEnvOpt = None,
              allow_insecure_token: InsecureOpt = False):
    """Run only the agent-audit module."""
    _run_single("agent_audit", agent_audit, host, fail_on, header, bearer_token, bearer_token_env, allow_insecure_token)


@app.command("harden")
def cmd_harden(host: HostOpt = "http://localhost:11434", fail_on: FailOnOpt = "high", header: HeaderOpt = [],
               bearer_token: TokenOpt = None, bearer_token_env: TokenEnvOpt = None,
               allow_insecure_token: InsecureOpt = False):
    """Run only the config-harden module."""
    _run_single("config_harden", config_harden, host, fail_on, header, bearer_token, bearer_token_env, allow_insecure_token)


if __name__ == "__main__":
    app()
