"""
ollama-scan CLI — LLM infrastructure security scanner.
"""
import contextlib
import sys

import typer
from rich.console import Console
from rich.panel import Panel
from rich import print as rprint

from ollama_scan.modules import infra_scan, model_verify, ssrf_probe, agent_audit, config_harden, report

app = typer.Typer(
    name="ollama-scan",
    help="🔐 Security scanner for self-hosted LLM infrastructure.",
    no_args_is_help=True,
)

console = Console()

_FORMATS = ("markdown", "json", "html")
# Severity ordering for --fail-on; "never" disables severity-based failure.
_SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
EXIT_FINDINGS = 1
EXIT_UNREACHABLE = 2


def _target_unreachable(infra: dict) -> bool:
    """True when the infra module could not talk to Ollama at all."""
    return (
        infra.get("version", {}).get("status") == "unreachable"
        and infra.get("auth", {}).get("status") == "unreachable"
    )


def _banner():
    console.print(Panel.fit(
        "[bold cyan]ollama-scan[/bold cyan]  [dim]v1.0.3[/dim]\n"
        "[dim]LLM Infrastructure Security Scanner[/dim]",
        border_style="cyan",
    ))


@app.command()
def scan(
    host: str = typer.Option("http://localhost:11434", "--host", "-H", help="Ollama API base URL."),
    output: str = typer.Option("markdown", "--output", "-o", help="Report format: markdown | json | html"),
    report_file: str = typer.Option(None, "--report-file", "-f", help="Output file path (used with --output html)."),
    skip: list[str] = typer.Option([], "--skip", help="Skip a module: infra | model | ssrf | agent | harden"),
    profile: str = typer.Option("general", "--profile", "-p", help="Compliance profile: general | healthcare | enterprise | all"),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit 1 if overall severity is at least: low | medium | high | critical | never"),
):
    """
    Run a full security scan of a local Ollama instance.

    Exit codes: 0 = below --fail-on threshold, 1 = findings at/above it,
    2 = target unreachable (nothing was scanned).
    """
    if output not in _FORMATS:
        raise typer.BadParameter(f"must be one of: {', '.join(_FORMATS)}", param_hint="--output")
    fail_on = fail_on.lower()
    if fail_on != "never" and fail_on.upper() not in _SEVERITY_RANK:
        raise typer.BadParameter("must be one of: low, medium, high, critical, never", param_hint="--fail-on")

    results = {}

    # In JSON mode stdout must carry only the document: module/banner output goes to stderr.
    with contextlib.redirect_stdout(sys.stderr) if output == "json" else contextlib.nullcontext():
        _banner()
        console.print(f"[bold]Target:[/bold] {host}\n")

        if "infra" not in skip:
            results["infra_scan"] = infra_scan.run(host)
            if _target_unreachable(results["infra_scan"]):
                console.print(f"[bold red]✗ Could not reach Ollama at {host} — nothing scanned.[/bold red]")
                raise typer.Exit(EXIT_UNREACHABLE)

        if "model" not in skip:
            results["model_verify"] = model_verify.run(host)

        if "ssrf" not in skip:
            results["ssrf_probe"] = ssrf_probe.run(host)

        if "agent" not in skip:
            results["agent_audit"] = agent_audit.run(host)

        if "harden" not in skip:
            results["config_harden"] = config_harden.run(host)

    severity = report.render(results, fmt=output, report_file=report_file, profile=profile)

    if fail_on != "never" and _SEVERITY_RANK[severity] >= _SEVERITY_RANK[fail_on.upper()]:
        raise typer.Exit(EXIT_FINDINGS)


@app.command("infra")
def cmd_infra(host: str = typer.Option("http://localhost:11434", "--host", "-H")):
    """Run only the infra-scan module."""
    _banner()
    infra_scan.run(host, verbose=True)


@app.command("model")
def cmd_model(host: str = typer.Option("http://localhost:11434", "--host", "-H")):
    """Run only the model-verify module."""
    _banner()
    model_verify.run(host, verbose=True)


@app.command("ssrf")
def cmd_ssrf(host: str = typer.Option("http://localhost:11434", "--host", "-H")):
    """Run only the SSRF probe module."""
    _banner()
    ssrf_probe.run(host, verbose=True)


@app.command("agent")
def cmd_agent(host: str = typer.Option("http://localhost:11434", "--host", "-H")):
    """Run only the agent-audit module."""
    _banner()
    agent_audit.run(host, verbose=True)


@app.command("harden")
def cmd_harden(host: str = typer.Option("http://localhost:11434", "--host", "-H")):
    """Run only the config-harden module."""
    _banner()
    config_harden.run(host, verbose=True)


if __name__ == "__main__":
    app()
