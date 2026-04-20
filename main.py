#!/usr/bin/env python3
"""
EDR Attack Simulator
Authorized security testing tool for validating EDR detection coverage.
MITRE ATT&CK aligned — use only on systems you own or have written permission to test.
"""
import sys
import os
import yaml
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()

BANNER = """[bold blue]
 ███████╗██████╗ ██████╗      ███████╗██╗███╗   ███╗
 ██╔════╝██╔══██╗██╔══██╗     ██╔════╝██║████╗ ████║
 █████╗  ██║  ██║██████╔╝     ███████╗██║██╔████╔██║
 ██╔══╝  ██║  ██║██╔══██╗     ╚════██║██║██║╚██╔╝██║
 ███████╗██████╔╝██║  ██║     ███████║██║██║ ╚═╝ ██║
 ╚══════╝╚═════╝ ╚═╝  ╚═╝     ╚══════╝╚═╝╚═╝     ╚═╝
[/][dim]     EDR Attack Simulator — MITRE ATT&CK Aligned[/]
[red bold]     FOR AUTHORIZED TESTING ONLY[/]
"""

CONFIG_PATH = Path(__file__).parent / "config" / "config.yaml"
SCENARIOS_DIR = Path(__file__).parent / "config" / "scenarios"


def load_config() -> dict:
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH) as f:
            return yaml.safe_load(f) or {}
    return {}


@click.group()
@click.version_option("1.0.0", prog_name="edr-sim")
def cli():
    """EDR Attack Simulator — Test your EDR detection coverage against MITRE ATT&CK techniques."""
    pass


@cli.command("run")
@click.argument("module_name")
@click.option("--target", "-t", default=None, help="Target host IP or hostname")
@click.option("--no-report", is_flag=True, help="Skip saving report files")
@click.option("--html", "save_html", is_flag=True, help="Save HTML report")
@click.option("--json", "save_json", is_flag=True, default=True, help="Save JSON report (default on)")
def run_module(module_name: str, target: Optional[str], no_report: bool, save_html: bool, save_json: bool):
    """Run a single attack simulation module.

    \b
    Examples:
      edr-sim run port_scanner --target 192.168.1.1
      edr-sim run shadow_access
      edr-sim run dns_beacon
    """
    from core.orchestrator import Orchestrator
    from core.session import AttackSession
    from core.reporter import Reporter

    console.print(BANNER)
    config = load_config()
    orchestrator = Orchestrator(config)
    reporter = Reporter(config.get("simulator", {}).get("reports_dir", "reports"))

    session = AttackSession(name=f"Single Module: {module_name}", target=target)

    console.print(f"[bold]Module:[/] {module_name}  |  [bold]Target:[/] {target or 'local'}\n")
    orchestrator.run_module(module_name, target=target, session=session)
    session.finish()

    reporter.print_summary(session)

    if not no_report:
        if save_json:
            path = reporter.save_json(session)
            console.print(f"\n[dim]JSON report:[/] {path}")
        if save_html:
            path = reporter.save_html(session)
            console.print(f"[dim]HTML report:[/] {path}")


@cli.command("scenario")
@click.argument("scenario_name")
@click.option("--target", "-t", default=None, help="Override target from scenario file")
@click.option("--no-report", is_flag=True, help="Skip saving report files")
@click.option("--html", "save_html", is_flag=True, default=True, help="Save HTML report")
def run_scenario(scenario_name: str, target: Optional[str], no_report: bool, save_html: bool):
    """Run a predefined attack scenario chain.

    \b
    Built-in scenarios:
      apt_simulation     Full APT kill chain (17 techniques)
      ransomware_sim     Ransomware behavior simulation (11 techniques)
      lateral_movement   Lateral movement focus (10 techniques)

    \b
    Examples:
      edr-sim scenario apt_simulation
      edr-sim scenario ransomware_sim --target 192.168.1.50
      edr-sim scenario /path/to/custom_scenario.yaml
    """
    from core.orchestrator import Orchestrator
    from core.reporter import Reporter

    console.print(BANNER)
    config = load_config()
    orchestrator = Orchestrator(config)
    reporter = Reporter(config.get("simulator", {}).get("reports_dir", "reports"))

    # Resolve scenario path
    scenario_path = Path(scenario_name)
    if not scenario_path.exists():
        scenario_path = SCENARIOS_DIR / f"{scenario_name}.yaml"
    if not scenario_path.exists():
        console.print(f"[red]Scenario not found:[/] {scenario_name}")
        console.print(f"Available: {', '.join(p.stem for p in SCENARIOS_DIR.glob('*.yaml'))}")
        sys.exit(1)

    session = orchestrator.run_scenario(str(scenario_path), target=target)
    reporter.print_summary(session)

    if not no_report:
        json_path = reporter.save_json(session)
        console.print(f"\n[dim]JSON report:[/] {json_path}")
        if save_html:
            html_path = reporter.save_html(session)
            console.print(f"[dim]HTML report:[/] {html_path}")


@cli.command("run-all")
@click.option("--target", "-t", default=None, help="Target host for network modules")
@click.option("--html", "save_html", is_flag=True, default=True)
def run_all(target: Optional[str], save_html: bool):
    """Run all available modules for maximum EDR coverage testing."""
    from core.orchestrator import Orchestrator
    from core.reporter import Reporter

    console.print(BANNER)
    config = load_config()
    orchestrator = Orchestrator(config)
    reporter = Reporter(config.get("simulator", {}).get("reports_dir", "reports"))

    session = orchestrator.run_all(target=target)
    reporter.print_summary(session)

    json_path = reporter.save_json(session)
    console.print(f"\n[dim]JSON report:[/] {json_path}")
    if save_html:
        html_path = reporter.save_html(session)
        console.print(f"[dim]HTML report:[/] {html_path}")


@cli.command("list")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
def list_modules(as_json: bool):
    """List all available attack simulation modules."""
    from core.orchestrator import Orchestrator

    config = load_config()
    orchestrator = Orchestrator(config)
    modules = orchestrator.list_modules()

    if as_json:
        import json
        click.echo(json.dumps(modules, indent=2))
        return

    console.print(BANNER)

    table = Table(title="Available Attack Modules", box=box.ROUNDED, show_lines=False)
    table.add_column("Module Name", style="bold cyan", min_width=20)
    table.add_column("Tactic — Description")

    for name, desc in sorted(modules.items(), key=lambda x: x[1]):
        table.add_row(name, desc)

    console.print(table)
    console.print(f"\nTotal: [bold]{len(modules)}[/] modules")


@cli.command("scenarios")
def list_scenarios():
    """List available attack scenario files."""
    console.print(BANNER)
    table = Table(title="Available Scenarios", box=box.ROUNDED)
    table.add_column("Name", style="bold cyan")
    table.add_column("Description")

    for path in sorted(SCENARIOS_DIR.glob("*.yaml")):
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        steps = len(data.get("steps", []))
        desc = data.get("description", "")[:80]
        table.add_row(f"{path.stem} ({steps} steps)", desc)

    console.print(table)


@cli.command("report")
@click.argument("session_id", required=False)
@click.option("--format", "fmt", type=click.Choice(["json", "html", "both"]), default="both")
def generate_report(session_id: Optional[str], fmt: str):
    """Convert a saved JSON session report to HTML, or list saved sessions."""
    from core.reporter import Reporter
    from core.session import AttackSession
    import json

    config = load_config()
    reports_dir = Path(config.get("simulator", {}).get("reports_dir", "reports"))
    reporter = Reporter(str(reports_dir))

    if not session_id:
        sessions = sorted(reports_dir.glob("session_*.json"))
        if not sessions:
            console.print("[yellow]No saved sessions found.[/]")
            return
        table = Table(title="Saved Sessions", box=box.ROUNDED)
        table.add_column("Session ID")
        table.add_column("File")
        for s in sessions:
            sid = s.stem.replace("session_", "")
            table.add_row(sid, str(s))
        console.print(table)
        return

    json_path = reports_dir / f"session_{session_id}.json"
    if not json_path.exists():
        console.print(f"[red]Session not found:[/] {json_path}")
        sys.exit(1)

    with open(json_path) as f:
        data = json.load(f)

    session = AttackSession.__new__(AttackSession)
    session.__dict__.update({
        "session_id": data["session_id"],
        "name": data["name"],
        "target": data["target"],
        "started_at": data["started_at"],
        "finished_at": data.get("finished_at"),
        "results": [],
        "metadata": data.get("metadata", {}),
    })

    from modules.base_module import ModuleResult, TechniqueResult
    for r in data.get("results", []):
        session.results.append(ModuleResult(
            module_name=r["module"],
            technique_id=r["mitre_technique"],
            tactic=r["tactic"],
            result=TechniqueResult(r["result"]),
            details=r["details"],
            artifacts=r.get("artifacts", {}),
            duration_ms=r.get("duration_ms", 0),
            timestamp=r.get("timestamp", ""),
        ))

    if fmt in ("json", "both"):
        reporter.print_summary(session)
    if fmt in ("html", "both"):
        path = reporter.save_html(session)
        console.print(f"[dim]HTML report:[/] {path}")


if __name__ == "__main__":
    cli()
