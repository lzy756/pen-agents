"""PenAgents CLI - Main entry point for penetration testing."""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from pen_agents.core.config import get_config
from pen_agents.state import create_initial_state
from pen_agents.utils.common import setup_logging

console = Console()
logger = logging.getLogger(__name__)


async def run_pentest(
    target: str,
    scope_config: dict[str, Any],
    engagement_config: dict[str, Any] | None = None,
    max_iterations: int | None = None,
) -> dict[str, Any]:
    """Run a penetration test against the target."""
    from pen_agents.graph import compile_graph
    from pen_agents.scope.manager import ScopeManager
    from pen_agents.tools.shell import set_scope_manager

    config = get_config()
    engagement_id = f"PT-{uuid.uuid4().hex[:8]}"

    # Set up scope manager
    scope_manager = ScopeManager(scope_config)
    set_scope_manager(scope_manager)

    # Verify target is in scope
    in_scope, reason = scope_manager.check_target(target)
    if not in_scope:
        console.print(f"[red]Target not in scope: {reason}[/red]")
        return {"error": "Target not in scope"}

    # Create initial state
    state = create_initial_state(
        engagement_id=engagement_id,
        target=target,
        scope_config=scope_config,
        engagement_config=engagement_config,
    )

    # Compile and run graph
    graph = compile_graph()
    max_iter = max_iterations or config.max_total_iterations

    console.print(Panel(
        f"[bold green]PenAgents Engagement Started[/bold green]\n"
        f"ID: {engagement_id}\n"
        f"Target: {target}\n"
        f"Max Iterations: {max_iter}",
        title="Penetration Test",
    ))

    iteration = 0
    final_state = state

    try:
        async for event in graph.astream(state, {"recursion_limit": max_iter}):
            iteration += 1
            for node_name, node_output in event.items():
                if node_name == "__end__":
                    continue

                # Display progress
                phase = node_output.get("current_phase", final_state.get("current_phase", ""))
                findings_count = len(node_output.get("findings", []))

                console.print(
                    f"  [{iteration}] [cyan]{node_name}[/cyan] "
                    f"Phase: {phase} | "
                    f"New Findings: {findings_count}"
                )

                # Update final state tracking
                final_state.update({k: v for k, v in node_output.items() if v is not None})

                if node_output.get("is_finished"):
                    console.print("[bold green]Engagement completed.[/bold green]")
                    break

    except Exception as e:
        console.print(f"[red]Error during execution: {e}[/red]")
        logger.exception("Execution error")

    # Print summary
    _print_summary(final_state)
    return final_state


def _print_summary(state: dict[str, Any]) -> None:
    """Print engagement summary."""
    table = Table(title="Engagement Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Engagement ID", state.get("engagement_id", "N/A"))
    table.add_row("Final Phase", state.get("current_phase", "N/A"))
    table.add_row("Total Findings", str(len(state.get("findings", []))))

    # Count by severity
    findings = state.get("findings", [])
    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = sum(1 for f in findings if f.get("severity") == severity)
        if count > 0:
            color = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue"}.get(severity, "white")
            table.add_row(f"  {severity}", f"[{color}]{count}[/{color}]")

    console.print(table)


@click.group()
@click.option("--debug", is_flag=True, help="Enable debug logging")
def cli(debug: bool) -> None:
    """PenAgents - Multi-Agent Penetration Testing Framework."""
    level = logging.DEBUG if debug else logging.INFO
    setup_logging(level=level, log_file="pen_agents.log")


@cli.command()
@click.option("-t", "--target", required=True, help="Target URL (e.g., http://192.168.1.100)")
@click.option("-s", "--scope", multiple=True, help="Additional in-scope targets (can specify multiple)")
@click.option("-x", "--exclude", multiple=True, help="Out-of-scope targets")
@click.option("-m", "--max-iterations", type=int, default=None, help="Max workflow iterations")
@click.option("-c", "--client", default="", help="Client name for report")
def scan(
    target: str,
    scope: tuple[str, ...],
    exclude: tuple[str, ...],
    max_iterations: int | None,
    client: str,
) -> None:
    """Run a penetration test against a target."""
    # Build scope config
    in_scope = [target] + list(scope)
    scope_config = {
        "in_scope": in_scope,
        "out_of_scope": list(exclude),
    }

    engagement_config = {
        "target": target,
        "client": client,
    }

    console.print(f"[bold]Target:[/bold] {target}")
    console.print(f"[bold]Scope:[/bold] {', '.join(in_scope)}")
    if exclude:
        console.print(f"[bold]Excluded:[/bold] {', '.join(exclude)}")

    asyncio.run(run_pentest(
        target=target,
        scope_config=scope_config,
        engagement_config=engagement_config,
        max_iterations=max_iterations,
    ))


@cli.command()
def version() -> None:
    """Show version information."""
    from pen_agents import __version__
    console.print(f"PenAgents v{__version__}")


def main() -> None:
    """Main entry point."""
    cli()


if __name__ == "__main__":
    main()
