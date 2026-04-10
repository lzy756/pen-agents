"""PenAgents CLI - Main entry point for penetration testing."""

from __future__ import annotations

import asyncio
import logging
import signal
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

# Flag for graceful shutdown
_shutdown_requested = False


async def run_pentest(
    target: str,
    scope_config: dict[str, Any],
    engagement_config: dict[str, Any] | None = None,
    max_iterations: int | None = None,
) -> dict[str, Any]:
    """Run a penetration test against the target."""
    from pen_agents.core.context import set_engagement_context
    from pen_agents.evidence.store import EvidenceStore
    from pen_agents.scope.manager import ScopeManager

    config = get_config()
    engagement_id = f"PT-{uuid.uuid4().hex[:8]}"

    # Set up scope manager
    scope_manager = ScopeManager(scope_config)

    # Set up evidence store (SQLite persistence)
    evidence_store = EvidenceStore(config.evidence_db_path)

    # Inject all dependencies via contextvars
    set_engagement_context(scope_manager, evidence_store, engagement_id)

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

    # Auto HTTP reconnaissance (lightweight, pre-graph)
    from langchain_core.messages import HumanMessage
    from pen_agents.utils.recon import auto_recon_http, format_recon_report

    console.print("[cyan]Running initial HTTP reconnaissance...[/cyan]")
    try:
        recon_data = auto_recon_http(target)
        if recon_data and not recon_data.get("error"):
            state["recon_results"] = recon_data
            recon_report = format_recon_report(recon_data)
            state["messages"] = [
                HumanMessage(content=f"[AUTO RECON RESULTS]\n{recon_report}")
            ]
            console.print(f"[green]Auto-recon complete: {recon_data.get('title', 'N/A')}[/green]")
        else:
            error = recon_data.get("error", "Unknown error") if recon_data else "No data"
            console.print(f"[yellow]Auto-recon warning: {error}[/yellow]")
    except Exception as e:
        console.print(f"[yellow]Auto-recon skipped: {e}[/yellow]")
        logger.warning("Auto-recon failed: %s", e)

    # Compile graph with SQLite checkpointer for crash recovery
    from pen_agents.graph import compile_graph_async

    graph = await compile_graph_async(
        checkpoint_path=str(config.evidence_db_full_path.parent / "checkpoints.db"),
    )
    max_iter = max_iterations or config.max_total_iterations

    # Set up Langfuse observability (if configured)
    callbacks = []
    if config.langfuse_public_key and config.langfuse_secret_key:
        try:
            from langfuse.callback import CallbackHandler as LangfuseHandler

            langfuse_handler = LangfuseHandler(
                public_key=config.langfuse_public_key,
                secret_key=config.langfuse_secret_key,
                host=config.langfuse_host,
                trace_name=f"pentest-{engagement_id}",
                session_id=engagement_id,
            )
            callbacks.append(langfuse_handler)
            console.print("[dim]Langfuse tracing enabled[/dim]")
        except Exception as e:
            logger.warning("Langfuse init failed: %s", e)

    console.print(Panel(
        f"[bold green]PenAgents Engagement Started[/bold green]\n"
        f"ID: {engagement_id}\n"
        f"Target: {target}\n"
        f"Max Iterations: {max_iter}",
        title="Penetration Test",
    ))

    iteration = 0

    # Build run config with thread_id for checkpointing
    run_config: dict[str, Any] = {
        "recursion_limit": max_iter,
        "configurable": {"thread_id": engagement_id},
    }
    if callbacks:
        run_config["callbacks"] = callbacks

    try:
        async for event in graph.astream(state, run_config):
            if _shutdown_requested:
                console.print("[yellow]Shutdown requested, stopping gracefully...[/yellow]")
                break

            iteration += 1
            for node_name, node_output in event.items():
                if node_name == "__end__":
                    continue

                # Display progress
                phase = node_output.get("current_phase", "")
                findings_count = len(node_output.get("findings", []))

                console.print(
                    f"  [{iteration}] [cyan]{node_name}[/cyan] "
                    f"Phase: {phase} | "
                    f"New Findings: {findings_count}"
                )

                if node_output.get("is_finished"):
                    console.print("[bold green]Engagement completed.[/bold green]")
                    break

    except KeyboardInterrupt:
        console.print("[yellow]Interrupted by user.[/yellow]")
    except Exception as e:
        console.print(f"[red]Error during execution: {e}[/red]")
        logger.exception("Execution error")
    finally:
        # Clean up engagement context
        from pen_agents.core.context import clear_engagement_context
        clear_engagement_context()

    # Retrieve the final merged state from the checkpointer
    # This correctly applies all reducers (add, overwrite, etc.)
    try:
        snapshot = await graph.aget_state(run_config)
        final_state = dict(snapshot.values)
    except Exception:
        logger.warning("Could not retrieve state from checkpointer, using initial state")
        final_state = state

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

    # Set up graceful shutdown handler
    global _shutdown_requested

    def _signal_handler(sig: int, frame: Any) -> None:
        global _shutdown_requested
        _shutdown_requested = True

    signal.signal(signal.SIGINT, _signal_handler)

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
