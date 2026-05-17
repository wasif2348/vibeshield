from pathlib import Path

import typer
from rich.console import Console

from vibeshield import __version__

app = typer.Typer(
    name="vibeshield",
    help="Security scanner for AI-generated code",
    add_completion=False,
)
console = Console()


def version_callback(value: bool):
    if value:
        console.print(f"VibeShield v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", "-v",
        help="Show version and exit",
        callback=version_callback,
        is_eager=True,
    ),
):
    pass


@app.command()
def scan(
    path: str = typer.Argument(".", help="Path to the project to scan"),
    fix: bool = typer.Option(False, "--fix", help="Show fix prompts for each finding"),
    focus: str = typer.Option(None, "--focus", help="Comma-separated checkers to run (secrets,auth,deps)"),
):
    """Scan a project for security vulnerabilities."""
    target = Path(path).resolve()

    if not target.is_dir():
        console.print(f"[red]Error: '{path}' is not a directory[/red]")
        raise typer.Exit(1)

    from vibeshield.scanner import scan as run_scan
    from vibeshield.reporter import print_report
    from vibeshield.models import Severity

    focus_list = [f.strip() for f in focus.split(",")] if focus else None

    try:
        result = run_scan(str(target), focus=focus_list)
        print_report(result, show_fixes=fix)

        if any(f.severity == Severity.CRITICAL for f in result.findings):
            raise typer.Exit(1)

    except FileNotFoundError as e:
        console.print(f"[red]Error: {e}[/red]")
        raise typer.Exit(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan cancelled.[/yellow]")
        raise typer.Exit(130)


if __name__ == "__main__":
    app()
