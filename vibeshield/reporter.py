from rich.console import Console
from rich.panel import Panel
from vibeshield.models import ScanResult, Severity, Finding

console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}

SEVERITY_ICONS = {
    Severity.CRITICAL: "⛔",
    Severity.HIGH: "🔴",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "ℹ️ ",
}

SCORE_COLORS = {
    "CRITICAL": "bright_red",
    "POOR": "red",
    "NEEDS WORK": "yellow",
    "FAIR": "blue",
    "GOOD": "green",
}


def print_report(result: ScanResult, show_fixes: bool = False) -> None:
    stack_str = " + ".join(result.detected_stack)
    console.print()
    console.print(Panel(
        f"[bold]VibeShield v0.1.0[/bold] — Vibe Code Security Auditor\n"
        f"Scanning: [cyan]{result.target_path}[/cyan]\n"
        f"Stack: [green]{stack_str}[/green]\n"
        f"Files scanned: {result.files_scanned} in {result.scan_time_seconds}s",
        border_style="bright_blue",
    ))

    if not result.findings:
        console.print("\n[bold green]  No security issues found![/bold green]\n")
        _print_dep_summary(result)
        _print_score(result)
        return

    console.print()
    for sev in Severity:
        count = len([f for f in result.findings if f.severity == sev])
        if count > 0:
            icon = SEVERITY_ICONS[sev]
            color = SEVERITY_COLORS[sev]
            label = f"{count} finding{'s' if count != 1 else ''}"
            console.print(f" {icon} [{color}]{sev.value:8s}[/{color}]  {label}")

    for sev in Severity:
        sev_findings = [f for f in result.findings if f.severity == sev]
        if not sev_findings:
            continue

        color = SEVERITY_COLORS[sev]
        console.print(f"\n[{color} bold]{'─' * 3} {sev.value} {'─' * 40}[/{color} bold]")

        for finding in sev_findings:
            _print_finding(finding, show_fixes)

    _print_dep_summary(result)
    _print_score(result)


def _print_finding(finding: Finding, show_fix: bool) -> None:
    color = SEVERITY_COLORS[finding.severity]

    console.print(f"\n[{color} bold][{finding.rule_id}] {finding.title}[/{color} bold]")
    console.print(f"  File: [cyan]{finding.file_path}[/cyan]")
    console.print(f"  Line: {finding.line_number}")

    if finding.confidence != "HIGH":
        console.print(f"  Confidence: [{color}]{finding.confidence}[/{color}]")

    console.print(f"  {finding.description}")

    if finding.code_snippet:
        console.print(f"  [dim]> {finding.code_snippet}[/dim]")

    if show_fix and finding.fix_prompt:
        console.print()
        console.print(Panel(
            finding.fix_prompt,
            title="Fix prompt (copy into your AI tool)",
            border_style="green",
            padding=(0, 2),
        ))


def _print_dep_summary(result: ScanResult) -> None:
    if not result.dep_results:
        return

    console.print(f"\n[bold]{'─' * 3} DEPENDENCY HEALTH {'─' * 29}[/bold]")

    safe = [d for d in result.dep_results if d.status == "SAFE"]
    suspicious = [d for d in result.dep_results if d.status == "SUSPICIOUS"]
    hallucinated = [d for d in result.dep_results if d.status == "HALLUCINATED"]

    console.print(f" [green]{len(safe)} packages verified[/green]")

    if suspicious:
        console.print(f" [yellow]{len(suspicious)} packages flagged[/yellow]")
        for d in suspicious:
            console.print(f"    > {d.name}: [yellow]{d.reason}[/yellow]")

    if hallucinated:
        console.print(f" [bright_red]{len(hallucinated)} packages DO NOT EXIST[/bright_red]")
        for d in hallucinated:
            console.print(f"    > [bright_red]{d.name}: {d.reason}[/bright_red]")


def _print_score(result: ScanResult) -> None:
    score = result.score
    label = result.score_label
    color = SCORE_COLORS.get(label, "white")

    console.print(f"\n[bold]{'─' * 3} SUMMARY {'─' * 39}[/bold]")
    console.print(f"  Score: [{color} bold]{score}/100 ({label})[/{color} bold]")

    criticals = [f for f in result.findings if f.severity == Severity.CRITICAL]
    if criticals:
        console.print(f"  [bright_red]Top priority: Fix {len(criticals)} critical issue{'s' if len(criticals) != 1 else ''} before deploying.[/bright_red]")
        console.print(f"  Run [bold]vibeshield scan --fix[/bold] for fix prompts.")
    elif result.findings:
        console.print(f"  Run [bold]vibeshield scan --fix[/bold] for fix prompts.")
    else:
        console.print(f"  [green]Your code looks clean![/green]")

    console.print()
