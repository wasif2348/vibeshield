import time
from pathlib import Path

from rich.progress import Progress, SpinnerColumn, TextColumn

from vibeshield.models import ScanResult
from vibeshield.analyzers import ALL_ANALYZERS
from vibeshield.analyzers.deps import DepsAnalyzer
from vibeshield.utils.file_walker import walk_files
from vibeshield.utils.stack_detector import detect_stack


def scan(target: str, focus: list[str] | None = None) -> ScanResult:
    start = time.time()
    root = Path(target).resolve()

    if not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {target}")

    stack = detect_stack(str(root))
    files = walk_files(str(root))

    all_findings = []
    dep_results = []

    analyzers_to_run = ALL_ANALYZERS
    if focus:
        focus_lower = [f.lower() for f in focus]
        analyzers_to_run = [a for a in ALL_ANALYZERS if a.name in focus_lower]

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        transient=True,
    ) as progress:
        for analyzer_cls in analyzers_to_run:
            analyzer = analyzer_cls()
            progress.add_task(f"Running {analyzer.name} checker...", total=None)

            findings = analyzer.analyze(files, root, stack)
            all_findings.extend(findings)

            if isinstance(analyzer, DepsAnalyzer):
                dep_results = analyzer.dep_results

    elapsed = time.time() - start

    return ScanResult(
        target_path=str(root),
        detected_stack=stack,
        findings=all_findings,
        dep_results=dep_results,
        files_scanned=len(files),
        scan_time_seconds=round(elapsed, 2),
    )
