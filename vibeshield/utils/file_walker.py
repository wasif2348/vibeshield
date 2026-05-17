import os
from pathlib import Path

SKIP_DIRS = {
    "node_modules", ".git", ".next", "dist", "build", "__pycache__",
    ".venv", "venv", "env", ".tox", ".pytest_cache",
    ".mypy_cache", "coverage", ".nyc_output", ".turbo",
    "vendor", "bower_components", ".svn", ".hg",
}

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".wav", ".avi", ".mov",
    ".zip", ".tar", ".gz", ".rar", ".7z",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".pyc", ".pyo", ".so", ".dll", ".dylib",
    ".lock",
}

SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".json", ".yaml", ".yml", ".toml", ".env",
    ".sql", ".html", ".vue", ".svelte",
    ".rb", ".go", ".rs", ".java", ".php",
    ".sh", ".bash", ".zsh",
    ".config", ".cfg", ".ini",
}


def walk_files(root: str) -> list[Path]:
    root_path = Path(root).resolve()
    files = []

    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_DIRS and not d.startswith(".")
        ]

        for filename in filenames:
            filepath = Path(dirpath) / filename
            ext = filepath.suffix.lower()

            if ext in SKIP_EXTENSIONS:
                continue

            if ext in SCAN_EXTENSIONS or filename.startswith(".env") or ext == "":
                try:
                    if filepath.stat().st_size > 1_000_000:
                        continue
                except OSError:
                    continue

                files.append(filepath)

    return files
