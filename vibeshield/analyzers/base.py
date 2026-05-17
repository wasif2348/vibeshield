from abc import ABC, abstractmethod
from pathlib import Path
from vibeshield.models import Finding


class BaseAnalyzer(ABC):
    name: str = "base"
    description: str = "Base analyzer"

    @abstractmethod
    def analyze(self, files: list[Path], root: Path, stack: list[str]) -> list[Finding]:
        ...

    def _read_file(self, path: Path) -> str | None:
        try:
            return path.read_text(errors="ignore")
        except OSError:
            return None

    def _relative_path(self, path: Path, root: Path) -> str:
        try:
            return str(path.relative_to(root))
        except ValueError:
            return str(path)
