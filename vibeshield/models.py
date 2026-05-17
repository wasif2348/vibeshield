from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Category(Enum):
    SECRETS = "Hardcoded Secrets"
    AUTH = "Authentication & Authorization"
    DEPS = "Dependency Health"
    RLS = "Row Level Security"
    HEADERS = "Security Headers"
    INJECTION = "Injection"
    CLIENT_TRUST = "Client-Side Trust"
    CORS = "CORS Configuration"
    SERIALIZATION = "Unsafe Serialization"
    API_EXPOSURE = "API Exposure"
    FILE_UPLOAD = "File Upload"


@dataclass
class Finding:
    rule_id: str
    title: str
    description: str
    severity: Severity
    category: Category
    file_path: str
    line_number: int
    code_snippet: str = ""
    fix_prompt: str = ""
    confidence: str = "HIGH"


@dataclass
class DepStatus:
    name: str
    source: str
    exists: bool
    age_days: int | None = None
    weekly_downloads: int | None = None
    status: str = "SAFE"
    reason: str = ""


@dataclass
class ScanResult:
    target_path: str
    detected_stack: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    dep_results: list[DepStatus] = field(default_factory=list)
    files_scanned: int = 0
    scan_time_seconds: float = 0.0

    @property
    def score(self) -> int:
        points = 100
        for f in self.findings:
            if f.severity == Severity.CRITICAL:
                points -= 20
            elif f.severity == Severity.HIGH:
                points -= 10
            elif f.severity == Severity.MEDIUM:
                points -= 5
            elif f.severity == Severity.LOW:
                points -= 2
        return max(0, points)

    @property
    def score_label(self) -> str:
        s = self.score
        if s >= 81:
            return "GOOD"
        elif s >= 61:
            return "FAIR"
        elif s >= 41:
            return "NEEDS WORK"
        elif s >= 21:
            return "POOR"
        return "CRITICAL"
