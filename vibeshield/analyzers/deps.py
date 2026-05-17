import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

from vibeshield.analyzers.base import BaseAnalyzer
from vibeshield.models import Finding, Severity, Category, DepStatus


PYPI_URL = "https://pypi.org/pypi/{}/json"
NPM_URL = "https://registry.npmjs.org/{}"
REQUEST_TIMEOUT = 10


class DepsAnalyzer(BaseAnalyzer):
    name = "deps"
    description = "Checks dependencies for hallucinated or suspicious packages"

    def __init__(self):
        self.dep_results: list[DepStatus] = []
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "VibeShield/0.1.0"})

    def analyze(self, files: list[Path], root: Path, stack: list[str]) -> list[Finding]:
        findings = []
        self.dep_results = []

        pkg_json = root / "package.json"
        if pkg_json.exists():
            findings.extend(self._check_npm(pkg_json, root))

        req_txt = root / "requirements.txt"
        if req_txt.exists():
            findings.extend(self._check_pypi(req_txt, root))

        return findings

    def _check_npm(self, pkg_path: Path, root: Path) -> list[Finding]:
        findings = []
        try:
            data = json.loads(pkg_path.read_text())
        except (json.JSONDecodeError, OSError):
            return findings

        all_deps = {}
        for section in ["dependencies", "devDependencies"]:
            if section in data:
                all_deps.update(data[section])

        for name, version in all_deps.items():
            if name.startswith("@types/"):
                self.dep_results.append(DepStatus(name=name, source="npm", exists=True, status="SAFE"))
                continue

            status = self._check_npm_package(name)
            self.dep_results.append(status)

            if not status.exists:
                findings.append(Finding(
                    rule_id="VS-011",
                    title="Hallucinated npm Package",
                    description=f'Package "{name}" does not exist on npm. This is likely an AI-hallucinated package name. If already installed, it could be malicious.',
                    severity=Severity.CRITICAL,
                    category=Category.DEPS,
                    file_path=self._relative_path(pkg_path, root),
                    line_number=self._find_line(pkg_path, name),
                    code_snippet=f'"{name}": "{version}"',
                    fix_prompt=f'Remove "{name}" from package.json. Search npm for the correct package that does what you need. The AI made up this name.',
                ))
            elif status.status == "SUSPICIOUS":
                findings.append(Finding(
                    rule_id="VS-011",
                    title="Suspicious npm Package",
                    description=f'Package "{name}" is suspicious: {status.reason}',
                    severity=Severity.HIGH,
                    category=Category.DEPS,
                    file_path=self._relative_path(pkg_path, root),
                    line_number=self._find_line(pkg_path, name),
                    code_snippet=f'"{name}": "{version}"',
                    fix_prompt=f'Verify that "{name}" is the correct package. Check its npm page, GitHub repo, and maintainer. {status.reason}',
                    confidence="MEDIUM",
                ))

            time.sleep(0.1)

        return findings

    def _check_pypi(self, req_path: Path, root: Path) -> list[Finding]:
        findings = []
        try:
            lines = req_path.read_text().splitlines()
        except OSError:
            return findings

        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue

            match = re.match(r'^([A-Za-z0-9][A-Za-z0-9._-]*)', line)
            if not match:
                continue

            name = match.group(1)
            status = self._check_pypi_package(name)
            self.dep_results.append(status)

            if not status.exists:
                findings.append(Finding(
                    rule_id="VS-011",
                    title="Hallucinated Python Package",
                    description=f'Package "{name}" does not exist on PyPI. This is likely an AI-hallucinated package name.',
                    severity=Severity.CRITICAL,
                    category=Category.DEPS,
                    file_path=self._relative_path(req_path, root),
                    line_number=line_num,
                    code_snippet=line,
                    fix_prompt=f'Remove "{name}" from requirements.txt. Search PyPI for the correct package. The AI made up this name.',
                ))
            elif status.status == "SUSPICIOUS":
                findings.append(Finding(
                    rule_id="VS-011",
                    title="Suspicious Python Package",
                    description=f'Package "{name}" is suspicious: {status.reason}',
                    severity=Severity.HIGH,
                    category=Category.DEPS,
                    file_path=self._relative_path(req_path, root),
                    line_number=line_num,
                    code_snippet=line,
                    fix_prompt=f'Verify "{name}" is correct. Check its PyPI page and source repo. {status.reason}',
                    confidence="MEDIUM",
                ))

            time.sleep(0.1)

        return findings

    def _check_npm_package(self, name: str) -> DepStatus:
        try:
            resp = self._session.get(NPM_URL.format(name), timeout=REQUEST_TIMEOUT)

            if resp.status_code == 404:
                return DepStatus(name=name, source="npm", exists=False, status="HALLUCINATED", reason="Package not found on npm")

            if resp.status_code == 200:
                data = resp.json()
                time_data = data.get("time", {})
                created = time_data.get("created", "")

                if created:
                    try:
                        created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                        age_days = (datetime.now(timezone.utc) - created_dt).days
                        if age_days < 30:
                            return DepStatus(
                                name=name, source="npm", exists=True,
                                age_days=age_days, status="SUSPICIOUS",
                                reason=f"Package is only {age_days} days old",
                            )
                    except (ValueError, TypeError):
                        pass

                return DepStatus(name=name, source="npm", exists=True, status="SAFE")

        except requests.RequestException:
            return DepStatus(name=name, source="npm", exists=True, status="SAFE", reason="Could not verify — network error")

        return DepStatus(name=name, source="npm", exists=True, status="SAFE")

    def _check_pypi_package(self, name: str) -> DepStatus:
        try:
            resp = self._session.get(PYPI_URL.format(name), timeout=REQUEST_TIMEOUT)

            if resp.status_code == 404:
                return DepStatus(name=name, source="pypi", exists=False, status="HALLUCINATED", reason="Package not found on PyPI")

            if resp.status_code == 200:
                data = resp.json()
                releases = data.get("releases", {})

                if releases:
                    all_dates = []
                    for version_files in releases.values():
                        for f in version_files:
                            upload_time = f.get("upload_time_iso_8601")
                            if upload_time:
                                try:
                                    dt = datetime.fromisoformat(upload_time.replace("Z", "+00:00"))
                                    all_dates.append(dt)
                                except (ValueError, TypeError):
                                    pass

                    if all_dates:
                        oldest = min(all_dates)
                        age_days = (datetime.now(timezone.utc) - oldest).days
                        if age_days < 30:
                            return DepStatus(
                                name=name, source="pypi", exists=True,
                                age_days=age_days, status="SUSPICIOUS",
                                reason=f"Package is only {age_days} days old",
                            )

                return DepStatus(name=name, source="pypi", exists=True, status="SAFE")

        except requests.RequestException:
            return DepStatus(name=name, source="pypi", exists=True, status="SAFE", reason="Could not verify — network error")

        return DepStatus(name=name, source="pypi", exists=True, status="SAFE")

    def _find_line(self, filepath: Path, search: str) -> int:
        try:
            for i, line in enumerate(filepath.read_text().splitlines(), 1):
                if search in line:
                    return i
        except OSError:
            pass
        return 1
