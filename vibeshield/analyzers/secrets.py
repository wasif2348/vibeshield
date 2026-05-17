import re
from pathlib import Path
from vibeshield.analyzers.base import BaseAnalyzer
from vibeshield.models import Finding, Severity, Category


SECRET_PATTERNS = [
    {
        "pattern": r'AKIA[0-9A-Z]{16}',
        "title": "AWS Access Key ID",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Remove this AWS key from your code. Store it in an environment variable and load it from .env. Never commit AWS keys to code.",
    },
    {
        "pattern": r'(?i)(service[_-]?role[_-]?(?:key)?|SERVICE_ROLE_KEY)\s*[:=]\s*["\']eyJ[A-Za-z0-9_-]+',
        "title": "Supabase Service Role Key in Code",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "The Supabase service role key bypasses Row Level Security. NEVER put it in client-side code. Move it to a server-side environment variable. In client code, only use the anon/public key.",
    },
    {
        "pattern": r'(?i)(secret[_-]?key|auth[_-]?secret|jwt[_-]?secret|app[_-]?secret)\s*[:=]\s*["\'][A-Za-z0-9_\-\.\/\+]{8,}["\']',
        "title": "Hardcoded Secret Key",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Move this secret to an environment variable. Load it from .env in your server-side code. Never hardcode secrets directly in source files.",
    },
    {
        "pattern": r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\'][A-Za-z0-9_\-]{20,}["\']',
        "title": "Hardcoded API Key",
        "severity": Severity.HIGH,
        "rule_id": "VS-003",
        "fix": "Move this API key to an environment variable. If this is a public key (like Supabase anon key), make sure it is the PUBLIC key, not a secret one.",
    },
    {
        "pattern": r'(?i)(password|passwd|pwd)\s*[:=]\s*["\'][^"\']{8,}["\']',
        "title": "Hardcoded Password",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Remove this hardcoded password. Use environment variables for credentials.",
    },
    {
        "pattern": r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        "title": "Private Key in Code",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Remove this private key immediately. Store private keys in a secure key management system or as environment variables. Rotate this key — it may already be compromised.",
    },
    {
        "pattern": r'sk_live_[0-9a-zA-Z]{24,}',
        "title": "Stripe Live Secret Key",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "This is a live Stripe secret key — it can charge real credit cards. Move it to a server-side environment variable immediately. Rotate this key in your Stripe dashboard.",
    },
    {
        "pattern": r'sk_test_[0-9a-zA-Z]{24,}',
        "title": "Stripe Test Secret Key",
        "severity": Severity.MEDIUM,
        "rule_id": "VS-003",
        "fix": "Even test keys should not be in code. Move to an environment variable.",
    },
    {
        "pattern": r'ghp_[0-9a-zA-Z]{36}',
        "title": "GitHub Personal Access Token",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Remove this GitHub token. Revoke it on GitHub (Settings > Developer settings > Personal access tokens) and create a new one stored as an environment variable.",
    },
    {
        "pattern": r'gho_[0-9a-zA-Z]{36}',
        "title": "GitHub OAuth Token",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Remove this GitHub OAuth token from code and store as environment variable.",
    },
    {
        "pattern": r'xox[bpsa]-[0-9a-zA-Z\-]{10,}',
        "title": "Slack Token",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Remove this Slack token. Store as environment variable. Revoke and regenerate in your Slack App settings.",
    },
    {
        "pattern": r'(?i)(postgres|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s"\']+',
        "title": "Database URL with Embedded Password",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Move the full database connection string to an environment variable (e.g., DATABASE_URL). Never hardcode database credentials in source code.",
    },
    {
        "pattern": r'AIza[0-9A-Za-z_-]{35}',
        "title": "Google API Key",
        "severity": Severity.HIGH,
        "rule_id": "VS-003",
        "fix": "Move this Google API key to an environment variable. If used client-side, restrict it in Google Cloud Console to specific APIs and domains.",
    },
    {
        "pattern": r'SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}',
        "title": "SendGrid API Key",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Remove this SendGrid key. Move to server-side environment variable. Regenerate the key in your SendGrid dashboard.",
    },
    {
        "pattern": r'(?i)["\']Bearer\s+[A-Za-z0-9_\-\.]{20,}["\']',
        "title": "Hardcoded Bearer Token",
        "severity": Severity.HIGH,
        "rule_id": "VS-003",
        "fix": "Remove this hardcoded bearer token. Auth tokens should be fetched dynamically at runtime, never hardcoded.",
    },
    {
        "pattern": r'(?i)twilio[_-]?(auth[_-]?token|sid)\s*[:=]\s*["\'][a-f0-9]{32}["\']',
        "title": "Twilio Credentials",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-003",
        "fix": "Move Twilio credentials to environment variables.",
    },
]

EXPECTED_SECRET_FILES = {
    ".env.example", ".env.sample", ".env.template",
    "example.env", "sample.env",
}

CLIENT_PATHS = ("src/", "app/", "pages/", "components/", "public/", "client/", "frontend/")


class SecretsAnalyzer(BaseAnalyzer):
    name = "secrets"
    description = "Detects hardcoded secrets, API keys, and credentials"

    def analyze(self, files: list[Path], root: Path, stack: list[str]) -> list[Finding]:
        findings = []

        for filepath in files:
            rel_path = self._relative_path(filepath, root)
            filename = filepath.name

            if filename in EXPECTED_SECRET_FILES:
                continue

            if filename.endswith(".min.js") or filename.endswith(".min.css"):
                continue

            content = self._read_file(filepath)
            if not content:
                continue

            is_client_side = any(rel_path.startswith(p) for p in CLIENT_PATHS)
            is_env_file = filename.startswith(".env")

            for line_num, line in enumerate(content.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("//") or stripped.startswith("#") or stripped.startswith("*"):
                    continue

                for pat in SECRET_PATTERNS:
                    match = re.search(pat["pattern"], line)
                    if match:
                        severity = pat["severity"]
                        if is_client_side and severity == Severity.HIGH:
                            severity = Severity.CRITICAL

                        if is_client_side:
                            desc = f"{pat['title']} found in client-side code. Anyone viewing your app source can see this."
                        elif is_env_file:
                            desc = f"{pat['title']} found in {filename}. Make sure this file is in .gitignore and never committed."
                        else:
                            desc = f"{pat['title']} found in source code. Secrets should be in environment variables."

                        matched_text = match.group(0)
                        if len(matched_text) > 16:
                            masked = matched_text[:8] + "..." + matched_text[-4:]
                        else:
                            masked = "****"
                        snippet = line.strip().replace(matched_text, masked)

                        findings.append(Finding(
                            rule_id=pat["rule_id"],
                            title=pat["title"],
                            description=desc,
                            severity=severity,
                            category=Category.SECRETS,
                            file_path=rel_path,
                            line_number=line_num,
                            code_snippet=snippet,
                            fix_prompt=pat["fix"],
                            confidence=pat.get("confidence", "HIGH"),
                        ))
                        break

        return findings
