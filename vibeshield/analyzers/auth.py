import re
from pathlib import Path
from vibeshield.analyzers.base import BaseAnalyzer
from vibeshield.models import Finding, Severity, Category


AUTH_INDICATORS = [
    r'(?i)import.*auth',
    r'(?i)from.*auth.*import',
    r'(?i)require\(.*auth',
    r'(?i)getServerSession',
    r'(?i)getSession',
    r'(?i)useAuth',
    r'(?i)withAuth',
    r'(?i)requireAuth',
    r'(?i)isAuthenticated',
    r'(?i)@login_required',
    r'(?i)@auth_required',
    r'(?i)middleware.*auth',
    r'(?i)verify[_-]?token',
    r'(?i)verifyToken',
    r'(?i)jwt\.verify',
    r'(?i)passport\.',
    r'(?i)clerk',
    r'(?i)supabase.*auth',
    r'(?i)firebase.*auth',
    r'(?i)req\.user',
    r'(?i)request\.user',
    r'(?i)currentUser',
    r'(?i)getUser',
    r'(?i)createServerClient',
    r'(?i)createRouteHandlerClient',
]

API_ROUTE_PATTERNS = [
    r'app/api/.+/route\.(ts|js|tsx|jsx)$',
    r'pages/api/.+\.(ts|js|tsx|jsx)$',
]

CLIENT_AUTH_PATTERNS = [
    {
        "pattern": r'(?i)(is[_-]?admin|isAdmin)\s*[:=]\s*(true|false|["\'])',
        "title": "Client-Side Admin Flag",
        "description": "Admin status is being set on the client side. An attacker can change this value in the browser. Always verify admin status on the server.",
        "severity": Severity.CRITICAL,
        "rule_id": "VS-005",
        "fix": "Remove client-side admin flags. Check admin/role status on the server for every request. Use your auth provider's role system.",
    },
    {
        "pattern": r'(?i)role\s*[:=]\s*["\']admin["\']',
        "title": "Hardcoded Admin Role",
        "description": "Admin role is assigned directly in client code. This should come from a server-side auth check.",
        "severity": Severity.HIGH,
        "rule_id": "VS-005",
        "fix": "Roles should be assigned and verified server-side. Store roles in your database and check them in API routes or middleware.",
    },
    {
        "pattern": r'(?i)if\s*\(\s*user\s*\.\s*role\s*===?\s*["\']admin["\']\s*\)',
        "title": "Client-Side Role Check",
        "description": "Authorization check is on the client side only. Client-side checks are for UI display — the real permission check must be on the server.",
        "severity": Severity.HIGH,
        "rule_id": "VS-005",
        "fix": "Client-side role checks are fine for showing/hiding UI, but actual authorization must be enforced in your API routes on the server.",
    },
    {
        "pattern": r'(?i)localStorage\s*\.\s*(set|get)Item\s*\(\s*["\'](?:token|auth|session|jwt|user)',
        "title": "Auth Token in localStorage",
        "description": "Storing auth tokens in localStorage makes them accessible to any JavaScript on the page (XSS attack). Use httpOnly cookies instead.",
        "severity": Severity.HIGH,
        "rule_id": "VS-005",
        "fix": "Store auth tokens in httpOnly cookies instead of localStorage. HttpOnly cookies cannot be read by JavaScript, which protects against XSS attacks.",
    },
]


class AuthAnalyzer(BaseAnalyzer):
    name = "auth"
    description = "Detects missing authentication and client-side auth anti-patterns"

    def analyze(self, files: list[Path], root: Path, stack: list[str]) -> list[Finding]:
        findings = []

        for filepath in files:
            rel_path = self._relative_path(filepath, root)
            content = self._read_file(filepath)
            if not content:
                continue

            if self._is_api_route(rel_path):
                if not self._has_auth(content):
                    findings.append(Finding(
                        rule_id="VS-004",
                        title="API Route Without Authentication",
                        description="This API route has no authentication check. Anyone can call it without logging in.",
                        severity=Severity.HIGH,
                        category=Category.AUTH,
                        file_path=rel_path,
                        line_number=1,
                        code_snippet=self._get_first_handler_line(content),
                        fix_prompt=self._get_auth_fix(stack),
                    ))

            if self._is_client_file(rel_path):
                for line_num, line in enumerate(content.splitlines(), 1):
                    for pat in CLIENT_AUTH_PATTERNS:
                        if re.search(pat["pattern"], line):
                            findings.append(Finding(
                                rule_id=pat["rule_id"],
                                title=pat["title"],
                                description=pat["description"],
                                severity=pat["severity"],
                                category=Category.AUTH,
                                file_path=rel_path,
                                line_number=line_num,
                                code_snippet=line.strip()[:100],
                                fix_prompt=pat["fix"],
                            ))

        return findings

    def _is_api_route(self, rel_path: str) -> bool:
        return any(re.search(p, rel_path) for p in API_ROUTE_PATTERNS)

    def _is_client_file(self, rel_path: str) -> bool:
        client_dirs = ("src/", "app/", "pages/", "components/", "client/", "frontend/")
        client_exts = (".tsx", ".jsx", ".vue", ".svelte")
        in_client = any(rel_path.startswith(d) for d in client_dirs)
        is_client_ext = any(rel_path.endswith(e) for e in client_exts)
        is_api = "api/" in rel_path
        return (in_client or is_client_ext) and not is_api

    def _has_auth(self, content: str) -> bool:
        return any(re.search(p, content) for p in AUTH_INDICATORS)

    def _get_first_handler_line(self, content: str) -> str:
        for line in content.splitlines():
            stripped = line.strip()
            if any(kw in stripped.lower() for kw in ["export", "def ", "app.", "router.", "function"]):
                return stripped[:100]
        lines = content.splitlines()
        return lines[0][:100] if lines else ""

    def _get_auth_fix(self, stack: list[str]) -> str:
        if "Next.js" in stack:
            return (
                "Add authentication to this API route. If using NextAuth, call getServerSession() "
                "and return 401 if no session. If using Supabase, verify the user with supabase.auth.getUser(). "
                "Never trust client-side auth headers alone."
            )
        if "Express" in stack:
            return (
                "Add authentication middleware to this route. Example: "
                "router.get('/endpoint', authMiddleware, handler). "
                "The middleware should verify the JWT/session token."
            )
        if "Flask" in stack:
            return (
                "Add @login_required decorator to this route, or check "
                "the session/token at the start. Return 401 if not authenticated."
            )
        return (
            "Add authentication to this API route. Verify the user's session or token "
            "at the start of every handler. Return 401 Unauthorized if not authenticated."
        )
