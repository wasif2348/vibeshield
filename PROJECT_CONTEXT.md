# Project Context — VibeShield

> This file exists so Claude can pick up context across sessions.
> Updated with every significant change or decision.

---

## Status: MVP BUILT — Phase 1 complete, 3 analyzers working

## Quick Summary
- **Project Name:** VibeShield — Vibe Code Security Auditor
- **One-liner:** Open-source CLI that scans vibe-coded projects for AI-specific vulnerability patterns
- **Owner:** Syed Wasif Ali Shah
- **Created:** 2026-05-17
- **Location:** ~/Desktop/Projects For Fun/vibeshield/

---

## What It Does
Scans codebases for security vulnerabilities that AI code generators (Cursor, Claude, Copilot, Lovable, Bolt) commonly produce. Not a generic SAST — specifically targets AI-generated code patterns.

## Key Differentiators
1. Open source, free, local-first (code never leaves the machine)
2. AI-code-pattern-specific rules (not generic SAST)
3. BaaS-aware (Supabase RLS, Firebase rules)
4. Slopsquatting/hallucinated dependency detection
5. Prompt-ready fixes (copy-paste back into AI tool)
6. CLI-first (fits any workflow)

---

## Tech Stack
- **Language:** Python 3.11+
- **CLI:** Typer
- **Terminal Output:** Rich
- **Config:** TOML
- **Package Verification:** PyPI JSON API + npm registry API
- **No cloud/LLM dependency for scanning**

---

## Architecture Flow
```
vibeshield scan ./app
  -> Stack Detection (Next.js? Flask? Supabase? Firebase?)
  -> Parallel Analyzers (10 modules)
  -> Dependency Health Check (slopsquatting + package verification)
  -> Report + Fix Generation (Terminal / JSON / Markdown)
  -> Prompt-ready Fixes
```

## 10 Analyzer Modules
1. secrets.py — Hardcoded secrets (150+ patterns)
2. auth.py — Missing auth/authz on routes
3. rls.py — Supabase RLS / Firebase rules
4. headers.py — Missing security headers
5. injection.py — SQL injection, XSS, command injection
6. client_trust.py — Client-side-only auth, isAdmin flags
7. serialization.py — Pickle, eval, exec usage
8. cors.py — Permissive CORS
9. deps.py — Slopsquatting + dependency health
10. api_exposure.py — Debug routes, admin endpoints, verbose errors
11. file_upload.py — Unrestricted file upload

## 12 Core Detection Rules
| ID | What It Catches |
|----|----------------|
| VS-001 | Supabase RLS disabled/misconfigured |
| VS-002 | Firebase rules in test mode |
| VS-003 | API keys/secrets in client-side code |
| VS-004 | Missing auth on API routes |
| VS-005 | Client-side-only authorization (isAdmin) |
| VS-006 | SQL injection via string concatenation |
| VS-007 | Pickle/eval/exec usage |
| VS-008 | Missing security headers (CSP, HSTS) |
| VS-009 | Permissive CORS (Allow-Origin: *) |
| VS-010 | Unrestricted file upload |
| VS-011 | Hallucinated/slopsquatted dependencies |
| VS-012 | Exposed debug/admin routes in production |

---

## Phased Roadmap
### Phase 1 — MVP (building this first)
- CLI with scan command
- 6 analyzers: secrets, auth, RLS, headers, injection, deps
- Supabase + Next.js framework support
- Terminal output with Rich
- Slopsquatting checker (pip + npm)

### Phase 2 — Expansion
- Firebase, Flask, FastAPI, Express support
- JSON/Markdown output, GitHub Actions, TOML config, pre-commit hooks

### Phase 3 — Intelligence
- AI-code fingerprinting, VS Code extension, community rules

---

## Decision Log
| Date | Decision/Change | Why |
|------|----------------|-----|
| 2026-05-17 | Project created, full plan received from user | User researched via Claude web app |
| 2026-05-17 | Folder renamed from _new_project to vibeshield | Project details confirmed |
| 2026-05-17 | Start with 3 checkers only: secrets, auth, deps | User agreed — build small, test, then grow |
| 2026-05-17 | Use regex first, tree-sitter later | Simpler to build. Test regex first, upgrade if needed |
| 2026-05-17 | Confirmed: no LLM/API key/login needed for dep checking | Just free PyPI + npm public APIs, internet only |
| 2026-05-17 | MVP built and tested successfully | 3 analyzers (secrets, auth, deps) all working. Tested on vulnerable_app fixture — finds 3 CRITICAL + 3 HIGH issues. Score 10/100. |
| 2026-05-17 | Fixed secrets regex for camelCase | Original pattern missed `supabaseServiceRoleKey` — updated to handle optional `Key` suffix |
| 2026-05-17 | Virtual env created at .venv/ | Python 3.14.3 on macOS. Install with: source .venv/bin/activate && pip install -e . |

---

## Competitors (for reference)
- VAS (vibeappscanner.com) — URL-only, no source code access
- VibeCheck (benavlabs) — just a markdown checklist, no scanning
- VibeSecurity — vaporware, everything "Coming Soon"
- Lovable Scanner — Lovable-only, shallow checks
- ChakraView — browser extension only
- Aikido — not vibe-coding specific
- VibeGuard — academic paper only

---

## Notes & Reminders
- User prefers learning by doing, simple language, no over-explaining.
- User is a cybersecurity student — understands security concepts, less experienced with Python project structure.
- Keep this file updated after every major prompt/change.
- Write for future-Claude: be specific, include file paths, decisions, and reasoning.
- The original full plan document was provided by user from Claude web app research.
