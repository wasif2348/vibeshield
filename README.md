# VibeShield

**Security scanner for AI-generated code — catches what your AI tool won't tell you.**

AI coding tools (Cursor, Claude, Copilot, Lovable, Bolt) write code that works but often forget to lock the doors. VibeShield scans your codebase for the specific security mistakes AI code generators make — hardcoded secrets, missing auth, hallucinated packages, and more.

No cloud. No API keys. No login. Runs 100% on your machine.

---

## Why VibeShield?

- **45% of AI-generated code** contains OWASP Top 10 vulnerabilities (Veracode)
- **91.5% of vibe-coded apps** have at least one vulnerability from AI hallucination (GuardMint Q1 2026)
- Traditional scanners (Snyk, Invicti, SonarQube) found **zero** of 21 high/critical vulnerabilities in vibe-coded apps (ProjectDiscovery)

VibeShield is built specifically for AI-generated code patterns — not generic SAST rules.

---

## Features

- **Secrets Checker** — Detects hardcoded API keys, passwords, tokens, private keys, database URLs (AWS, Stripe, GitHub, Supabase, Slack, and more)
- **Auth Checker** — Finds API routes with no authentication, client-side admin flags, tokens stored in localStorage
- **Dependency Checker** — Verifies every package in `package.json` and `requirements.txt` against npm/PyPI registries. Flags hallucinated (fake) and suspicious packages
- **Stack Auto-Detection** — Automatically identifies your framework (Next.js, Flask, Express, etc.) and BaaS (Supabase, Firebase)
- **Fix Prompts** — Every finding comes with a copy-paste fix prompt you can drop into your AI tool
- **Security Score** — 0-100 score so you know how bad (or good) things are at a glance

---

## Installation

```bash
# Clone the repo
git clone https://github.com/wasif2348/vibeshield.git
cd vibeshield

# Create virtual environment and install
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

---

## Usage

```bash
# Scan a project
vibeshield scan ./my-project

# Scan with fix prompts
vibeshield scan ./my-project --fix

# Scan specific checkers only
vibeshield scan ./my-project --focus secrets,auth

# Check version
vibeshield --version
```

---

## Sample Output

```
╭──────────────────────────────────────────────────╮
│ VibeShield v0.1.0 — Vibe Code Security Auditor   │
│ Scanning: ./my-saas-app                           │
│ Stack: Node.js + Next.js + React + Supabase       │
│ Files scanned: 5 in 2.04s                         │
╰──────────────────────────────────────────────────╯

 ⛔ CRITICAL  3 findings
 🔴 HIGH      3 findings

─── CRITICAL ───────────────────────────────────────

[VS-003] Supabase Service Role Key in Code
  File: src/lib/supabase.ts
  Line: 5
  This key bypasses Row Level Security. Anyone viewing
  your app source can see this.

[VS-005] Client-Side Admin Flag
  File: src/components/AdminPanel.tsx
  Line: 4
  Admin status is set on the client side. An attacker
  can change this value in the browser.

[VS-011] Hallucinated npm Package
  File: package.json
  Line: 10
  Package "ai-helper-utils" does not exist on npm.

─── DEPENDENCY HEALTH ──────────────────────────────
 ✅ 5 packages verified
 ⛔ 1 packages DO NOT EXIST

─── SUMMARY ────────────────────────────────────────
  Score: 10/100 (CRITICAL)
```

---

## What It Catches

| ID | Rule | Why It Matters |
|---|---|---|
| VS-003 | API keys/secrets in code | Anyone can see them in your source |
| VS-004 | API routes without auth | Anyone can call them without logging in |
| VS-005 | Client-side auth (isAdmin flags) | Attackers can change these in the browser |
| VS-011 | Hallucinated dependencies | AI makes up package names that don't exist |

---

## How It Works

```
vibeshield scan ./app
  → Detects your stack (Next.js? Flask? Supabase?)
  → Runs security checkers on every file
  → Verifies all dependencies against npm/PyPI
  → Shows findings with severity and fix prompts
  → Gives you a security score (0-100)
```

---

## Roadmap

**Phase 1 (current):** Secrets, auth, and dependency checkers with terminal output

**Phase 2:** Firebase/Flask/FastAPI/Express support, JSON/Markdown export, GitHub Actions, TOML config

**Phase 3:** AI-code fingerprinting, VS Code extension, community rule marketplace

---

## Tech Stack

- Python 3.10+
- [Typer](https://typer.tiangolo.com/) — CLI framework
- [Rich](https://rich.readthedocs.io/) — Terminal output
- [Requests](https://docs.python-requests.org/) — Package verification via PyPI/npm APIs

---

## Contributing

Contributions are welcome. If you find a vulnerability pattern that AI tools produce consistently, open an issue or submit a PR with a new detection rule.

---

## License

MIT
