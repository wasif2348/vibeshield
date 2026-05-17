from vibeshield.models import Finding


def build_full_fix_prompt(finding: Finding) -> str:
    return (
        f"I have a security vulnerability in my code that needs to be fixed.\n\n"
        f"File: {finding.file_path}\n"
        f"Line: {finding.line_number}\n"
        f"Issue: {finding.title}\n"
        f"Details: {finding.description}\n\n"
        f"Fix: {finding.fix_prompt}\n\n"
        f"Please fix this vulnerability. Show me the corrected code."
    )


def build_all_fix_prompts(findings: list[Finding]) -> str:
    if not findings:
        return "No security issues found."

    parts = ["I have the following security vulnerabilities in my code. Fix all of them:\n"]

    for i, f in enumerate(findings, 1):
        parts.append(
            f"---\n"
            f"Issue {i}: {f.title}\n"
            f"File: {f.file_path}, Line: {f.line_number}\n"
            f"Problem: {f.description}\n"
            f"Fix: {f.fix_prompt}\n"
        )

    parts.append("---\nPlease fix all of these vulnerabilities. Show me the corrected code for each file.")
    return "\n".join(parts)
