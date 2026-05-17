from pathlib import Path


def detect_stack(root: str) -> list[str]:
    root_path = Path(root).resolve()
    stack = []

    if (root_path / "package.json").exists():
        stack.append("Node.js")

        for name in ["next.config.js", "next.config.ts", "next.config.mjs"]:
            if (root_path / name).exists():
                stack.append("Next.js")
                break

        try:
            pkg = (root_path / "package.json").read_text()
            if '"react"' in pkg:
                stack.append("React")
            if '"vue"' in pkg:
                stack.append("Vue")
            if '"express"' in pkg:
                stack.append("Express")
        except OSError:
            pass

    if any((root_path / f).exists() for f in ["requirements.txt", "pyproject.toml", "setup.py"]):
        stack.append("Python")

        if (root_path / "manage.py").exists():
            stack.append("Django")

        for fname in ["app.py", "wsgi.py", "main.py"]:
            fp = root_path / fname
            if fp.exists():
                try:
                    content = fp.read_text()
                    if "Flask" in content or "flask" in content:
                        stack.append("Flask")
                    if "FastAPI" in content or "fastapi" in content:
                        stack.append("FastAPI")
                except OSError:
                    pass

    if (root_path / "supabase").is_dir():
        stack.append("Supabase")
    else:
        try:
            pkg_path = root_path / "package.json"
            if pkg_path.exists() and '"@supabase/supabase-js"' in pkg_path.read_text():
                stack.append("Supabase")
        except OSError:
            pass

    if (root_path / "firebase.json").exists() or (root_path / ".firebaserc").exists():
        stack.append("Firebase")
    else:
        try:
            pkg_path = root_path / "package.json"
            if pkg_path.exists() and '"firebase"' in pkg_path.read_text():
                stack.append("Firebase")
        except OSError:
            pass

    if (root_path / "vercel.json").exists():
        stack.append("Vercel")

    return stack if stack else ["Unknown"]
