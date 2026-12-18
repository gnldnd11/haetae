"""PreToolUse(Write|Edit|MultiEdit): ask before changing a dependency manifest.

New dependencies are the most common supply-chain entry point (typosquats, abandoned
packages, install scripts). This makes the user look before one is added.
Lockfiles are not checked: they follow the manifest.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import pre_tool_decision, read_input  # noqa: E402
from registry import added_in_manifest, check_packages  # noqa: E402

MANIFESTS = {
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "setup.py",
    "setup.cfg",
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
    "go.mod",
    "Cargo.toml",
    "Gemfile",
    "composer.json",
    "pubspec.yaml",
}


def registry_notes(name, path, ti):
    if name != "package.json" and not (name.startswith("requirements") and name.endswith(".txt")):
        return [], None
    if "content" in ti:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                old = fh.read()
        except OSError:
            old = ""
        new = ti.get("content") or ""
    elif "edits" in ti:
        old = "\n".join(e.get("old_string", "") for e in ti.get("edits") or [])
        new = "\n".join(e.get("new_string", "") for e in ti.get("edits") or [])
    else:
        old, new = ti.get("old_string", ""), ti.get("new_string", "")
    return check_packages(added_in_manifest(name, old, new))


def main():
    data = read_input()
    path = (data.get("tool_input") or {}).get("file_path", "")
    name = os.path.basename(path)
    if name in MANIFESTS or (name.startswith("requirements") and name.endswith(".txt")):
        notes, worst = registry_notes(name, path, data.get("tool_input") or {})
        if worst in ("missing", "malicious"):
            pre_tool_decision("deny", "haetae: " + " ".join(notes) + " Check the exact package name with the user.")
            return
        if notes:
            pre_tool_decision("ask", f"haetae: {name} is a dependency manifest. " + " ".join(notes))
            return
        pre_tool_decision(
            "ask",
            f"haetae: {name} is a dependency manifest. "
            "Check that any new package is the intended name, maintained, pinned and free of known CVEs.",
        )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
