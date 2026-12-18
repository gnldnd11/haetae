"""PreToolUse(Write|Edit|MultiEdit): ask before changing a dependency manifest.

New dependencies are the most common supply-chain entry point (typosquats, abandoned
packages, install scripts). This makes the user look before one is added.
Lockfiles are not checked: they follow the manifest.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import pre_tool_decision, read_input  # noqa: E402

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


def main():
    data = read_input()
    path = (data.get("tool_input") or {}).get("file_path", "")
    name = os.path.basename(path)
    if name in MANIFESTS or (name.startswith("requirements") and name.endswith(".txt")):
        pre_tool_decision(
            "ask",
            f"ai-secure-dev: {name} is a dependency manifest. "
            "Check that any new package is the intended name, maintained, pinned and free of known CVEs.",
        )


if __name__ == "__main__":
    main()
