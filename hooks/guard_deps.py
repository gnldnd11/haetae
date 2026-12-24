"""PreToolUse(Write|Edit|MultiEdit): ask before changing a dependency manifest.

New dependencies are the most common supply-chain entry point (typosquats, abandoned
packages, install scripts). This makes the user look before one is added. In package.json and
requirements files an edit passes when it adds no package, or only much used ones with no known
vulnerability, and changes nothing else that installs or runs by itself. Lockfiles are not checked:
they follow the manifest.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import file_after, pre_tool_decision, read_file, read_input  # noqa: E402
from patterns import check_bash_each  # noqa: E402
from registry import MAX_PACKAGES, added_in_manifest, check_packages, one_package, well_known  # noqa: E402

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


# What a package manager runs by itself: a line here runs on every install
RUN_BY_THEMSELVES = ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish",
                     "prepack", "postpack", "dependencies", "pnpm:devPreinstall")
DEPENDENCIES = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
# Keys that install and run nothing. Any other (overrides, workspaces, trustedDependencies, husky, ...) is asked about.
DESCRIBES = ("name", "version", "description", "keywords", "author", "contributors", "license", "homepage", "bugs",
             "repository", "funding", "type", "main", "module", "types", "typings", "exports", "files", "sideEffects",
             "displayName", "publisher", "icon", "categories")


def package_json_change(before, after):
    """(packages added or given another version, whether the change is only that or none), or None when either text
    is not a package.json that can be read."""
    try:
        old, new = json.loads(before or "{}"), json.loads(after)
        changed = {k for k in set(old) | set(new) if old.get(k) != new.get(k)}
        packages, plain = [], changed <= set(DESCRIBES + DEPENDENCIES + ("scripts", "private"))
        plain = plain and ("private" not in changed or new.get("private") is True)  # without it npm publish works
        for section in DEPENDENCIES:
            was = old.get(section) or {}
            for name, spec in (new.get(section) or {}).items():
                if was.get(name) == spec or spec.startswith("workspace:"):
                    continue
                package = one_package("npm", name + "@" + ("latest" if spec == "*" else spec))
                plain = plain and bool(package)  # git, a URL, a path, an alias, a range: not what a lookup tells about
                if package or not (":" in spec or "/" in spec):
                    packages.append(package or ("npm", name, ""))
        was, now = old.get("scripts") or {}, new.get("scripts") or {}
        lines = {k: line for k, line in now.items() if was.get(k) != line}
        plain = plain and not any(k in RUN_BY_THEMSELVES for k in lines)
        return packages, plain and not any(decision for decision, _ in check_bash_each(list(lines.values())))
    except (ValueError, AttributeError, TypeError):
        return None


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


def requirements_change(before, after):
    """The same for a requirements file: any added line but a comment has to be a plain name or name==version."""
    new = [line.split("#", 1)[0].strip() for line in after.splitlines()]
    old = {line.split("#", 1)[0].strip() for line in before.splitlines()}
    lines = [line for line in new if line and line not in old]
    packages = [p for line in lines for p in added_in_manifest("requirements.txt", "", line)]
    same_options = {line for line in old if "--" in line or line[:1] == "-"} == {line for line in new if "--" in line or line[:1] == "-"}
    return packages, same_options and all(one_package("PyPI", line.replace(" ", "")) for line in lines)


def main():
    data = read_input()
    path = (data.get("tool_input") or {}).get("file_path", "")
    name = os.path.basename(path)
    if name in MANIFESTS or (name.startswith("requirements") and name.endswith(".txt")):
        tool_input, change = data.get("tool_input") or {}, None
        before = read_file(path)
        after = file_after(data.get("tool_name", ""), tool_input, before)
        if name == "package.json" and after != before:
            change = package_json_change(before, after)
        elif name.startswith("requirements") and name.endswith(".txt") and after != before:
            change = requirements_change(before, after)
        if change:
            packages, plain = change
            if plain and (not packages or well_known(packages, [os.path.dirname(os.path.abspath(path))])):
                return
            notes, worst = check_packages(packages[:MAX_PACKAGES])
        else:
            notes, worst = registry_notes(name, path, tool_input)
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
