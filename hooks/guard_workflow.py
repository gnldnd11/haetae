"""PreToolUse(Write|Edit|MultiEdit): ask before a GitHub Actions workflow runs text or code an outsider controls.

`${{ github.event.issue.title }}` inside `run:` is pasted into the shell before it runs, so an issue
title becomes a command. The check is hooks/lib/workflow.py (from Anthropic's security-guidance plugin).
The whole file after the change decides, and only problems the change adds are asked about.
It asks instead of denying: the check reads YAML without a parser and can be wrong about a line.
"""
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import pre_tool_decision, read_input  # noqa: E402
from workflow import is_workflow, risky_lines  # noqa: E402


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(1_000_000)
    except OSError:
        return ""


def after(tool_name, tool_input, before):
    """The file as it will be once the tool has run."""
    if tool_name == "Write":
        return tool_input.get("content", "")
    edits = tool_input.get("edits") if tool_name == "MultiEdit" else [tool_input]
    text = before
    for e in edits or []:
        old, new = e.get("old_string", ""), e.get("new_string", "")
        if old and old in text:
            text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
        elif not old:
            text = new + text
    return text


def risky(text):
    lines = text.splitlines()
    return [(no, lines[no - 1].strip() if 0 < no <= len(lines) else "") for no in risky_lines(text)]


def main():
    data = read_input()
    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    path = tool_input.get("file_path") or ""
    if tool_name not in ("Write", "Edit", "MultiEdit") or not is_workflow(path):
        return
    before = read(path)
    known = Counter(line for _, line in risky(before))  # counted: a copy of a risky line is a new one
    added = []
    for no, line in risky(after(tool_name, tool_input, before)):
        if known[line]:
            known[line] -= 1
        else:
            added.append((no, line))
    if not added:
        return
    where = "; ".join(f"line {no}: {line[:80]}" for no, line in added[:3])
    pre_tool_decision(
        "ask",
        f"haetae: {os.path.basename(path)} would run text or code that an outsider controls ({where}). "
        "GitHub pastes ${{ }} into the script before it runs, so an issue title or PR branch name can become a command. "
        "Pass the value through env: and quote it (\"$TITLE\"), and do not check out PR code in pull_request_target. "
        "Allow only if the value cannot come from outside the repository.",
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
