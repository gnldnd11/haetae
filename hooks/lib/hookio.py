"""Read Claude Code hook input and write hook decisions."""
import json
import os
import sys


def read_input():
    """Return the hook input as a dict. Return {} when stdin is not valid JSON."""
    try:
        data = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        return json.loads(data) if data.strip() else {}
    except (ValueError, OSError):
        return {}


def _emit(obj):
    # ASCII with \u escapes: a console code page such as cp1252 cannot fail on a file name in the reason,
    # and a write that fails is a hook that lets everything through.
    sys.stdout.write(json.dumps(obj))
    sys.stdout.write("\n")


def pre_tool_decision(decision, reason):
    """decision: 'deny' or 'ask'."""
    _emit(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
                "permissionDecisionReason": reason,
            }
        }
    )


def system_message(text):
    """A line shown to the user, not to the model."""
    _emit({"systemMessage": text})


def post_tool_context(text):
    _emit({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}})


def as_text(value):
    """Flatten a tool input or response of any shape into one string."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return "\n".join(as_text(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return "\n".join(as_text(v) for v in value)
    return str(value)


def read_file(path, limit=1_000_000):
    """The current text of a file, or "" when it cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except (OSError, ValueError):
        return ""


def file_after(tool_name, tool_input, before):
    """The file as it will be once Write, Edit or MultiEdit has run."""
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


def folders_up(path, top=None, limit=12):
    """path and the folders above it, as Claude Code and npm read settings: up to top (default the user's home
    folder) or the top of the drive, at most limit."""
    d, top_n = os.path.abspath(path), os.path.normcase(os.path.abspath(top or os.path.expanduser("~")))
    out = []
    for _ in range(limit):
        out.append(d)
        parent = os.path.dirname(d)
        if parent == d or os.path.normcase(d) == top_n:
            break
        d = parent
    return out
