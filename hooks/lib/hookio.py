"""Read Claude Code hook input and write hook decisions."""
import json
import sys


def read_input():
    """Return the hook input as a dict. Return {} when stdin is not valid JSON."""
    try:
        data = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        return json.loads(data) if data.strip() else {}
    except (ValueError, OSError):
        return {}


def _emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False))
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
