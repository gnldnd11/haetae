"""PreToolUse(Write|Edit|MultiEdit|NotebookEdit): block writing secrets into files.

Stops an agent from pasting API keys, private keys, tokens or passwords into source.
Lines marked `secret-scan:allow` are not trusted here, because the agent can add the marker
itself: they go to the user for confirmation (ask) instead of being denied.
The deny message does not mention the marker, so the agent is not taught how to get past it.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import pre_tool_decision, read_input  # noqa: E402
from patterns import ALLOW_MARK, ASK_ONLY, find_secrets  # noqa: E402

# Files where example secrets are expected and harmless.
SKIP_SUFFIXES = (".env.example", ".env.sample", ".env.template")
# A /haetae:review result. It quotes code as evidence, and code under review can hold a key: the fix is to quote less,
# not to ask the user, so a review run without anyone watching does not stop there.
REVIEW_FILE = re.compile(r"(?:^|[/\\])\.haetae[/\\]review(?:-\d+)?\.json$")


def new_text(tool_name, tool_input):
    if tool_name == "Write":
        return tool_input.get("content", "")
    if tool_name == "Edit":
        return tool_input.get("new_string", "")
    if tool_name == "MultiEdit":
        return "\n".join(e.get("new_string", "") for e in tool_input.get("edits", []))
    if tool_name == "NotebookEdit":
        return tool_input.get("new_source", "")
    return ""


def main():
    data = read_input()
    tool_input = data.get("tool_input") or {}
    path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if path.endswith(SKIP_SUFFIXES):
        return
    hits = find_secrets(new_text(data.get("tool_name", ""), tool_input), honor_allow=False)
    if not hits:
        return
    name = os.path.basename(path) or "file"
    if REVIEW_FILE.search(path):
        lines = "; ".join(f"line {no}: {kind}" for kind, no, _ in hits[:5])
        pre_tool_decision(
            "deny",
            f"haetae: {name} quotes a secret value ({lines}). In `evidence`, quote that line only up to where the value"
            " starts (for example `const privateKey = '`), never the value itself, and write the file again.",
        )
        return
    unmarked = [h for h in hits if ALLOW_MARK not in h[2]]
    if any(h[0] not in ASK_ONLY for h in unmarked):
        lines = "; ".join(f"line {no}: {kind}" for kind, no, _ in unmarked[:5])
        pre_tool_decision(
            "deny",
            f"haetae: possible secret in {name} ({lines}). "
            "Read secrets from environment variables or a secret store instead of writing them into files. "
            "If you believe it is a fake value, stop and ask the user; do not try to get around this check.",
        )
        return
    lines = "; ".join(f"line {no}: {kind}" for kind, no, _ in hits[:5])
    if all(h[0] in ASK_ONLY for h in hits):  # only values that hold Hangul: a password, or words shown to people
        pre_tool_decision("ask", f"haetae: {name} may hold a password ({lines}). Allow if it is text shown to people, not a password.")
        return
    pre_tool_decision(
        "ask",
        f"haetae: {name} contains a secret-looking value marked as an exception ({lines}). "
        "Allow only if you know it is a fake test value.",
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
