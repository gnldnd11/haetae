"""PreToolUse(Read|Grep): ask before a secret file is read into the conversation.

Reading .env, a private key or a credentials file sends its values to the model and keeps them in the
transcript. Asked, not denied: debugging configuration is a real reason to look. Templates such as
.env.example and public keys (id_rsa.pub) pass. The same check for shell commands (cat .env) is in
lib/patterns.py.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
try:  # the order-aware rules add to the one-command check; if they cannot load, that check still runs
    import flow  # noqa: E402
except Exception:  # noqa: BLE001
    flow = None
from hookio import pre_tool_decision, read_input  # noqa: E402
from patterns import SECRET_PATH  # noqa: E402

# A Grep glob such as ".env*", "*.env" or "**/*.pem" names secret files without naming one path.
SECRET_GLOB = re.compile(r"(?:^|[/\\{,*])\.env(?:rc)?(?![\w-])(?!\.(?:example|sample|template)\b)|\*\.(?:pem|p12|pfx)\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)", re.I)


def main():
    data = read_input()
    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    if tool_name == "Read":
        target = str(tool_input.get("file_path") or "")
        hit = bool(SECRET_PATH.search(target))
    elif tool_name == "Grep":
        target = str(tool_input.get("path") or "")
        glob = str(tool_input.get("glob") or "")
        hit = bool(target and SECRET_PATH.search(target)) or bool(glob and SECRET_GLOB.search(glob))
        target = target or glob
    else:
        return
    if hit:
        pre_tool_decision(
            "ask",
            f"haetae: {os.path.basename(target) or target} looks like a secret file (.env, a private key or credentials). "
            "Reading it sends its values to the model and keeps them in the transcript. "
            "Allow only if you need the values themselves; for the names, read .env.example or ask the user.",
        )
    if flow:
        flow.note_read_tool(data)  # a secret file read here counts when data is sent later in the session


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
