"""PreToolUse(Bash|PowerShell): block dangerous shell commands, ask before risky ones.

Blocks: piping downloads into a shell or an interpreter, saving a download and running it,
writing a secret into a file with echo / tee / sed, deleting root or home, chmod 777, reverse
shells, sending credentials or environment variables over the network, disabling TLS checks,
skipping git hooks, force push.
Asks: installing packages, running remote scripts, reading credential files.
Package installs are looked up on npm / PyPI first (see lib/registry.py): a name that does
not exist is blocked, and few downloads or known vulnerabilities are added to the question.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import pre_tool_decision, read_input  # noqa: E402
from patterns import ALLOW_MARK, bash_secret_writes, check_bash  # noqa: E402
from registry import check as check_registry  # noqa: E402


def main():
    data = read_input()
    command = (data.get("tool_input") or {}).get("command", "")
    if not command:
        return
    decision, reason = check_bash(command)
    if decision == "deny":
        pre_tool_decision(decision, f"haetae: {reason}.")
        return
    hits = bash_secret_writes(command)
    if hits:
        kinds = ", ".join(sorted({kind for kind, _, _ in hits}))
        if any(ALLOW_MARK not in line for _, _, line in hits):
            pre_tool_decision(
                "deny",
                f"haetae: this command writes a possible secret into a file ({kinds}). "
                "Read secrets from environment variables or a secret store instead of writing them into files. "
                "If you believe it is a fake value, stop and ask the user; do not try to get around this check.",
            )
        else:
            pre_tool_decision("ask", f"haetae: this command writes a secret-looking value marked as an exception ({kinds}). "
                                     "Allow only if you know it is a fake test value.")
        return
    notes, worst = check_registry(command)
    if worst in ("missing", "malicious"):
        pre_tool_decision("deny", "haetae: " + " ".join(notes) + " Check the exact package name with the user before installing anything else.")
        return
    if notes:
        pre_tool_decision("ask", "haetae: " + " ".join(notes))
        return
    if decision:
        pre_tool_decision(decision, f"haetae: {reason}.")


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
