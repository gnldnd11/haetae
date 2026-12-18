"""PreToolUse(Bash|PowerShell): block dangerous shell commands, ask before risky ones.

Blocks: piping downloads into a shell, deleting root or home, chmod 777, reverse shells,
sending credentials or environment variables over the network, disabling TLS checks,
skipping git hooks, force push.
Asks: installing packages, running remote scripts, reading credential files.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import pre_tool_decision, read_input  # noqa: E402
from patterns import check_bash  # noqa: E402


def main():
    data = read_input()
    command = (data.get("tool_input") or {}).get("command", "")
    if not command:
        return
    decision, reason = check_bash(command)
    if decision:
        pre_tool_decision(decision, f"ai-secure-dev: {reason}.")


if __name__ == "__main__":
    main()
