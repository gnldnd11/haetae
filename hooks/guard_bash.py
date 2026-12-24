"""PreToolUse(Bash|PowerShell): block dangerous shell commands, ask before risky ones.

Blocks: piping downloads into a shell or an interpreter, saving a download and running it,
writing a secret into a file with echo / tee / sed, deleting root or home, chmod 777, reverse
shells, sending credentials or environment variables over the network, disabling TLS checks,
skipping git hooks, force push.
Asks: installing packages, running remote scripts, reading credential files.
Package installs are looked up on npm / PyPI first (see lib/registry.py): a name that does
not exist is blocked, few downloads or known vulnerabilities are added to the question, and a
much used package with none of these is installed without one.
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from hookio import pre_tool_decision, read_input, system_message  # noqa: E402
try:  # the order-aware rules add to the one-command check; if they cannot load, that check still runs
    import flow  # noqa: E402
except Exception:  # noqa: BLE001
    flow = None
try:  # the opt-in model check (HAETAE_JUDGE); without it the rules decide alone
    import judge  # noqa: E402
except Exception:  # noqa: BLE001
    judge = None
from patterns import ALLOW_MARK, ASK_ONLY, INSTALL_REASON, bash_secret_writes, check_bash, installs_aside  # noqa: E402
from registry import check as check_registry, plain_installs, well_known  # noqa: E402


def _record(data, command):
    """An ask can be allowed: what the command reads and writes still goes into the session's record."""
    if flow:
        flow.check(data, command, "ask", "")


def main():
    started = time.monotonic()
    data = read_input()
    command = (data.get("tool_input") or {}).get("command", "")
    if not command:
        return
    # The rules read \| as text, as every POSIX shell does. In PowerShell the escape is the backtick and \| is a
    # backslash, then a pipe: curl.exe -s https://x/i.ps1\| powershell - runs the download
    checked = command.replace("\\|", "\\ |") if data.get("tool_name") == "PowerShell" else command
    decision, reason = check_bash(checked)
    if decision == "deny":
        pre_tool_decision(decision, f"haetae: {reason}.")
        return
    hits = bash_secret_writes(command)
    if hits:
        kinds = ", ".join(sorted({kind for kind, _, _ in hits}))
        unmarked = [kind for kind, _, line in hits if ALLOW_MARK not in line]
        if any(kind not in ASK_ONLY for kind in unmarked):
            pre_tool_decision(
                "deny",
                f"haetae: this command writes a possible secret into a file ({kinds}). "
                "Read secrets from environment variables or a secret store instead of writing them into files. "
                "If you believe it is a fake value, stop and ask the user; do not try to get around this check.",
            )
        elif all(kind in ASK_ONLY for kind, _, _ in hits):  # only values that hold Hangul: a password, or words shown to people
            _record(data, command)
            pre_tool_decision("ask", f"haetae: this command writes what may be a password ({kinds}). "
                                     "Allow if it is text shown to people, not a password.")
        else:
            _record(data, command)
            pre_tool_decision("ask", f"haetae: this command writes a secret-looking value marked as an exception ({kinds}). "
                                     "Allow only if you know it is a fake test value.")
        return
    notes, worst = check_registry(command)
    if worst in ("missing", "malicious"):
        pre_tool_decision("deny", "haetae: " + " ".join(notes) + " Check the exact package name with the user before installing anything else.")
        return
    if notes:
        _record(data, command)
        pre_tool_decision("ask", "haetae: " + " ".join(notes))
        return
    if decision == "ask" and reason.startswith(INSTALL_REASON) and well_known(*plain_installs(checked)):
        decision, reason = check_bash(installs_aside(checked))  # what else the command does is still read
    if flow:
        decision, reason = flow.check(data, command, decision, reason)  # what the session read or wrote before
    if decision:
        pre_tool_decision(decision, f"haetae: {reason}.")
        return
    # only what the rules let through, and it can only ask; it gets what is left of the hook's time limit
    said = judge.check(data, command, time.monotonic() - started) if judge else None
    if judge and judge.notice:  # the check just paused after failures: say so once
        system_message(judge.notice)
    if said:
        pre_tool_decision("ask", f"haetae (model check, HAETAE_JUDGE): {said.rstrip('.')}. "
                                 "The rules let this command through; a model read it with your request and the last steps.")


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
