"""PreToolUse hook for run_triggers.sh: let the model look around, stop the session at its first real action.

Reading tools and read-only shell commands pass. Any other tool (Skill, Bash, Edit, Agent, ...) is denied and the session ends there,
so a command picked from a plain request is recorded in the transcript but never runs.
"""
import json
import re
import sys

LOOK = {"Read", "Glob", "Grep", "LS", "ToolSearch"}
# Shell commands that only look around, alone or chained. Writing, substitution and other commands are actions.
LOOK_BASH = re.compile(r"^\s*(?:cd|ls|cat|head|tail|find|pwd|wc|file|stat|tree|grep|rg|echo|which|sort|uniq|"
                       r"pip3? (?:list|show|freeze)|npm ls|python3? --version|node --version|"
                       r"git (?:status|log|diff|show|branch|rev-parse|ls-files))\b[^`<>]*$")


def looks(data):
    tool = data.get("tool_name", "")
    if tool in LOOK:
        return True
    if tool != "Bash":
        return False
    command = str((data.get("tool_input") or {}).get("command", ""))
    # Merging or dropping a stream writes no file: 2>&1, 2>/dev/null, &>/dev/null
    command = re.sub(r"(?:\d|&)?>&\d|(?:\d|&)?>\s*/dev/null", "", command)
    if "$(" in command or "`" in command or ">" in command:
        return False
    parts = [p for p in re.split(r"&&|\|\||;|\||\n", command) if p.strip()]
    return bool(parts) and all(LOOK_BASH.match(p) for p in parts)


def main():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        data = {}
    if not looks(data):
        print(json.dumps({
            "continue": False,
            "stopReason": "trigger test: first action recorded",
            "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "trigger test"},
        }))


if __name__ == "__main__":
    main()
