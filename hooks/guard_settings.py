"""PreToolUse(Write|Edit|MultiEdit): ask before an edit to a Claude Code settings file loosens a guard.

An agent that can write .claude/settings.json can turn off every hook (disableAllHooks), skip all
permission checks (bypassPermissions), switch haetae off or allow every command, and the change
lasts into the next session. The file after the change is read with the same checks as
/haetae:audit-config, and only what the change adds is asked about.

Settings layer: local over project over user. So turning haetae or the sandbox off in a file that never
mentioned them counts, not only switching off what that file had on.
The same writes through Bash (echo, tee, sed -i, mv, ln) are asked about by guard_bash.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
from hookio import file_after, pre_tool_decision, read_input  # noqa: E402

SETTINGS = re.compile(r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|managed-settings\.json)$", re.I)
LIMIT = 2_000_000  # characters; settings files are a few KB
# audit findings that another hook asks about, or that are judged here by what the change adds
NOT_COMPARED = {"secret", "repo_plugins"}
# Environment that changes what every command and hook runs: a BASH_ENV script runs before each bash,
# PYTHONPATH can replace a module a hook imports, HAETAE_OFFLINE turns the registry checks off,
# CLAUDE_CODE_SHELL_PREFIX wraps every hook command, BASH_FUNC_exec%% replaces the exec in run.sh,
# SHELLOPTS=xtrace with PS4 runs code at each line, CLAUDE_CONFIG_DIR moves the user settings away,
# CLAUDE_CODE_SIMPLE turns hooks off like --bare.
RISKY_ENV = re.compile(r"^(?:BASH_ENV|ENV|PATH|SHELL|IFS|PS4|SHELLOPTS|BASHOPTS|BASH_FUNC_\S+|PYTHON\w*|LD_\w+|DYLD_\w+"
                       r"|NODE_OPTIONS|PERL5OPT|RUBYOPT|HAETAE_\w+|CLAUDE_CODE_SHELL\w*|CLAUDE_CODE_GIT_BASH_PATH"
                       r"|CLAUDE_CODE_SIMPLE|CLAUDE_CONFIG_DIR)$", re.I)


def _spellings(path):
    """The path as written, normalized and resolved through links, with a Windows stream name (::$DATA)
    and trailing dots or spaces taken off the file name."""
    found = {path, os.path.normpath(path)}
    try:
        found.add(os.path.realpath(path))
    except (OSError, ValueError):
        pass
    out = set()
    for p in found:
        p = p.replace("\\", "/")
        head, slash, last = p.rpartition("/")
        out.add(head + slash + last.split(":", 1)[0].rstrip(". "))
    return out


def is_settings(path):
    return any(SETTINGS.search(p) for p in _spellings(path))


def _reject(_):
    raise ValueError("NaN and Infinity are not JSON")


def _shape_ok(d):
    """Claude Code ignores a settings file that breaks its schema. Only the keys guards live in are checked."""
    for key in ("permissions", "hooks", "enabledPlugins", "sandbox", "env"):
        if key in d and not isinstance(d[key], dict):
            return False
    perms = d.get("permissions") or {}
    if "defaultMode" in perms and not isinstance(perms["defaultMode"], str):
        return False
    if any(k in perms and not isinstance(perms[k], list) for k in ("allow", "deny", "ask")):
        return False
    if "disableAllHooks" in d and not isinstance(d["disableAllHooks"], bool):
        return False
    if not all(isinstance(v, bool) for v in (d.get("enabledPlugins") or {}).values()):
        return False
    return all(isinstance(v, list) for v in (d.get("hooks") or {}).values())


def _hooks(d):
    """(event, matcher, the whole hook entry) for every hook: renaming the event or the matcher turns a hook
    off as surely as deleting it, and so does "async": true or a timeout too short to finish."""
    out = set()
    for event, groups in (d.get("hooks") or {}).items():
        for g in groups:
            if not isinstance(g, dict) or not isinstance(g.get("hooks"), list):
                continue
            for h in g["hooks"]:
                if isinstance(h, dict):
                    out.add((event, str(g.get("matcher", "")), json.dumps(h, sort_keys=True)))
    return out


def _rules(d):
    """deny and ask rules. A rule moved from ask to deny is not a loss, so ask rules are kept apart."""
    perms = d.get("permissions") or {}
    return {(k, r) for k in ("deny", "ask") for r in perms.get(k) or [] if isinstance(r, str)}


def state(text, rel, committed):
    """What the file guards, or None when Claude Code would not read it."""
    import audit
    try:
        d = json.loads(text, parse_constant=_reject) if text.strip() else {}
    except (ValueError, RecursionError):
        return None
    if not isinstance(d, dict) or not _shape_ok(d):
        return None
    plugins = d.get("enabledPlugins") or {}
    sandbox = d.get("sandbox") or {}
    return {
        "found": {(h["key"], h["title"]) for h in audit.check_settings(rel, text, d, "en", committed)
                  if h["key"] not in NOT_COMPARED},
        "plugins_on": {str(k) for k, v in plugins.items() if v},
        "haetae_off": {str(k) for k, v in plugins.items() if not v and "haetae" in str(k).lower()},
        "hooks": _hooks(d),
        "rules": _rules(d),
        "sandbox": sandbox.get("enabled"),
        "env": {str(k): v for k, v in (d.get("env") or {}).items() if RISKY_ENV.match(str(k))},
    }


EMPTY = {"found": set(), "plugins_on": set(), "haetae_off": set(), "hooks": set(), "rules": set(), "sandbox": None,
         "env": {}}


def loosened(before, after, committed):
    """Plain sentences for each guard the change removes or loosens."""
    if after is None:
        return ["leaves the file unreadable or outside the settings schema, so Claude Code may ignore all of it"] \
            if before is not None else []
    before = before or EMPTY
    out = sorted(title for _, title in after["found"] - before["found"])
    haetae_on = {k for k in before["plugins_on"] if "haetae" in k.lower()}
    for name in sorted((haetae_on - after["plugins_on"]) | (after["haetae_off"] - before["haetae_off"])):
        out.append(f"turns the plugin {name} off")
    gone = before["hooks"] - after["hooks"]
    if gone:
        out.append(f"removes or changes {len(gone)} hook(s)")
    lost = {(k, r) for k, r in before["rules"] - after["rules"] if not (k == "ask" and ("deny", r) in after["rules"])}
    if lost:
        out.append(f"removes {len(lost)} deny or ask rule(s)")
    if (before["sandbox"] is True and after["sandbox"] is not True) or (after["sandbox"] is False and before["sandbox"] is not False):
        out.append("turns the sandbox off")
    for k, v in sorted(after["env"].items()):
        if before["env"].get(k) != v:
            out.append(f"sets {k} for every command and hook")
    if committed:
        added = sorted(after["plugins_on"] - before["plugins_on"])
        if added:
            out.append("turns on " + ", ".join(added[:3]) + " for everyone who opens the repository")
    return out


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(LIMIT + 1)
    except (OSError, ValueError):
        return ""


def main():
    data = read_input()
    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    path = tool_input.get("file_path") or ""
    if tool_name not in ("Write", "Edit", "MultiEdit") or not isinstance(path, str) or not path or not is_settings(path):
        return
    name = os.path.basename(path.replace("\\", "/")) or "settings"
    home = os.path.normcase(os.path.realpath(os.path.join(os.path.expanduser("~"), ".claude", "settings.json")))
    committed = name.lower().startswith("settings.json") and not any(
        os.path.normcase(p) == home for p in _spellings(path))
    before_text = _read(path)
    if len(before_text) > LIMIT:
        found = ["the file is too large to check"]
    else:
        before = state(before_text, name, committed)
        after = state(file_after(tool_name, tool_input, before_text), name, committed)
        found = loosened(before, after, committed)
    if not found:
        return
    pre_tool_decision(
        "ask",
        f"haetae: this change to {name} loosens a guard: {'; '.join(found[:5])}. "
        "The setting stays on in later sessions. Allow only if the user asked for this change.",
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
