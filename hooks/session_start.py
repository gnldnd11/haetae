"""SessionStart: tell Claude which haetae command fits a security request, and tell the user, unasked, when
dependency versions the project uses have known vulnerabilities.

Command descriptions are in the skill listing already, but a plain request such as "check this
repo for security issues" was usually handled by hand (ls, grep, reading files) or from memory.
A short routing note at the start of the session makes the commands the first choice. Under
300 tokens. Also sent after /clear and compaction, which drop it.

The dependency check (hooks/lib/depnotice.py) reads lockfiles and manifests, asks OSV.dev within about
5 seconds and caches the answer per project. The user gets a short systemMessage on a new session, or when
advisories new since the previous check have not been shown yet; Claude gets the list in additionalContext.
The whole check has DEPS_SECONDS: past that (a file system that hangs) the hook sends the routing note alone and
starts the background run, so the next session uses its record instead of reading the same files again.
`--refresh <root>` is the detached run that fills the cache after a check ran out of time.
"""
import json
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(1, os.path.join(os.path.dirname(HERE), "scripts"))

NOTE = """haetae (security plugin) is installed. For a security request, use its commands instead of checking files by hand or answering from memory:
- quick check of the repository, hard-coded secrets, risky patterns, GitHub Actions workflows: /haetae:scan
- deep review of changes, an endpoint, a branch or a pull request (authorization, IDOR, injection, SSRF): /haetae:review
- known CVEs or malicious packages in dependencies, or whether a package version is still safe to use (it looks versions up live; memory goes out of date): /haetae:deps
- Claude Code, MCP or CI agent settings: /haetae:audit-config
- security risks of an AI feature (LLM, RAG, chatbot, agents, MCP servers), also when it is only planned and has no code yet: /haetae:threat-model
- once findings exist: /haetae:fix to fix them, /haetae:report for a document, /haetae:export for a CSV or Excel sheet, /haetae:handoff for a work order another model can follow, /haetae:repro for curl scenarios, /haetae:verify to confirm a fix
Answer directly only a general security question that is not about this project, its packages or a feature planned for it."""
DEPS_SECONDS = 8.0  # walk 0.5 s, reading 1 s, OSV.dev 5 s; depnotice cuts the OSV.dev wait when less is left
HAND_OVER_SECONDS = 1.0  # starting the background run when the check went past DEPS_SECONDS


def project_root(data):
    return os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or os.getcwd()


def dependency_output(data, check=None, until=None, spawn=None):
    """(systemMessage or None, context or None, watchPaths, the Notice or None) from the dependency check."""
    import depnotice  # here, inside build's guard: a module that fails to load must not take the note with it
    import deptext
    root = project_root(data)
    check = check or depnotice.at_session_start
    notice = check(root, spawn=spawn or _spawn, until=until)
    if notice is None:
        return None, None, [], None
    # A new session always shows it; after /clear or compaction only advisories not shown before (new) do.
    shown = data.get("source") in (None, "", "startup") or notice.new > 0
    message = deptext.session_message(notice, deptext.language(root)) if shown else None
    return message, deptext.session_context(notice, shown and message is not None), notice.watch, notice


def _spawn(root):
    import depnotice
    return depnotice.spawn_refresh(root, os.path.abspath(__file__))


def build(data, check=None, spawn=None):
    """spawn(root): starts the background run; the check gets it too, for an OSV.dev wait that ran out."""
    out = {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": NOTE}}
    data, spawn, until = data if isinstance(data, dict) else {}, spawn or _spawn, time.monotonic() + DEPS_SECONDS
    try:
        import depnotice
        state, got = depnotice.within(DEPS_SECONDS, lambda: dependency_output(data, check, until, spawn))
        if state == "late":  # still reading: the background run finishes it, and a next session meanwhile skips it
            depnotice.within(HAND_OVER_SECONDS, lambda: depnotice.switched_on() and spawn(project_root(data)))
    except Exception:  # the routing note goes out whatever happens to the dependency check  # noqa: BLE001
        return out
    if state != "done":
        return out  # failed, or still running (leave() ends the process without waiting for it)
    message, context, watch, notice = got
    if context:
        out["hookSpecificOutput"]["additionalContext"] = NOTE + "\n\n" + context
    if watch:
        out["hookSpecificOutput"]["watchPaths"] = watch
    if message:
        out["systemMessage"] = message
    if notice is not None and notice.to_announce:  # only now is there an output that shows the [new] marks
        depnotice.within(max(until - time.monotonic(), 0.5), lambda: depnotice.announce(notice))
    return out


def main():
    if sys.argv[1:2] == ["--refresh"] and len(sys.argv) > 2:
        import depnotice
        depnotice.refresh(sys.argv[2])
        return
    try:
        from hookio import read_input
        data = read_input()
    except Exception:  # noqa: BLE001
        data = {}  # the note does not depend on the input
    out = build(data)
    try:
        import judge
        note = judge.setup_note()  # HAETAE_JUDGE is on but there is no claude to run it
    except Exception:  # noqa: BLE001
        note = None
    if note:
        out["systemMessage"] = (out["systemMessage"] + "\n" + note) if out.get("systemMessage") else note
    text = json.dumps(out)  # ASCII: a console code page cannot fail on Hangul in the notice
    sys.stdout.write(text + "\n")


def leave():
    """End now if a check thread is still waiting on the network: a lookup stuck in DNS would hold the exit."""
    try:
        sys.stdout.flush()
    except Exception:  # noqa: BLE001
        pass  # nothing more can be said through a closed stdout
    if threading.active_count() > 1:
        os._exit(0)


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        pass
    leave()
