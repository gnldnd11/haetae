"""FileChanged: when a lockfile or manifest changes, report package versions in it with known vulnerabilities
that were not reported before.

Watched files: the names in the FileChanged matcher in the working directory, and the lockfiles and manifests
under the project that session_start.py returns as watchPaths. Claude Code shows this hook's systemMessage as a
short terminal notice and reads nothing else from it (no additionalContext), so only the user learns of it here;
Claude sees the list at the next session start. Same rules as the session check: only package names and
versions leave the machine, and HAETAE_OFFLINE=1, HAETAE_DEPS_NOTICE=0 or a private registry turn it off.
"""
import json
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(1, os.path.join(os.path.dirname(HERE), "scripts"))


def build(data, check=None):
    """The hook output for one FileChanged event, or None to say nothing."""
    import depnotice  # loaded here, inside main's guard, so a failed import prints no traceback
    import deptext
    check = check or depnotice.on_file_change
    path = data.get("file_path")
    if data.get("event") == "unlink" or not isinstance(path, str) or not path:
        return None
    root = os.environ.get("CLAUDE_PROJECT_DIR") or data.get("cwd") or os.path.dirname(path)
    items = check(root, path)
    if not items:
        return None
    rel = os.path.relpath(path, root).replace("\\", "/") if depnotice.inside(path, root) else os.path.basename(path)
    return {"systemMessage": deptext.file_message(rel, items, deptext.language(root))}


def main():
    from hookio import read_input
    data = read_input()
    out = build(data) if isinstance(data, dict) else None
    if out:
        sys.stdout.write(json.dumps(out) + "\n")  # ASCII: a console code page cannot fail on Hangul in the notice


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a broken input must never block work or print a traceback  # noqa: BLE001
        pass
    try:
        sys.stdout.flush()
    except Exception:  # noqa: BLE001
        pass  # nothing more can be said through a closed stdout
    if threading.active_count() > 1:  # a lookup stuck in DNS would hold the exit
        os._exit(0)
