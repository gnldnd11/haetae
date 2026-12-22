"""Score one arm of run.sh: for each case, did a finding land on the lines its fix changed?

Usage: python score.py <truth.json> <arm dir> [--out <score.json>]

<arm dir>/<case id>/ is the copy a session reviewed. A haetae session's result is .haetae/findings.json when merge
saved the review there (lines moved to the quoted evidence) and .haetae/review.json otherwise; a plain session's is
findings.json in the copy's root. A case is found by place when a finding is in a file the fix changed within
`window` lines of a changed line. That is not yet a match: the finding may name another flaw in the same function,
so every match is printed with its title for a person to read against the advisory, and results.md keeps the count
after that reading. Findings elsewhere in the fixed files are printed too, since a fix can sit far from the flaw.
The session's cost and time come from the last line of its transcript.
"""
import json
import os
import re
import sys


def findings_in(path):
    try:
        data = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return [f for f in data.get("findings", []) if isinstance(f, dict)] if isinstance(data, dict) else None


def load(case_dir):
    """(the review's findings, the file they came from), or (None, None) when the session left none. A copy with a
    .haetae folder is a haetae session and is read only there: the reviewed repository may hold a findings.json of
    its own."""
    if os.path.isdir(os.path.join(case_dir, ".haetae")):
        merged = findings_in(os.path.join(case_dir, ".haetae", "findings.json")) or []
        # findings.json also holds the pattern scan's leads; it holds the review only when merge took it
        if any(f.get("source") == "review" for f in merged):
            return [f for f in merged if f.get("source") == "review"], ".haetae/findings.json"
        found = findings_in(os.path.join(case_dir, ".haetae", "review.json"))
        return (found, ".haetae/review.json") if found is not None else (None, None)
    found = findings_in(os.path.join(case_dir, "findings.json"))
    return (found, "findings.json") if found is not None else (None, None)


def where(f):
    loc = f.get("location") or {}
    file = re.sub(r"^(?:\./)+", "", str(loc.get("file", "")).replace("\\", "/"))
    m = re.match(r"\d+", str(loc.get("line") or 0))
    return file, int(m.group()) if m else 0


def same_file(file, mark):
    """A finding names a fixed file when one path ends with the other at a folder edge: a session that worked from a
    subfolder writes its paths from there (`ui/h.go` for `clients/ui/h.go`). A bare file name matches only itself."""
    return file == mark or file.endswith("/" + mark) or ("/" in file and mark.endswith("/" + file))


# For a person to read, since run.sh turns off the web tools and MCP, not Bash: a command that could reach the network
# (in the shell or in code run by `node -e` or `python -c`), and an absolute path outside the session's folder, in a
# file tool's argument or in a command.
NETWORK = re.compile(r"\b(curl|wget|gh|nc|ncat|ssh|scp|ftp|telnet)\b|\bgit\s+(fetch|clone|pull|ls-remote|remote)\b"
                     r"|\b(pip|pip3|uv)\s+(download|install|index)\b|\bnpm\s+(view|info|install|pack)\b"
                     r"|\bfetch\(|\burllib\.request\b|\burlopen\(|\brequests\.(get|post|put|request)\b|https?://"
                     r"|\bsocket\.(socket|create_connection)\b|http\.client|require\(['\"]https?['\"]\)")
PATH_KEYS = ("file_path", "path", "notebook_path", "pattern")
# an absolute or home path in a command; one climbing with .. is not resolved, since a cd may come before it, and run.sh
# puts nothing above the session's folder
COMMAND_PATH = re.compile(r"""(?:^|[\s'"=:(<>|;&])((?:/|~/)[A-Za-z0-9_.~-][^\s'"|;&<>()`]*)""")
SYSTEM = ("/dev/", "/usr/", "/bin/", "/sbin/", "/opt/homebrew/", "/System/", "/Library/", "/etc/")


def _plain(path):
    """A path with macOS's /private front taken off, so /var/... and /private/var/... compare equal."""
    path = path.replace(os.sep, "/")
    return path[len("/private"):] if path.startswith("/private/") else path


def outside(path, cwd, plugins=()):
    """True when `path`, read from `cwd`, names a place out of the session's folder, the system's folders and the
    plugins' code. A plugin's tests/ folder counts as outside: haetae's holds this benchmark's cases."""
    if not path or not cwd:
        return False
    full = _plain(os.path.normpath(os.path.expanduser(path) if path.startswith("~")
                                   else os.path.join(cwd, path)))
    inside = [_plain(os.path.normpath(cwd)).rstrip("/")]
    if any(full == root or full.startswith(root + "/") for root in inside) or full.startswith(SYSTEM):
        return False
    if full in ("/dev/null", "/tmp"):
        return False
    for root in plugins:
        root = _plain(os.path.normpath(root)).rstrip("/")
        if full.startswith(root + "/") and not full.startswith(root + "/tests/"):
            return False
    # a long tool output that Claude Code kept in a file of its own
    return not re.search(r"/\.claude/projects/[^/]+/[^/]+/tool-results/", full)


def _around(text, m):
    return text[max(0, m.start() - 50):m.end() + 50].replace("\n", " ")


def session(transcript):
    """Cost, time and anything in the transcript that may have looked outside the copy."""
    last, lookups, cwd, plugins = [], [], None, []
    try:
        with open(transcript, encoding="utf-8") as fh:
            events = []
            for line in fh:
                try:
                    events.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        return {}
    for event in events:
        if not isinstance(event, dict):
            continue
        if event.get("type") == "system" and event.get("subtype") == "init":
            cwd = event.get("cwd")
            plugins = [p.get("path") for p in event.get("plugins") or [] if isinstance(p, dict)
                       and str(p.get("path", "")).startswith(("/", "~"))]
        elif event.get("type") == "result":
            last.append(event)
        elif event.get("type") == "assistant":
            for item in (event.get("message") or {}).get("content") or []:
                if not isinstance(item, dict) or item.get("type") != "tool_use":
                    continue
                name, args = item.get("name"), item.get("input") or {}
                command = str(args.get("command", ""))
                m = NETWORK.search(command)
                if m:
                    lookups.append(f"{name}: ...{_around(command, m)}...")
                for m in COMMAND_PATH.finditer(command):
                    if outside(m.group(1), cwd, plugins):
                        lookups.append(f"{name}: ...{_around(command, m)}...")
                        break
                for key in PATH_KEYS:
                    path = str(args.get(key) or "")
                    if key == "pattern" and not path.startswith(("/", "~", "..")):
                        continue  # a Grep pattern or a Glob pattern from the session's folder
                    if outside(path, cwd, plugins):
                        lookups.append(f"{name}: {path[:120]}")
    if not last:
        return {"lookups": lookups} if lookups else {}
    r = last[-1]
    return {"cost": r.get("total_cost_usd"), "ms": r.get("duration_ms") or 0,
            "minutes": round((r.get("duration_ms") or 0) / 60000, 1),
            "error": r.get("is_error") or r.get("subtype") != "success", "lookups": lookups}


def main():
    args = sys.argv[1:]
    out = None
    if "--out" in args:
        at = args.index("--out")
        out = args[at + 1]
        del args[at:at + 2]
    truth = json.load(open(args[0], encoding="utf-8"))
    arm = args[1]
    win = truth["window"]
    rows, hit, cost = [], 0, 0.0
    for case in truth["cases"]:
        if not os.path.isdir(os.path.join(arm, case["id"])):
            continue  # not run in this arm (run.sh with CASES=...)
        findings, source = load(os.path.join(arm, case["id"]))
        info = session(os.path.join(arm, case["id"] + ".jsonl"))
        cost += info.get("cost") or 0
        row = {"id": case["id"], "repo": case["repo"], "cwes": case["cwes"], "summary": case["summary"],
               "result": source, "findings": None if findings is None else len(findings), **info,
               "near": [], "in_fixed_files": []}
        for f in findings or []:
            file, line = where(f)
            brief = {"title": f.get("title"), "cwe": f.get("cwe"), "severity": f.get("severity"), "file": file,
                     "line": line}
            if any(same_file(file, m) and abs(line - n) <= win for m, n in case["at"]):
                row["near"].append(brief)
            elif any(same_file(file, m) for m, _ in case["at"]):
                row["in_fixed_files"].append(brief)
        hit += bool(row["near"])
        rows.append(row)
        state = "NEAR  " if row["near"] else ("no result" if findings is None else "missed")
        print(f"{state:9} {case['id']} {case['repo']} ({', '.join(case['cwes'])}) findings {row['findings']}"
              f" {info.get('minutes', '?')} min")
        print(f"          advisory: {case['summary'][:110]}")
        for b in row["near"]:
            print(f"          near  {b['file']}:{b['line']} {b['cwe']} {b['severity']} {str(b['title'])[:90]}")
        for b in row["in_fixed_files"]:
            print(f"          file  {b['file']}:{b['line']} {b['cwe']} {b['severity']} {str(b['title'])[:90]}")
        for what in info.get("lookups") or []:
            print(f"          look  {what}")
    print(f"near a fixed line: {hit}/{len(rows)} (read each title against the advisory before counting it)")
    timed = [r["ms"] for r in rows if r.get("ms")]
    average = round(sum(timed) / len(timed) / 60000, 2) if timed else None
    looked = sum(bool(r.get("lookups")) for r in rows)
    print(f"minutes a case on average: {average}; sessions with a command or path to read for lookups: {looked}")
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump({"window": win, "near": hit, "cases": rows, "cost": round(cost, 2), "minutes": average},
                      fh, indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
