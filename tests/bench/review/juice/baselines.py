"""Helpers for baselines.sh: turn other reviewers' output into the findings score.py reads.

  python baselines.py semgrep <semgrep.json> <clean dir>          findings JSON on stdout
  python baselines.py chunks <clean dir> <max diff chars> <out prefix> <scope>...
                                                                   writes <out prefix>-N.list, one path a line
  python baselines.py secreview <stream-json transcript> <repo>    findings JSON on stdout

/security-review answers in Markdown, one heading a vulnerability: `# Vuln 1: XSS: `foo.py:42``.
The first `file:line` in a heading, or in the lines under it, is where the finding is; a finding with no
`file:line` is kept under "unlocated" and not scored.
It reads the diff it was given, and some of its line numbers count lines of the whole diff: a number past the end of
the file is turned back into a line of the file when the diff puts it inside that file's text.
It reads the diff only when the diff fits in its prompt. Past the Bash output limit, the diff is saved to a file and
the prompt holds a 2 KB preview. secreview exits 3 when the session's own transcript shows that, and 4 when the
session gave no answer, so a part that did not run is not counted as a part that found nothing.
"""
import glob
import json
import os
import re
import subprocess
import sys


def semgrep(path, clean):
    root = os.path.realpath(clean).rstrip("/") + "/"
    out = []
    for r in json.load(open(path, encoding="utf-8"))["results"]:
        cwe = (r["extra"].get("metadata") or {}).get("cwe")
        out.append({"title": r["check_id"].split(".")[-1], "cwe": cwe[0] if isinstance(cwe, list) and cwe else cwe,
                    "severity": r["extra"].get("severity"),
                    "location": {"file": os.path.realpath(r["path"]).replace(root, "", 1), "line": r["start"]["line"]}})
    return out


def diff_chars(path):
    """About as many characters as the file takes in `git diff` of a new file: a + a line and a header."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return len(raw.decode("utf-8", errors="replace")) + raw.count(b"\n") + 1 + 200


def chunks(clean, limit, prefix, scopes):
    files = []
    for scope in scopes:
        top = os.path.join(clean, scope)
        if os.path.isfile(top):
            files.append(scope)
            continue
        for root, dirs, names in os.walk(top):
            dirs.sort()
            for name in sorted(names):
                files.append(os.path.relpath(os.path.join(root, name), clean))
    groups, size = [[]], 0
    for rel in files:
        n = diff_chars(os.path.join(clean, rel))
        if groups[-1] and size + n > limit:
            groups.append([])
            size = 0
        groups[-1].append(rel)
        size += n
    for i, group in enumerate(groups, 1):
        with open(f"{prefix}-{i}.list", "w", encoding="utf-8") as f:
            f.write("".join(rel + "\n" for rel in group))
    print(len(groups))


HEADING = re.compile(r"^#{1,6}\s*Vuln(?:erability)?\s*\d+\b(.*)$", re.I)
PLACE = re.compile(r"`([^`\s:]+\.[A-Za-z0-9]+):~?(\d+)(?:[-,]\d+)*`")  # :~24 is its "about line 24"
GIT_DIFF = ["-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false", "diff", "--no-color", "--no-ext-diff"]


def diff_starts(repo):
    """{file: the diff line number of its first line of text} for git diff origin/HEAD..., as /security-review saw it."""
    out = subprocess.run(["git", "-C", repo] + GIT_DIFF + ["origin/HEAD..."], capture_output=True, text=True,
                         encoding="utf-8", errors="replace").stdout.splitlines()
    start, cur = {}, None
    for i, line in enumerate(out, 1):
        if line.startswith("+++ b/"):
            cur = line[6:].rstrip("\t")
        elif line.startswith("@@") and cur and cur not in start:
            start[cur] = i + 1
    return start


def file_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def session_saw_diff(events):
    """False when the session's own transcript shows the diff was saved to a file, None when it cannot be found."""
    sid = next((e.get("session_id") for e in events if e.get("type") == "system" and e.get("session_id")), None)
    if not sid:
        return None
    config = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    paths = glob.glob(os.path.join(config, "projects", "*", sid + ".jsonl"))
    if not paths:
        return None
    with open(paths[0], encoding="utf-8", errors="replace") as fh:
        return "Output too large" not in fh.read()


def clean_title(text):
    return re.sub(r"(?:\s*[,:]\s*)+$", "", PLACE.sub("", text)).strip(" :-`") or text.strip()


def secreview(path, repo):
    events = []
    for line in open(path, encoding="utf-8"):
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    text = next((e["result"] for e in reversed(events) if e.get("type") == "result" and isinstance(e.get("result"), str)), None)
    out, current = [], None
    for line in (text or "").splitlines():
        head = HEADING.match(line.strip())
        if head:
            current = {"title": clean_title(head.group(1)), "cwe": None, "severity": None, "location": None}
            out.append(current)
            line = head.group(1)
        if current and current["location"] is None:
            place = PLACE.search(line)
            if place:
                current["location"] = {"file": re.sub(r"^(?:\./)+", "", place.group(1)), "line": int(place.group(2))}
        if current:
            sev = re.search(r"\bSeverity\b\W*(High|Medium|Low)", line, re.I)
            if sev and not current["severity"]:
                current["severity"] = sev.group(1).lower()
    located = [f for f in out if f["location"]]
    start = diff_starts(repo)
    for f in located:
        loc = f["location"]
        size, first = file_lines(os.path.join(repo, loc["file"])), start.get(loc["file"])
        if first and loc["line"] > size and 1 <= loc["line"] - first + 1 <= size:
            loc["line"] = loc["line"] - first + 1
            f["line_was_in_diff"] = True
    status = 4 if text is None else 3 if session_saw_diff(events) is False else 0
    return {"findings": located, "unlocated": [f["title"] for f in out if not f["location"]]}, status


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "semgrep":
        json.dump({"findings": semgrep(sys.argv[2], sys.argv[3])}, sys.stdout, ensure_ascii=False)
    elif cmd == "chunks":
        chunks(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5:])
    elif cmd == "secreview":
        result, status = secreview(sys.argv[2], sys.argv[3])
        json.dump(result, sys.stdout, ensure_ascii=False)
        sys.exit(status)
