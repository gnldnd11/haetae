"""Fetch each case of cases.json as it was before its fix, mark the lines the fix changed, and pick the scope.

Usage: python prep.py <cases.json> <out dir>      (needs git and network)

For each case <out>/src/<id> is a git checkout of the fix and its parent, and <out>/clean/<id> the parent's files
with no git history, so no session can read the fix in a log. truth.json holds, per case, the scope to review and
the marked lines: every line of the parent that the fix removed or changed in the case's source files, and for a
fix that only added lines, the lines on either side of where they went in. A finding in one of those files within
`window` lines of a mark is a match by place; score.py prints the titles so each match can be read by hand.

The scope is what a person would name: the folder that holds the fixed files, widened to its parent folders while
what haetae reads in it (`haetae plan`'s files) is under MIN_BYTES, and not past MAX_BYTES (three batches). When the
folder that holds every fixed file is already over MAX_BYTES, the scope is the fixed files' own folders, and when
those are too, the fixed files alone (a review of named files, as of a pull request).
"""
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "scripts"))
import haetae  # noqa: E402  the plan's own file list, so the scope's size is what the review reads

MIN_BYTES = 100_000
MAX_BYTES = 450_000
WINDOW = 10
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@", re.M)


def git(cwd, *args, text=True):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, check=True,
                          capture_output=True, text=text).stdout


def fetch(case, src):
    if not os.path.isdir(os.path.join(src, ".git")):
        os.makedirs(src, exist_ok=True)
        git(src, "init", "-q")
    if subprocess.run(["git", "cat-file", "-e", case["parent"] + "^{commit}"], cwd=src,
                      capture_output=True).returncode:
        git(src, "fetch", "-q", "--depth", "2", f"https://github.com/{case['repo']}.git", case["fix"])


def marked_lines(path, diff):
    """[[path, line]] on the old side of a `git diff -U0` of one file: the lines a hunk removed or changed, and for
    a hunk that only added lines (`-12,0`), the line it went in after and the one after that."""
    at = []
    for m in HUNK.finditer(diff):
        start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
        lines = range(start, start + count) if count else (start, start + 1)
        at += [[path, n] for n in lines if n > 0]
    return at


def marks(src, case):
    """[[file, line]] on the parent's side of the fix."""
    at = []
    for path in case["files"]:
        for mark in marked_lines(path, git(src, "diff", "-U0", "--no-color", "--no-ext-diff", case["parent"],
                                           case["fix"], "--", path)):
            if mark not in at:  # hunks next to each other can name the same line
                at.append(mark)
    return at


def unpack(src, case, clean):
    shutil.rmtree(clean, ignore_errors=True)
    os.makedirs(clean)
    archive = subprocess.Popen(["git", "archive", "--format=tar", case["parent"]], cwd=src, stdout=subprocess.PIPE)
    subprocess.run(["tar", "-xf", "-", "-C", clean], stdin=archive.stdout, check=True)
    archive.stdout.close()
    if archive.wait():
        raise SystemExit(f"git archive failed for {case['id']}")


def reviewed(clean, scope):
    """{path from the copy: bytes} of what haetae reads in `scope`."""
    here = os.getcwd()
    os.chdir(clean)
    try:
        return {os.path.normpath(path).replace(os.sep, "/"): size for path, size in haetae.review_files(scope)}
    finally:
        os.chdir(here)


def pick_scope(clean, files):
    """(scope, bytes): the first of these that holds every fixed file in what haetae reads and is under MAX_BYTES,
    or the fixed files alone. A folder leaves out a file over haetae's TOO_LARGE, so a big fixed file moves the
    scope on to the next step rather than out of the review."""
    def fits(scope):
        got = reviewed(clean, scope)
        return all(os.path.normpath(f).replace(os.sep, "/") in got for f in files) and sum(got.values()) <= MAX_BYTES

    def size(scope):
        return sum(reviewed(clean, scope).values())

    dirs = [os.path.dirname(f) for f in files]
    # always with /: the scope goes into truth.json and the session's prompt (commonpath gives \ on Windows)
    scope = ((os.path.commonpath(dirs) if all(dirs) else "") or ".").replace(os.sep, "/")
    if fits([scope]):
        while scope != "." and size([scope]) < MIN_BYTES:
            wider = os.path.dirname(scope) or "."
            if not fits([wider]):
                break
            scope = wider
        return [scope], size([scope])
    own = sorted({os.path.dirname(f) or "." for f in files})
    if fits(own):
        return own, size(own)
    return list(files), size(list(files))


def main():
    cases_path, out = sys.argv[1], os.path.abspath(sys.argv[2])
    cases = json.load(open(cases_path, encoding="utf-8"))["cases"]
    truth = {"window": WINDOW, "cases": []}
    for case in cases:
        src, clean = os.path.join(out, "src", case["id"]), os.path.join(out, "clean", case["id"])
        fetch(case, src)
        at = marks(src, case)
        unpack(src, case, clean)
        scope, size = pick_scope(clean, case["files"])
        truth["cases"].append({"id": case["id"], "repo": case["repo"], "cwes": case["cwes"], "summary": case["summary"],
                               "scope": scope, "bytes": size, "at": at})
        print(f"{case['id']} {case['repo']}: scope {' '.join(scope)} ({size // 1000} KB), {len(at)} marked lines")
    with open(os.path.join(out, "truth.json"), "w", encoding="utf-8") as fh:
        json.dump(truth, fh, indent=1)


if __name__ == "__main__":
    main()
