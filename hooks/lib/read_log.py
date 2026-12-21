"""Record what a /haetae:review of a path reads, so `haetae merge` can check the review's own count.

A reviewer writes how many files it read, and runs have shown that count to be wrong both ways: a reviewer
that printed thirty files with a `sed` loop cut at line 120, or read a 569-line file to line 40, still wrote
that it read them all (Juice Shop, 0.7.14). While `.haetae/plan.json` lists the files of a review, each Read
of one of them adds a line to `.haetae/reads.jsonl` with the lines Read returned. Subagents' Reads come
through the same hook. Nothing is printed, and nothing here may stop the tool call.

The log is made, empty, on the first tool call after `haetae plan` (the plan call's own), so merge can tell
a review that read nothing with Read (an empty log) from one that ran with hooks off (no log).
"""
import json
import os

PLAN = os.path.join(".haetae", "plan.json")
LOG = os.path.join(".haetae", "reads.jsonl")
MAX_LOG = 5_000_000  # a stale plan must not let the log grow without end
MAX_PLAN = 5_000_000  # a plan of the largest scope `haetae plan` takes is far smaller; past this, record nothing
# A repository under review can commit .haetae/reads.jsonl as a link to a file of the user's (~/.zshrc), and the
# file names it puts in its plan would then be appended there and run by the next shell. haetae never makes a link
# in .haetae, so the log is opened without following one, and a .haetae that is a link is not written to.
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _rel(path, cwd):
    """The path as `haetae plan` writes it: from the folder the review runs in, with forward slashes. The
    folders' links are resolved (/tmp is /private/tmp on macOS), never the file's own."""
    full = os.path.abspath(path)
    real = os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full))
    for a, b in ((full, os.path.abspath(cwd)), (real, os.path.realpath(cwd))):
        try:
            rel = os.path.relpath(a, b)
        except ValueError:  # another drive on Windows
            continue
        if rel != ".." and not rel.startswith(".." + os.sep):
            return rel.replace(os.sep, "/")
    return None


def _plan_files(plan_path):
    if os.path.getsize(plan_path) > MAX_PLAN:
        return set()
    with open(plan_path, encoding="utf-8") as fh:
        plan = json.load(fh)
    files = set(plan.get("left_out") or [])
    for batch in plan.get("batches") or []:
        files.update(batch.get("files") or [])
    return files


def _lines(got, path):
    """(first line, lines returned, lines in the file) from a text Read, or None. Read counts the empty line
    after a last newline as a line of its own, so a 2000-line file is 2001 and a Read of its 2000 lines
    looks short; that line is taken off here."""
    start, lines, total = got.get("startLine"), got.get("numLines"), got.get("totalLines")
    if not all(isinstance(n, int) and n >= 0 for n in (start, lines, total)):
        return None
    try:
        with open(path, "rb") as fh:
            fh.seek(-1, os.SEEK_END)
            if fh.read(1) == b"\n" and total > 1:
                total -= 1
    except OSError:  # an empty file, or gone
        pass
    return start, lines, total


def _open(log_path, flags):
    if os.path.islink(log_path):  # Windows has no O_NOFOLLOW
        raise OSError("the read log is a link")
    return os.open(log_path, flags | os.O_WRONLY | os.O_CREAT | NOFOLLOW, 0o644)


def _append(log_path, row):
    line = json.dumps(row) + "\n"
    # one write: subagents append at the same time. POSIX keeps each such write whole; on Windows two may
    # overwrite each other, which loses a Read and counts a file as not read, never the other way
    fd = _open(log_path, os.O_APPEND)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def record(data):
    cwd = data.get("cwd") or os.getcwd()
    plan_path = os.path.join(cwd, PLAN)
    if not os.path.isfile(plan_path) or os.path.islink(os.path.dirname(plan_path)) or os.path.islink(plan_path):
        return
    log_path = os.path.join(cwd, LOG)
    if not os.path.lexists(log_path):
        os.close(_open(log_path, 0))
    if data.get("tool_name") != "Read":
        return
    response = data.get("tool_response")
    if not isinstance(response, dict):
        return  # an error: nothing was read
    got = response.get("file") if isinstance(response.get("file"), dict) else {}
    path = got.get("filePath") or (data.get("tool_input") or {}).get("file_path")
    if not isinstance(path, str) or not path:
        return
    path = os.path.join(cwd, path)  # a path given from the folder; an absolute one stays as it is
    rel = _rel(path, cwd) or os.path.abspath(path).replace(os.sep, "/")  # `plan` writes a file outside whole
    if rel not in _plan_files(plan_path):
        return
    try:
        if os.path.getsize(log_path) > MAX_LOG:
            return
    except OSError:
        pass
    counted = _lines(got, path) if response.get("type", "text") == "text" else None
    if counted is None:  # a notebook, or a reply this hook does not know: merge takes the review's word for it
        _append(log_path, {"file": rel, "uncounted": True})
        return
    start, lines, total = counted
    _append(log_path, {"file": rel, "start": start, "lines": lines, "total": total})
