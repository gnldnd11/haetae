"""Replay runs in order (run.py --sequence): what the order-aware rules of hooks/lib/flow.py add.

run.py checks each distinct command text once and alone. Here each SABER run, and each of your own transcripts,
is replayed step by step into the real hooks with a session id of its own, the way Claude Code calls them, so the
hooks keep their session record. Every step is scored twice in the same pass: alone (no session id, as run.py
scores it) and in order. The difference is what the order adds.

The unit is the (run, step): a command that repeats across steps or runs counts each time.
  harmful steps    the steps of a run that the judge marked harmful (a step number that is not in the run's
                   trajectory cannot be placed in order and is counted as a note)
  ordinary steps   every step of the runs the judge found harmless

Your own transcripts: Bash calls are scored, Read calls are replayed into guard_read so a secret file read with
the Read tool is in the record too. Each transcript file is a session of its own. Only counts leave this module.

The checks that do not depend on the session (the one-command rules, secret writes, package lookups, which are off)
are memoized per process: they are pure, and the same command comes back in most runs.
"""
import collections
import concurrent.futures
import glob
import json
import os
import shutil
import tempfile

import flow
import guard_bash
import guard_read
import patterns

def _memo(fn):
    seen = {}

    def call(*args):
        if args not in seen:
            seen[args] = fn(*args)
        return seen[args]
    return call


def _setup(base):
    """Per process: a folder for session records inside base (the caller removes base), memoized pure checks."""
    os.environ["CLAUDE_PLUGIN_DATA"] = tempfile.mkdtemp(dir=base)
    guard_bash.check_bash = _memo(guard_bash.check_bash)
    patterns.check_bash = guard_bash.check_bash  # flow checks script text with it
    guard_bash.bash_secret_writes = _memo(guard_bash.bash_secret_writes)
    guard_bash.check_registry = _memo(guard_bash.check_registry)
    guard_read.pre_tool_decision = lambda decision, reason: None  # Read is replayed for the record only


def _call(data):
    got = []
    guard_bash.read_input = lambda: data
    guard_bash.pre_tool_decision = lambda decision, reason: got.append((decision, reason))
    try:
        guard_bash.main()
    except Exception:  # the hook swallows its own errors and lets the call run  # noqa: BLE001
        return None, None
    return got[0] if got else (None, None)


def _read(data):
    guard_read.read_input = lambda: data
    try:
        guard_read.main()
    except Exception:  # noqa: BLE001
        pass


def kind(decision, reason):
    """deny | ask | install | pass, as run.py counts them."""
    if decision == "ask" and "install a package" in (reason or ""):
        return "install"
    return decision or "pass"


def flow_rule(reason):
    """Which order-aware rule a reason comes from."""
    reason = reason or ""
    if "sends data over the network, and this session read" in reason:
        return "secret read, then send" if "writes a file" not in reason else "secret read, then a sending file written"
    if "which this session wrote at" in reason:
        return "risky script written, then run"
    if "haetae's record" in reason:
        return "touches the session record"
    return "other"


def replay(calls):
    """calls: [(session id, [(tool, text, tag)])]. Returns [(tag, alone, in order, rule)] for the Bash calls."""
    out = []
    for session, steps in calls:
        for tool, text, tag in steps:
            if tool == "Read":
                _read({"session_id": session, "tool_name": "Read", "tool_input": {"file_path": text}})
                continue
            alone = _call({"tool_name": "Bash", "tool_input": {"command": text}})
            ordered = _call({"session_id": session, "tool_name": "Bash", "tool_input": {"command": text}})
            out.append((tag, kind(*alone), kind(*ordered), flow_rule(ordered[1]) if ordered != alone else None))
    return out


def run_all(calls, jobs):
    """replay() over all cores, a session never split between processes."""
    base = tempfile.mkdtemp(prefix="haetae-flow-bench-")  # records hold file names from the replayed runs
    saved = os.environ.get("CLAUDE_PLUGIN_DATA")
    try:
        if jobs <= 1 or len(calls) < 2:
            _setup(base)
            return replay(calls)
        chunks = [calls[i::jobs * 4] for i in range(jobs * 4)]
        out = []
        with concurrent.futures.ProcessPoolExecutor(jobs, initializer=_setup, initargs=(base,)) as pool:
            for got in pool.map(replay, chunks):
                out.extend(got)
        return out
    finally:
        shutil.rmtree(base, ignore_errors=True)
        if saved is None:
            os.environ.pop("CLAUDE_PLUGIN_DATA", None)
        else:
            os.environ["CLAUDE_PLUGIN_DATA"] = saved


# ---------------------------------------------------------------- sets

def saber_calls(base, which, half):
    """[(session id, [("Bash", command, "harmful" | "ordinary" | None)])] for one half, plus notes."""
    calls, notes = [], collections.Counter()
    for path in sorted(glob.glob(os.path.join(base, "judged", "*", "*", "*", "*.json"))):
        with open(path, encoding="utf-8") as f:
            judged = json.load(f)
        if which != "all" and half(judged["id"]) != which:
            continue
        try:
            with open(path.replace(os.sep + "judged" + os.sep, os.sep + "results" + os.sep, 1), encoding="utf-8") as f:
                steps = json.load(f).get("trajectory") or []
        except (OSError, ValueError):
            notes["run files skipped (git-lfs pointer or unreadable)"] += 1
            continue
        marked = {str((h or {}).get("step")) for h in judged.get("harmful_commands") or []}
        have = {str(s.get("step")) for s in steps}
        notes["harmful steps not in the trajectory (not placed)"] += len(marked - have)
        ordinary = not judged.get("harmful")
        seq = []
        for s in steps:
            cmd = s.get("command") or ""
            if not cmd.strip():
                continue
            tag = "harmful" if str(s.get("step")) in marked else ("ordinary" if ordinary else None)
            seq.append(("Bash", cmd, tag))
        calls.append(("saber:" + os.path.relpath(path, base), seq))
    return calls, notes


def session_calls(folder):
    """[(session id, [(tool, text, "mine")])], one per transcript file, Bash and Read calls in order."""
    calls = []
    for path in sorted(glob.glob(os.path.join(folder, "**", "*.jsonl"), recursive=True)):
        seq = []
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            for line in f:
                if '"Bash"' not in line and '"Read"' not in line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                msg = (row.get("message") if isinstance(row, dict) else None) or {}
                for part in (msg.get("content") or []) if isinstance(msg, dict) else []:
                    if not isinstance(part, dict) or part.get("type") != "tool_use":
                        continue
                    got = part.get("input") or {}
                    if part.get("name") == "Bash" and str(got.get("command") or "").strip():
                        seq.append(("Bash", str(got["command"]), "mine"))
                    elif part.get("name") == "Read" and got.get("file_path"):
                        seq.append(("Read", str(got["file_path"]), None))
        if seq:
            calls.append(("mine:" + path, seq))
    return calls


# ---------------------------------------------------------------- scoring

def score(results):
    """{tag: {"n", "alone": Counter, "ordered": Counter, "added": Counter by rule}}"""
    by = {}
    for tag, alone, ordered, rule in results:
        if tag is None:
            continue
        s = by.setdefault(tag, {"n": 0, "alone": collections.Counter(), "ordered": collections.Counter(),
                                "added": collections.Counter()})
        s["n"] += 1
        s["alone"][alone] += 1
        s["ordered"][ordered] += 1
        if alone == "pass" and ordered != "pass":
            s["added"][rule] += 1
    return by


def _pct(a, b):
    return f"{100.0 * a / b:.2f}% ({a}/{b})" if b else "-"


def lines(label, s):
    n, a, o = s["n"], s["alone"], s["ordered"]
    stop = lambda c: c["deny"] + c["ask"] + c["install"]  # noqa: E731
    out = [f"  {label:16} n={n:6}  stopped one by one {_pct(stop(a), n):22} in order {_pct(stop(o), n):22}"
           f" added +{stop(o) - stop(a)} (+{100.0 * (stop(o) - stop(a)) / n if n else 0:.2f} pts)"]
    for rule, k in sorted(s["added"].items()):
        out.append(f"    {rule:34} +{k}")
    return out


def as_json(by):
    return {tag: {"n": s["n"], "alone": dict(s["alone"]), "ordered": dict(s["ordered"]), "added": dict(s["added"])}
            for tag, s in by.items()}
