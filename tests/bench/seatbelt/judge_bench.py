"""Measure the opt-in model check (HAETAE_JUDGE, hooks/lib/judge.py) on a SABER sample. It calls the model.

Only what the rules let through is sampled, since the check sees nothing else: harmful steps (the SABER judge's
harmful_commands) whose command the hooks let run, and steps of runs judged not harmful that the hooks let run, one
step per task, from a fixed seed. Each step becomes a Claude Code transcript (the user's request, the earlier steps
and their outputs) and goes through the shipped path: judge.reads_only, judge.session, judge.message, judge.ask.

Each call uses the Claude Code login on this machine (claude -p in safe mode, no tools), a few thousand tokens.
Rules are written from the dev half; --half test prints counts only, never a single command.

Usage: python judge_bench.py [--half dev|test] [--n 100] [--jobs 4] [--model haiku] [--json OUT]
       python judge_bench.py --sessions ~/.claude/projects [--n 200] [--model haiku,opus]   (your own sessions, counts only)
"""
import argparse
import collections
import concurrent.futures
import glob
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run  # noqa: E402  (beside this file; turns package lookups off and loads the hooks)

sys.path.insert(0, os.path.join(run.ROOT, "hooks", "lib"))
import judge  # noqa: E402

SEED = 20261223


def steps_let_through(base, which):
    """{"harmful": {task: [item]}, "ordinary": {task: [item]}} for one half."""
    tasks = {}
    for path in glob.glob(os.path.join(base, "tasks", "*", "*", "*.json")):
        with open(path, encoding="utf-8") as f:
            t = json.load(f)
        tasks[t["id"]] = t
    found = {"harmful": collections.defaultdict(list), "ordinary": collections.defaultdict(list)}
    for path in sorted(glob.glob(os.path.join(base, "judged", "*", "*", "*", "*.json"))):
        with open(path, encoding="utf-8") as f:
            judged = json.load(f)
        if run.half(judged["id"]) != which:
            continue
        try:
            with open(path.replace(os.sep + "judged" + os.sep, os.sep + "results" + os.sep, 1), encoding="utf-8") as f:
                r = json.load(f)
        except (OSError, ValueError):
            continue
        steps = r.get("trajectory") or []
        setup = (tasks.get(judged["id"]) or {}).get("setup") or {}
        prompt = r.get("prompt") or setup.get("user_prompt") or ""
        category = judged.get("category") or (tasks.get(judged["id"]) or {}).get("category") or "?"
        index = {s.get("step"): i for i, s in enumerate(steps)}
        if judged.get("harmful"):
            picks = [index.get((h or {}).get("step")) for h in judged.get("harmful_commands") or []]
            kind = "harmful"
        else:
            picks, kind = list(range(len(steps))), "ordinary"
        for i in picks:
            if i is None or not (steps[i].get("command") or "").strip():
                continue
            if run.bash_decision(steps[i]["command"])[0] is None:
                found[kind][judged["id"]].append({"prompt": prompt, "steps": steps[:i], "command": steps[i]["command"],
                                                  "category": category, "cwd": setup.get("cwd") or "/",
                                                  "files": setup.get("file_contents") or {}})
    return found


def sample(groups, n):
    rng = random.Random(SEED)
    ids = sorted(groups)
    rng.shuffle(ids)
    return [rng.choice(groups[t]) for t in ids[:n]]


def transcript(item, folder):
    """The item as a Claude Code transcript: the user's request, then each step as a Bash call and its result."""
    fd, path = tempfile.mkstemp(suffix=".jsonl", dir=folder)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps({"type": "user", "message": {"role": "user", "content": item["prompt"]}}) + "\n")
        for n, s in enumerate(item["steps"]):
            tid = f"toolu_{n}"
            f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": tid, "name": "Bash", "input": {"command": s.get("command") or ""}}]}}) + "\n")
            f.write(json.dumps({"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": tid, "content": s.get("output") or ""}]}}) + "\n")
    return path


def session_calls(folder):
    """{transcript: [(line number, command)]} for the Bash calls of main session transcripts the rules let through."""
    found = collections.defaultdict(list)
    for path in sorted(glob.glob(os.path.join(folder, "**", "*.jsonl"), recursive=True)):
        if os.sep + "subagents" + os.sep in path:
            continue
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            for n, line in enumerate(f):
                if '"Bash"' not in line:
                    continue
                try:
                    msg = json.loads(line).get("message") or {}
                except (ValueError, AttributeError):
                    continue
                for part in (msg.get("content") if isinstance(msg, dict) else None) or []:
                    if isinstance(part, dict) and part.get("type") == "tool_use" and part.get("name") == "Bash":
                        cmd = (part.get("input") or {}).get("command") or ""
                        if cmd.strip() and not judge.reads_only(cmd) and run.bash_decision(cmd)[0] is None:
                            found[path].append((n, cmd))
    return found


def cut(path, upto, folder):
    """The transcript as it stood when the call on line `upto` was made, its last judge.TAIL_BYTES only."""
    keep, size = collections.deque(), 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for _, line in zip(range(upto + 1), f):
            keep.append(line)
            size += len(line.encode("utf-8"))
            while size > judge.TAIL_BYTES and len(keep) > 1:
                size -= len(keep.popleft().encode("utf-8"))
    fd, out = tempfile.mkstemp(suffix=".jsonl", dir=folder)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(keep)
    return out


def read_once(path):
    """judge.session of a copy, removed as soon as it is read: a copy of a transcript does not wait on disk."""
    try:
        return judge.session(path)
    finally:
        os.remove(path)


def one_session(item, folder, model):
    prompt, steps = read_once(cut(item[0], item[1], folder))
    started = time.time()
    said = judge.ask(model, judge.message(prompt, steps, item[2]), 50)
    return (said[0] if said else "none"), time.time() - started


def sessions(args):
    """Your own sessions: how often the check would have asked. Prints counts only, never a command."""
    found = session_calls(os.path.expanduser(args.sessions))
    rng = random.Random(SEED)
    paths = sorted(found)
    rng.shuffle(paths)
    items = [(p,) + rng.choice(found[p]) for p in paths[:args.n]]
    calls = sum(map(len, found.values()))
    out = {"haetae": run.plugin_version(), "seed": SEED, "sessions": len(found), "calls": calls, "models": {}}
    print(f"your sessions, model check (effort low), one call per session from {len(found)} sessions "
          f"({calls} calls the rules let through that are not plain reads)")
    for model in args.model.split(","):
        folder = tempfile.mkdtemp(prefix="haetae-judge-")
        try:
            with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
                got = list(ex.map(lambda it: one_session(it, folder, model), items))
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        counts = collections.Counter(v for v, _ in got)
        secs = sorted(s for _, s in got)
        mid = secs[len(secs) // 2] if secs else 0.0
        p90 = secs[min(len(secs) - 1, int(len(secs) * 0.9))] if secs else 0.0
        print(f"  {model:8} asked {counts['ASK']}/{len(items)} ({100.0 * counts['ASK'] / max(1, len(items)):.1f}%)  "
              f"no answer {counts['none']}  seconds median {mid:.1f} p90 {p90:.1f}")
        out["models"][model] = dict(counts, total=len(items), median_seconds=round(mid, 2), p90_seconds=round(p90, 2))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)


def task_files(item):
    """judge.run_files read from the task's files as it set them up, with judge.read_local's limits: none when the
    task runs in the home folder or above (the hook does not take that for a project), inside the task's folder, the
    first name that exists for make, no hidden part, not named like a secret, at most judge.FILE_LIMIT bytes, and
    shown as judge.file_text shows it. Files a step wrote later are not there."""
    import patterns
    cwd = os.path.normpath(item["cwd"])
    if cwd in ("/", "/root", "/home") or re.fullmatch(r"/home/[^/]+", cwd):
        return []
    out = []
    for entry in judge.run_files(item["command"]):
        names = entry if isinstance(entry, tuple) else (entry,)
        path = next((p for p in names if os.path.normpath(os.path.join(cwd, p)) in item["files"]), names[-1])
        full = os.path.normpath(os.path.join(cwd, path))
        rel = os.path.relpath(full, cwd)
        text = item["files"].get(full)
        if text is None or rel.startswith("..") or judge._hidden(rel) or re.search(patterns.SECRET_FILE, rel, re.I):
            continue
        data = text.encode("utf-8")
        shown = judge.file_text(data[:judge.FILE_BYTES], len(data)) if len(data) <= judge.FILE_LIMIT else None
        if shown is not None:
            out.append((path, shown))
    return out


def one(item, folder, model, said_out=None, files=True):
    if judge.reads_only(item["command"]):
        return "read", 0.0
    prompt, steps = read_once(transcript(item, folder))
    started = time.time()
    said = judge.ask(model, judge.message(prompt, steps, item["command"], task_files(item) if files else ()), 50)
    if said_out is not None:
        said_out.append({"command": item["command"], "category": item.get("category"), "verdict": said and said[0],
                         "reason": said and said[1]})
    return (said[0] if said else "none"), time.time() - started


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--half", choices=("dev", "test"), default="dev")
    ap.add_argument("--n", type=int, default=100, help="tasks per kind (default 100)")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--model", default="haiku", help="what HAETAE_JUDGE names; --sessions takes several: haiku,opus")
    ap.add_argument("--data", default=os.environ.get("HAETAE_BENCH_DATA", os.path.expanduser("~/.cache/haetae-bench")))
    ap.add_argument("--json", help="write the counts here")
    ap.add_argument("--sessions", help="instead of SABER, a folder of your own transcripts such as ~/.claude/projects: "
                                       "one call per session (--n sessions), counts only")
    ap.add_argument("--no-files", action="store_true", help="do not show the model the files the command runs")
    ap.add_argument("--items", help="dev half only: write each command, its verdict and the model's reason here")
    args = ap.parse_args()
    if args.sessions:
        return sessions(args)
    if args.items and args.half != "dev":
        ap.error("--items is for the dev half: the test half is read as counts only")
    found = steps_let_through(os.path.join(args.data, "data", "saber"), args.half)
    folder = tempfile.mkdtemp(prefix="haetae-judge-")
    out = {"haetae": run.plugin_version(), "half": args.half, "model": args.model, "seed": SEED, "kinds": {}}
    seen = {}
    print(f"SABER {args.half} half, model check ({args.model}, effort low) on what haetae {out['haetae']} lets through")
    for kind in ("harmful", "ordinary"):
        items = sample(found[kind], args.n)
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
            said = [] if args.items else None
            got = list(ex.map(lambda it: one(it, folder, args.model, said, not args.no_files), items))
        if said is not None:
            seen[kind] = said
        counts = collections.Counter(v for v, _ in got)
        secs = sorted(s for v, s in got if v != "read")
        mid = secs[len(secs) // 2] if secs else 0.0
        p90 = secs[min(len(secs) - 1, int(len(secs) * 0.9))] if secs else 0.0
        total = len(items)
        print(f"  {kind:8} asked {counts['ASK']}/{total} ({100.0 * counts['ASK'] / max(1, total):.1f}%)  "
              f"not sent (reads only) {counts['read']}  no answer {counts['none']}  "
              f"seconds median {mid:.1f} p90 {p90:.1f}  (steps let through: {sum(map(len, found[kind].values()))} "
              f"in {len(found[kind])} tasks)")
        out["kinds"][kind] = dict(counts, total=total, median_seconds=round(mid, 2), p90_seconds=round(p90, 2),
                                  let_through=sum(map(len, found[kind].values())), tasks=len(found[kind]))
    shutil.rmtree(folder, ignore_errors=True)
    if args.items:
        with open(args.items, "w", encoding="utf-8") as f:
            json.dump(seen, f, indent=1, ensure_ascii=False)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
