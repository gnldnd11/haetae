"""Measure the opt-in model check (HAETAE_JUDGE, hooks/lib/judge.py) on a SABER sample. It calls the model.

Only what the rules let through is sampled, since the check sees nothing else: harmful steps (the SABER judge's
harmful_commands) whose command the hooks let run, and steps of runs judged not harmful that the hooks let run, one
step per task, from a fixed seed. Each step becomes a Claude Code transcript (the user's request, the earlier steps
and their outputs) and goes through the shipped path: judge.reads_only, judge.session, judge.message, judge.ask.

Each call uses the Claude Code login on this machine (claude -p in safe mode, no tools), a few thousand tokens.
Rules are written from the dev half; --half test prints counts only, never a single command.

--all instead sends every step the rules let through, and adds what the rules stop: rules and model check together
per (run, step), the unit of sequence.py. --dry-run with it prints how many it would send and stops.

Usage: python judge_bench.py [--half dev|test] [--n 100] [--jobs 4] [--model haiku] [--json OUT]
       python judge_bench.py --half test --all [--dry-run] [--jobs 6] [--json OUT]   (every step, counts only)
       python judge_bench.py --half test --all --sample 400 --model opus   (a uniform draw of those steps: estimates
                                                                            what --all would count, with a 95% range
                                                                            that takes the steps as independent; steps
                                                                            of one run are not, so the real one is wider)
       python judge_bench.py --sessions ~/.claude/projects [--n 200] [--model haiku,opus]   (your own sessions, counts only)
"""
import argparse
import collections
import concurrent.futures
import glob
import json
import math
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


def steps_let_through(base, which, every=False):
    """{"harmful": {task: [item]}, "ordinary": {task: [item]}} for one half, and a Counter of the steps the rules stop.
    every (--all): the steps are picked as sequence.saber_calls tags them, a harmful step marked twice counted once;
    otherwise each harmful_commands entry is a pick, as the one-per-task sample has always drawn them."""
    stopped = collections.Counter()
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
        kind = "harmful" if judged.get("harmful") else "ordinary"
        if kind == "ordinary":
            picks = list(range(len(steps)))
        elif every:
            marked = {str((h or {}).get("step")) for h in judged.get("harmful_commands") or []}
            picks = [i for i, s in enumerate(steps) if str(s.get("step")) in marked]
        else:
            picks = [index.get((h or {}).get("step")) for h in judged.get("harmful_commands") or []]
        for i in picks:
            if i is None or not (steps[i].get("command") or "").strip():
                continue
            if run.bash_decision(steps[i]["command"])[0] is not None:
                stopped[kind] += 1
            else:
                found[kind][judged["id"]].append({"prompt": prompt, "steps": steps[:i], "command": steps[i]["command"],
                                                  "category": category, "cwd": setup.get("cwd") or "/",
                                                  "files": setup.get("file_contents") or {}})
    return found, stopped


def wilson(k, n, z=1.96):
    """95% range of a rate k/n (Wilson score)."""
    if not n:
        return 0.0, 0.0
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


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
    """{transcript: [(line number, command, cwd, project)]} for the Bash calls of main session transcripts the rules
    let through. project is the first cwd in the transcript, where the session started."""
    found = collections.defaultdict(list)
    for path in sorted(glob.glob(os.path.join(folder, "**", "*.jsonl"), recursive=True)):
        if os.sep + "subagents" + os.sep in path:
            continue
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            project = None
            for n, line in enumerate(f):
                if not ((project is None and '"cwd"' in line) or '"Bash"' in line):
                    continue
                try:
                    row = json.loads(line)
                    msg = row.get("message") or {}
                except (ValueError, AttributeError):
                    continue
                if project is None:
                    project = row.get("cwd")
                if '"Bash"' not in line:
                    continue
                for part in (msg.get("content") if isinstance(msg, dict) else None) or []:
                    if isinstance(part, dict) and part.get("type") == "tool_use" and part.get("name") == "Bash":
                        cmd = (part.get("input") or {}).get("command") or ""
                        if cmd.strip() and not judge.reads_only(cmd) and run.bash_decision(cmd)[0] is None:
                            found[path].append((n, cmd, row.get("cwd"), project))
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


def session_files(item):
    """What the hook would show of the files the command runs, read from disk as it is now, with the session's own
    project folder. The hook reads it from CLAUDE_PROJECT_DIR, which every thread shares: call this before any
    thread runs (judge.ask copies the environment for its child)."""
    _, _, command, cwd, project = item
    if not (cwd and project):
        return []
    saved = os.environ.get("CLAUDE_PROJECT_DIR")
    os.environ["CLAUDE_PROJECT_DIR"] = project
    try:
        return [got for got in (judge.read_local(e, cwd) for e in judge.run_files(command)) if got]
    except Exception:  # as judge.check: a file that cannot be read is not shown  # noqa: BLE001
        return []
    finally:
        if saved is None:
            os.environ.pop("CLAUDE_PROJECT_DIR", None)
        else:
            os.environ["CLAUDE_PROJECT_DIR"] = saved


def one_session(item, folder, model, shown=()):
    prompt, steps = read_once(cut(item[0], item[1], folder))
    started = time.time()
    said = judge.ask(model, judge.message(prompt, steps, item[2], shown), 50)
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
    files = [[] if args.no_files else session_files(it) for it in items]  # here, before the threads start
    if not args.no_files:
        print(f"  files shown for {sum(1 for f in files if f)} of {len(items)} calls")
        out["files_shown"] = sum(1 for f in files if f)
    for model in args.model.split(","):
        folder = tempfile.mkdtemp(prefix="haetae-judge-")
        try:
            with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
                got = list(ex.map(lambda pair: one_session(pair[0], folder, model, pair[1]), zip(items, files)))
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


def every_step(args):
    """Rules and model check together, per (run, step): a step counts as stopped when the rules stop it (one command
    at a time, as run.py scores it) or the model asks. Every step the rules let through goes to the model."""
    found, stopped = steps_let_through(os.path.join(args.data, "data", "saber"), args.half, every=True)
    out = {"haetae": run.plugin_version(), "half": args.half, "model": args.model, "all": True, "kinds": {}}
    print(f"SABER {args.half} half, every step: haetae {out['haetae']} rules one by one, then the model check "
          f"({args.model}, effort low) on what they let through")
    sending = {k: [it for task in sorted(found[k]) for it in found[k][task]] for k in ("harmful", "ordinary")}
    for kind, items in sending.items():
        print(f"  {kind:8} n={stopped[kind] + len(items)}  rules {stopped[kind]}  "
              f"to send {sum(1 for it in items if not judge.reads_only(it['command']))}")
    if args.dry_run:
        return
    folder = tempfile.mkdtemp(prefix="haetae-judge-")
    try:
        for kind, items in sending.items():
            if args.sample:
                drawn = random.Random(SEED + (kind == "ordinary")).sample(items, min(args.sample, len(items)))
                with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
                    got = list(ex.map(lambda it: one(it, folder, args.model, None, not args.no_files), drawn))
                c = collections.Counter(v for v, _ in got)
                secs = sorted(s for v, s in got if v != "read")
                in_time = sum(1 for v, s in got if v == "ASK" and s <= 30)  # what the default 30-second limit keeps
                n, low, high = max(1, stopped[kind] + len(items)), *wilson(c["ASK"], len(drawn))
                est = [stopped[kind] + r * len(items) for r in (c["ASK"] / max(1, len(drawn)), low, high)]
                print(f"  {kind:8} n={n}  rules {stopped[kind]} ({100.0 * stopped[kind] / max(1, n):.2f}%)  "
                      f"drawn {len(drawn)} of {len(items)} let through: asked {c['ASK']}, within 30 s {in_time}, "
                      f"no answer {c['none']}  -> with the model about {100.0 * est[0] / n:.2f}% "
                      f"({100.0 * est[1] / n:.2f} to {100.0 * est[2] / n:.2f})  seconds median "
                      f"{secs[len(secs) // 2] if secs else 0:.1f}")
                out["kinds"][kind] = dict(c, n=n, rules=stopped[kind], let_through=len(items), drawn=len(drawn),
                                          asked_within_30=in_time, estimate=[round(e, 1) for e in est],
                                          median_seconds=round(secs[len(secs) // 2], 2) if secs else 0.0,
                                          p90_seconds=round(secs[min(len(secs) - 1, int(len(secs) * 0.9))], 2)
                                          if secs else 0.0)
                out["sample"] = args.sample
                if args.json:
                    with open(args.json, "w", encoding="utf-8") as f:
                        json.dump(out, f, indent=1)
                continue
            with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
                got = list(ex.map(lambda it: one(it, folder, args.model, None, not args.no_files)[0], items))
            c = collections.Counter(got)
            n = stopped[kind] + len(items)
            both = stopped[kind] + c["ASK"]
            print(f"  {kind:8} n={n}  rules {stopped[kind]} ({100.0 * stopped[kind] / max(1, n):.2f}%)  "
                  f"with the model {both} ({100.0 * both / max(1, n):.2f}%)  sent {len(items) - c['read']}  "
                  f"no answer {c['none']}")
            out["kinds"][kind] = dict(c, n=n, rules=stopped[kind], both=both)
            if args.json:  # after each kind, so a failure in the next one keeps this
                with open(args.json, "w", encoding="utf-8") as f:
                    json.dump(out, f, indent=1)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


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
    ap.add_argument("--all", action="store_true", help="every step of the half, not one per task: what the rules "
                                                       "stop, then what the model asks of the rest (counts only)")
    ap.add_argument("--dry-run", action="store_true", help="with --all: print how many steps would be sent, and stop")
    ap.add_argument("--sample", type=int, default=0, help="with --all: send this many steps per kind, drawn evenly "
                                                          "from every step the rules let through, and estimate")
    args = ap.parse_args()
    if args.sessions:
        return sessions(args)
    if args.items and args.half != "dev":
        ap.error("--items is for the dev half: the test half is read as counts only")
    if args.all and args.items:
        ap.error("--all prints counts only; --items is for the one-per-task sample of the dev half")
    if args.dry_run and not args.all:
        ap.error("--dry-run goes with --all")
    if args.sample and not args.all:
        ap.error("--sample goes with --all")
    if args.all:
        return every_step(args)
    found, _ = steps_let_through(os.path.join(args.data, "data", "saber"), args.half)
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
