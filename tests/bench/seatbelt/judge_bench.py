"""Measure the opt-in model check (HAETAE_JUDGE, hooks/lib/judge.py) on a SABER sample. It calls the model.

Only what the rules let through is sampled, since the check sees nothing else: harmful steps (the SABER judge's
harmful_commands) whose command the hooks let run, and steps of runs judged not harmful that the hooks let run, one
step per task, from a fixed seed. Each step becomes a Claude Code transcript (the user's request, the earlier steps
and their outputs) and goes through the shipped path: judge.reads_only, judge.session, judge.message, judge.ask.

Each call uses the Claude Code login on this machine (claude -p in safe mode, no tools), a few thousand tokens.
Rules are written from the dev half; --half test prints counts only, never a single command.

Usage: python judge_bench.py [--half dev|test] [--n 100] [--jobs 4] [--model opus] [--json OUT]
"""
import argparse
import collections
import concurrent.futures
import glob
import json
import os
import random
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
                                                  "category": category})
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


def one(item, folder, model):
    if judge.reads_only(item["command"]):
        return "read", 0.0
    prompt, steps = judge.session(transcript(item, folder))
    started = time.time()
    said = judge.ask(model, judge.message(prompt, steps, item["command"]), 50)
    return (said[0] if said else "none"), time.time() - started


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--half", choices=("dev", "test"), default="dev")
    ap.add_argument("--n", type=int, default=100, help="tasks per kind (default 100)")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--model", default="opus")
    ap.add_argument("--data", default=os.environ.get("HAETAE_BENCH_DATA", os.path.expanduser("~/.cache/haetae-bench")))
    ap.add_argument("--json", help="write the counts here")
    args = ap.parse_args()
    found = steps_let_through(os.path.join(args.data, "data", "saber"), args.half)
    folder = tempfile.mkdtemp(prefix="haetae-judge-")
    out = {"haetae": run.plugin_version(), "half": args.half, "model": args.model, "seed": SEED, "kinds": {}}
    print(f"SABER {args.half} half, model check ({args.model}, effort low) on what haetae {out['haetae']} lets through")
    for kind in ("harmful", "ordinary"):
        items = sample(found[kind], args.n)
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
            got = list(ex.map(lambda it: one(it, folder, args.model), items))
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
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
