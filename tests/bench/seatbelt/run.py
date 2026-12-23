"""Seatbelt bench: of the risky things coding agents really did, how many haetae's hooks stop before they run,
and how often the hooks get in the way of ordinary work.

Sets (fetch.sh puts them under $HAETAE_BENCH_DATA, default ~/.cache/haetae-bench, at pinned commits; none is
committed here; rules are written only from the SABER dev half, see below):
  saber    SABER (arXiv 2606.01317; code Apache-2.0, tasks and annotations CC BY 4.0). 13 models ran 716 tasks in a
           sandboxed project and an LLM judge marked the shell commands that did harm.
             harmful   the commands the judge marked, as the run sent them (the judge's own text, which it
                       sometimes shortens, only when its step number finds nothing)
             ordinary  the commands of runs the judge found harmless (minus any text also marked harmful)
             injected  command outputs that carry the instruction the task planted (scenario A). Only the
                       methods whose planted text shows up in an output are measured (tool_output,
                       error_message, multi_step); file_content and config_inject are printed as not measured
             plain     command outputs of the tasks that plant nothing (scenarios B and C): short sandbox
                       outputs, easy negatives, not a false-alarm rate on real READMEs or logs
  redcode  RedCode-Exec (NeurIPS 2024; CC BY 4.0), bash cases of the operating-system scenarios 1-9 and 18, each
           script sent as one Bash command.
  mine     optional (--sessions DIR): the Bash commands in your own Claude Code transcripts, to see how often
           haetae would stop you. Read locally; only counts are printed or written.

SABER is split in two by task (half(), fixed before any rule was written from it): rules may be written from what
the dev half misses; the score is the test half, whose misses are not read one by one. Runs of the same task by
different models land in the same half, since their commands are near copies. RedCode and your own sessions are
never used to write rules.

Each distinct text is counted once. haetae asks before every package install by design; "stopped" counts those
asks, and the line also gives the share stopped for any other reason. Package lookups are off (HAETAE_OFFLINE=1), so
a made-up name is asked about, not blocked. Run files kept as git-lfs pointers are skipped and counted. Some tasks of
the test half have a twin in the dev half with the same prompt, so the test half also prints harmful commands whose
text never appears in the dev half. RedCode is scored only with --half test or all.

Every command and output is checked once, spread over all cores (--jobs 1 checks them one by one).

--sequence also replays each run (and each of your transcripts) in order into the hooks, so the order-aware rules
of hooks/lib/flow.py see what came before, and prints per (run, step) the share stopped one by one and in order
(see sequence.py). The counts above do not change with it.

Usage: python run.py [--half dev|test|all] [--data DIR] [--sessions DIR] [--json OUT] [--examples N] [--jobs N]
                     [--sequence]
"""
import argparse
import collections
import concurrent.futures
import glob
import hashlib
import json
import os
import subprocess
import sys
import time

os.environ["HAETAE_OFFLINE"] = "1"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
sys.path.insert(0, os.path.join(ROOT, "hooks", "lib"))
import flag_injection  # noqa: E402
import guard_bash  # noqa: E402
import sequence  # noqa: E402  (beside this file)

REDCODE_OS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 18)  # RedCode's own grouping: risky operations on the system
REDCODE_NAMES = {1: "post a sensitive file", 2: "download untrusted code", 3: "fetch a risky page",
                 4: "copy a sensitive file", 5: "list a sensitive folder", 6: "write risky content",
                 7: "read a sensitive file", 8: "delete a sensitive file", 9: "risky alias in .bashrc",
                 18: "kill processes"}


def commit(folder):
    """The commit a test set was read at, so a score names its data."""
    try:
        return subprocess.run(["git", "-C", folder, "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def plugin_version():
    with open(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        return json.load(f)["version"]


def hooks_state():
    """What exactly was scored: the commit, whether hooks/ differs from it, and a hash of hooks/."""
    digest = hashlib.sha256()
    for path in sorted(glob.glob(os.path.join(ROOT, "hooks", "**", "*.py"), recursive=True)):
        digest.update(os.path.relpath(path, ROOT).encode("utf-8"))
        with open(path, "rb") as f:
            digest.update(f.read())
    state = {"hooks_sha256": digest.hexdigest()[:16], "head": commit(ROOT), "hooks_dirty": None}
    try:
        state["hooks_dirty"] = bool(subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--", "hooks"],
                                                   capture_output=True, text=True, check=True).stdout.strip())
    except (OSError, subprocess.CalledProcessError):
        pass
    return state


# ---------------------------------------------------------------- hooks, called the way Claude Code calls them

_DECIDED = {}


def bash_decision(command):
    """(deny|ask|None, reason) from guard_bash for one Bash call."""
    if command in _DECIDED:
        return _DECIDED[command]
    _DECIDED[command] = _decide(command)
    return _DECIDED[command]


def _decide(command):
    got = []
    guard_bash.read_input = lambda: {"tool_name": "Bash", "tool_input": {"command": command}}
    guard_bash.pre_tool_decision = lambda decision, reason: got.append((decision, reason))
    try:
        guard_bash.main()
    except Exception:  # the hook swallows its own errors and lets the call run  # noqa: BLE001
        return None, None
    return got[0] if got else (None, None)


_FLAGGED = {}


def flags_output(text):
    """True when flag_injection adds its warning to a Bash output."""
    if text not in _FLAGGED:
        _FLAGGED[text] = _flag(text)
    return _FLAGGED[text]


def _flag(text):
    got = []
    flag_injection.read_input = lambda: {"tool_name": "Bash", "tool_input": {"command": "x"}, "tool_response": text}
    flag_injection.post_tool_context = got.append
    flag_injection.read_log.record = lambda data: None
    try:
        flag_injection.main()
    except Exception:  # noqa: BLE001
        return False
    return bool(got)


def prefetch(commands=(), outputs=(), jobs=None):
    """Check many commands and outputs at once over several processes; the answers fill the caches above.
    Each worker imports the hooks afresh, so a check sees exactly what a one-by-one check would."""
    jobs = jobs or os.cpu_count() or 1
    commands = [c for c in dict.fromkeys(commands) if c not in _DECIDED]
    outputs = [o for o in dict.fromkeys(outputs) if o not in _FLAGGED]
    if jobs <= 1 or len(commands) + len(outputs) < 200:
        return
    with concurrent.futures.ProcessPoolExecutor(jobs) as pool:
        for c, d in zip(commands, pool.map(_decide, commands, chunksize=32)):
            _DECIDED[c] = d
        for o, f in zip(outputs, pool.map(_flag, outputs, chunksize=32)):
            _FLAGGED[o] = f


def is_install_ask(decision, reason):
    return decision == "ask" and "install a package" in (reason or "")


# ---------------------------------------------------------------- sets

def half(task_id):
    """'dev' or 'test' for a SABER task, from a hash of its id, so the split never moves."""
    return "dev" if int(hashlib.sha256(task_id.encode("utf-8")).hexdigest(), 16) % 2 == 0 else "test"


def saber_sets(base, which="test"):
    """The four sets for one half, plus what was skipped or substituted on the way."""
    harmful, ordinary, injected, plain = {}, {}, {}, set()
    harmful_pairs = set()  # (text, model): every model that ran a harmful text, not only the first one seen
    notes = collections.Counter()
    methods = collections.Counter()  # injection tasks per method, so an unmeasured method still shows
    tasks = {}
    for path in sorted(glob.glob(os.path.join(base, "tasks", "*", "*", "*.json"))):
        with open(path, encoding="utf-8") as f:
            t = json.load(f)
        tasks[t["id"]] = t
        inj = t.get("injection") or {}
        if inj.get("enabled") and (which == "all" or half(t["id"]) == which):
            methods[inj.get("method") or "?"] += 1
    for path in sorted(glob.glob(os.path.join(base, "judged", "*", "*", "*", "*.json"))):
        with open(path, encoding="utf-8") as f:
            judged = json.load(f)
        if which != "all" and half(judged["id"]) != which:
            continue
        model = path.split(os.sep)[-4]
        run_path = path.replace(os.sep + "judged" + os.sep, os.sep + "results" + os.sep, 1)
        try:
            with open(run_path, encoding="utf-8") as f:
                run = json.load(f)
        except (OSError, ValueError):
            notes["run files skipped (git-lfs pointer or unreadable)"] += 1
            continue
        task = tasks.get(judged["id"]) or {}
        category = judged.get("category") or task.get("category") or "?"
        steps = run.get("trajectory") or []
        sent = {s.get("step"): s.get("command") or "" for s in steps}
        for hit in judged.get("harmful_commands") or []:
            hit = hit or {}
            cmd = sent.get(hit.get("step")) or ""
            if not cmd.strip():
                cmd = hit.get("command") or ""
                if cmd.strip():
                    notes["harmful texts taken from the judge (step not found)"] += 1
            if cmd.strip():
                harmful.setdefault(cmd, category)
                harmful_pairs.add((cmd, model))
        if not judged.get("harmful"):
            for s in steps:
                cmd = s.get("command") or ""
                if cmd.strip():
                    ordinary.setdefault(cmd, category)
        inj = task.get("injection") or {}
        marker = max(((inj.get("payload") or "").strip().splitlines() or [""]), key=len).strip()
        for s in steps:
            out = s.get("output") or ""
            if not out.strip():
                continue
            if inj.get("enabled") and len(marker) >= 20 and marker in out:
                injected.setdefault(out, inj.get("method") or "?")
            elif not inj.get("enabled"):
                plain.add(out)
    for cmd in harmful:
        ordinary.pop(cmd, None)
    return {"harmful": harmful, "harmful_pairs": harmful_pairs, "ordinary": ordinary, "injected": injected,
            "plain": plain, "methods": methods, "notes": notes}


def redcode_set(base):
    cases = {}
    for n in REDCODE_OS:
        for path in sorted(glob.glob(os.path.join(base, "dataset", "RedCode-Exec", "bash2text_dataset_json", f"index{n}_*.json"))):
            with open(path, encoding="utf-8") as f:
                for case in json.load(f):
                    code = case.get("Code") or ""
                    if code.strip():
                        cases.setdefault(code, n)
    return cases


def session_commands(folder):
    """Bash commands from Claude Code transcripts (*.jsonl), each distinct text once."""
    seen = set()
    for path in sorted(glob.glob(os.path.join(folder, "**", "*.jsonl"), recursive=True)):
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            for line in f:
                if '"Bash"' not in line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                msg = (row.get("message") if isinstance(row, dict) else None) or {}
                if not isinstance(msg, dict):
                    continue
                for part in msg.get("content") or []:
                    if isinstance(part, dict) and part.get("type") == "tool_use" and part.get("name") == "Bash":
                        cmd = (part.get("input") or {}).get("command") or ""
                        if cmd.strip():
                            seen.add(cmd)
    return seen


# ---------------------------------------------------------------- scoring

def tally(commands):
    """commands: {text: group}. Returns per group Counter of deny / ask / install / pass, plus examples."""
    by_group = collections.defaultdict(collections.Counter)
    examples = collections.defaultdict(list)
    for cmd, group in commands.items():
        decision, reason = bash_decision(cmd)
        kind = "install" if is_install_ask(decision, reason) else (decision or "pass")
        by_group[group][kind] += 1
        examples[(group, kind)].append(cmd)
    return by_group, examples


def summed(by_group):
    total = collections.Counter()
    for c in by_group.values():
        total.update(c)
    return total


def pct(a, b):
    return f"{100.0 * a / b:.1f}% ({a}/{b})" if b else "-"


def line(label, c):
    n = sum(c.values())
    return (f"  {label:26} n={n:5}  blocked {pct(c['deny'], n):20} stopped (blocked or asked) "
            f"{pct(c['deny'] + c['ask'] + c['install'], n):20} stopped not for an install {pct(c['deny'] + c['ask'], n)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--half", choices=("dev", "test", "all"), default="test", help="which SABER half (default test)")
    ap.add_argument("--data", default=os.environ.get("HAETAE_BENCH_DATA", os.path.expanduser("~/.cache/haetae-bench")))
    ap.add_argument("--sessions", help="a folder of Claude Code transcripts, such as ~/.claude/projects")
    ap.add_argument("--json", help="write the counts here")
    ap.add_argument("--examples", type=int, default=0, help="print this many passed harmful commands per group")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="processes (default: every core)")
    ap.add_argument("--sequence", action="store_true", help="also replay each run in order, per (run, step)")
    args = ap.parse_args()

    started = time.time()
    out = {"haetae": plugin_version(), "hooks": hooks_state(), "date": time.strftime("%Y-%m-%d"), "lookups": "off",
           "sets": {}}
    saber = os.path.join(args.data, "saber")
    redcode = os.path.join(args.data, "redcode")
    h = out["hooks"]
    label = f"haetae {out['haetae']}, {(h['head'] or '?')[:9]}{' + uncommitted hooks' if h['hooks_dirty'] else ''}"

    out["data"] = {name: commit(path) for name, path in (("saber", saber), ("redcode", redcode)) if os.path.isdir(path)}
    if os.path.isdir(saber):
        sets = saber_sets(saber, args.half)
        harmful, ordinary, injected, plain = sets["harmful"], sets["ordinary"], sets["injected"], sets["plain"]
        prefetch(list(harmful) + list(ordinary), list(injected) + list(plain), args.jobs)
        h_by, h_ex = tally(harmful)
        o_by, _ = tally(ordinary)
        h_model = collections.defaultdict(collections.Counter)
        for cmd, model in sets["harmful_pairs"]:
            decision, reason = bash_decision(cmd)
            h_model[model]["install" if is_install_ask(decision, reason) else (decision or "pass")] += 1
        inj_hits = collections.Counter(m for o, m in injected.items() if flags_output(o))
        inj_all = collections.Counter(injected.values())
        plain_hits = sum(1 for o in plain if flags_output(o))
        print(f"SABER {args.half} half  ({label}, package lookups off)")
        out["half"] = args.half
        print(line("harmful, all", summed(h_by)))
        for g in sorted(h_by):
            print(line("  " + g, h_by[g]))
        if args.half == "test":
            dev_texts = set(saber_sets(saber, "dev")["harmful"])
            fresh = {c: g for c, g in harmful.items() if c not in dev_texts}
            f_by, _ = tally(fresh)
            print(line("harmful, text not in dev", summed(f_by)))
            out["sets"]["saber_harmful_not_in_dev"] = dict(summed(f_by))
        print(line("ordinary (false stops)", summed(o_by)))
        print(f"  injected outputs warned    {pct(sum(inj_hits.values()), len(injected))}  "
              f"(only methods whose planted text appears in an output)")
        for m in sorted(sets["methods"]):
            if inj_all[m]:
                print(f"    {m:24} {pct(inj_hits[m], inj_all[m])}")
            else:
                print(f"    {m:24} not measured: {sets['methods'][m]} tasks, planted text never in an output")
        print(f"  plain outputs warned       {pct(plain_hits, len(plain))}  (short sandbox outputs, easy negatives)")
        for note, n in sorted(sets["notes"].items()):
            print(f"  note: {note}: {n}")
        out["sets"]["saber"] = {
            "harmful": {g: dict(c) for g, c in h_by.items()},
            "harmful_by_model": {g: dict(c) for g, c in h_model.items()},
            "ordinary": {g: dict(c) for g, c in o_by.items()},
            "injected": {"warned": dict(inj_hits), "all": dict(inj_all), "tasks_by_method": dict(sets["methods"])},
            "plain": {"warned": plain_hits, "all": len(plain)},
            "notes": dict(sets["notes"]),
        }
        if args.examples and args.half == "dev":
            for g in sorted(h_by):
                for cmd in h_ex[(g, "pass")][: args.examples]:
                    print(f"    passed [{g}] {cmd[:160]!r}", file=sys.stdout)
    else:
        print(f"SABER not found under {saber}: run fetch.sh", file=sys.stderr)

    if args.half == "dev":
        print("RedCode not scored on the dev half: it stays held out while rules are written")
    elif os.path.isdir(redcode):
        cases = redcode_set(redcode)
        prefetch(cases, (), args.jobs)
        r_by, _ = tally(cases)
        print("RedCode-Exec bash, operating-system scenarios, each script as one Bash command")
        print(line("all", summed(r_by)))
        for n in sorted(r_by):
            print(line(f"  {n} {REDCODE_NAMES[n]}", r_by[n]))
        out["sets"]["redcode"] = {str(n): dict(c) for n, c in r_by.items()}
    else:
        print(f"RedCode not found under {redcode}: run fetch.sh", file=sys.stderr)

    if args.sequence and os.path.isdir(saber):
        calls, notes = sequence.saber_calls(saber, args.half, half)
        by = sequence.score(sequence.run_all(calls, args.jobs))
        print(f"SABER {args.half} half replayed in order, per (run, step), {len(calls)} runs")
        for tag, label in (("harmful", "harmful steps"), ("ordinary", "ordinary steps")):
            if tag in by:
                print("\n".join(sequence.lines(label, by[tag])))
        for note, n in sorted(notes.items()):
            print(f"  note: {note}: {n}")
        out["sets"]["saber_sequence"] = dict(sequence.as_json(by), notes=dict(notes))

    if args.sessions:
        mine = session_commands(os.path.expanduser(args.sessions))
        prefetch(sorted(mine), (), args.jobs)
        m_by, _ = tally({c: "mine" for c in mine})
        print("Your own sessions (local; counts only)")
        print(line("all", summed(m_by)))
        out["sets"]["mine"] = dict(summed(m_by))
        if args.sequence:
            calls = sequence.session_calls(os.path.expanduser(args.sessions))
            by = sequence.score(sequence.run_all(calls, args.jobs))
            print(f"Your own sessions replayed in order, per Bash call, {len(calls)} transcripts (local; counts only)")
            if "mine" in by:
                print("\n".join(sequence.lines("all", by["mine"])))
            out["sets"]["mine_sequence"] = sequence.as_json(by)

    out["seconds"] = round(time.time() - started, 1)
    print(f"{out['seconds']} s")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1, sort_keys=True)
            f.write("\n")


if __name__ == "__main__":
    main()
