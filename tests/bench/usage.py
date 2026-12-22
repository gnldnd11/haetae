"""Which model answered each bench session, and how many tokens it used, read from the stream-json transcripts.

  python3 tests/bench/usage.py <transcript.jsonl or folder> ... [--expect MODEL]

A row per transcript: the models that sent responses (each response counted once, however many lines it streamed
in; Claude Code's own <synthetic> messages are left out), minutes, and the input, cache-read, cache-write and output
tokens of the session's last result, which counts subagents too. The result's num_turns is not shown: a session
started with a slash command reports 0. The dollar figure is Claude Code's own estimate: it is priced only for Claude models, so a row
whose cost basis is not "list" shows "-". A model the result bills that sent no response in the transcript (Claude
Code's background calls, such as its small model) is shown after "+ billed". With --expect, the exit status is 1 when a
transcript has no result (the session did not finish), an error result, no response from a model, a response from a
model whose id does not start with MODEL, or a billed model that does not start with MODEL or an --allow prefix. A run
on Claude's own models bills Claude Code's small model for background calls: pass --allow claude-haiku there.
"""
import argparse
import glob
import json
import os
import sys

SYNTHETIC = "<synthetic>"  # written by Claude Code itself, not by a model
TOKEN_FIELDS = ("inputTokens", "cacheReadInputTokens", "cacheCreationInputTokens", "outputTokens")


def read(path):
    """Return {models: {id: responses}, billed: {id: tokens}, error, minutes, tokens: [4 ints] or None, cost}."""
    seen, models, result = set(), {}, None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get("type") == "assistant":
                msg = d.get("message") or {}
                key = msg.get("id") or id(msg)
                model = msg.get("model") or "?"
                if key not in seen and model != SYNTHETIC:
                    seen.add(key)
                    models[model] = models.get(model, 0) + 1
            elif d.get("type") == "result":
                result = d
    row = {"models": models, "billed": {}, "error": False, "minutes": None, "tokens": None, "cost": None}
    if result:
        usage = result.get("modelUsage") or {}
        if not isinstance(usage, dict):
            usage = {}
        row["billed"] = {m: sum(int((u or {}).get(f) or 0) for f in TOKEN_FIELDS) for m, u in usage.items()}
        row["error"] = bool(result.get("is_error"))
        if isinstance(result.get("duration_ms"), (int, float)):
            row["minutes"] = result["duration_ms"] / 60000
        row["tokens"] = [sum(int((u or {}).get(f) or 0) for u in usage.values()) for f in TOKEN_FIELDS]
        bases = {(u or {}).get("costBasis", "list") for u in usage.values()}
        if usage and bases == {"list"}:
            row["cost"] = result.get("total_cost_usd")
    return row


def transcripts(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            out += sorted(glob.glob(os.path.join(p, "**", "*.jsonl"), recursive=True))
        else:
            out.append(p)
    return out


def shown(path):
    """The path relative to here when it is inside, else as given (also when it is on another drive on Windows)."""
    try:
        rel = os.path.relpath(path)
    except ValueError:
        return path
    return path if rel.startswith("..") else rel


def fmt_tokens(n):
    return f"{n / 1e6:.2f}M" if n >= 1e6 else f"{n / 1e3:.1f}k" if n >= 1e3 else str(n)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--expect", help="model id prefix every response and every billed model must have")
    ap.add_argument("--allow", action="append", default=[],
                    help="with --expect, a billed model prefix also accepted (repeatable), e.g. claude-haiku")
    args = ap.parse_args(argv)
    files = transcripts(args.paths)
    if not files:
        print("no transcripts found")
        return 1
    bad = 0
    total = [0, 0, 0, 0]
    print("transcript\tmodels (responses)\tminutes\tinput\tcache read\tcache write\toutput\tcost")
    for f in files:
        r = read(f)
        models = ", ".join(f"{m} ({n})" for m, n in sorted(r["models"].items())) or "none"
        extra = {m: n for m, n in r["billed"].items() if m not in r["models"]}
        if extra:
            models += " + billed " + ", ".join(f"{m} ({fmt_tokens(n)} tokens)" for m, n in sorted(extra.items()))
        missing = r["tokens"] is None
        flags = []
        if args.expect:
            ok = (args.expect,) + tuple(args.allow)
            if any(not m.startswith(args.expect) for m in r["models"]) or any(
                    not m.startswith(ok) for m in r["billed"]):
                flags.append("WRONG MODEL")
            if not r["models"]:
                flags.append("NO RESPONSE")
            if r["error"]:
                flags.append("ERROR")
            if flags or missing:
                bad += 1
        elif r["error"]:
            flags.append("ERROR")
        tok = r["tokens"] or [0, 0, 0, 0]
        total = [a + b for a, b in zip(total, tok)]
        cells = [shown(f), " ".join([models] + flags),
                 f"{r['minutes']:.1f}" if r["minutes"] is not None else "-"]
        cells += [fmt_tokens(n) for n in tok] if not missing else ["no result"] + ["-"] * 3
        cells.append(f"${r['cost']:.2f}" if isinstance(r["cost"], (int, float)) else "-")
        print("\t".join(cells))
    print("\t".join(["total", "", ""] + [fmt_tokens(n) for n in total] + [""]))
    if args.expect:
        print(f"{bad} of {len(files)} transcripts failed: another model, an error, no response or no result" if bad
              else f"every response came from {args.expect}*")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
