"""One score per reviewer, from the runs of every test set. Usage: python scoreboard.py [scores.json] [--all] [--lang ko]

A row is a model with or without a tool (haetae, Semgrep, /security-review ...), or a tool with no model. Each test set
gives a row a score of up to 100 (the Benchmark's goes below 0 when more decoys are flagged than flaws found), the
average over the row's runs:
  recent     flaws from advisories published days to weeks before the run, found out of the set (read against each
             advisory by hand)
  benchmark  OWASP Benchmark: share of real flaws found minus share of decoys flagged, as the Benchmark scores it
  apps       Juice Shop and NodeGoat: share of the marked flaws found, the two apps averaged
The total weighs them 50, 30 and 20 and is left out while a row lacks a set: a missing set is not a zero.
Without --all, a tool shows only its latest version, and runs of a draft wording (marked "draft") are left out.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WEIGHTS = {"recent": 50, "benchmark": 30, "apps": 20}
APPS = ("juice", "nodegoat")
L = {
    "ko": {"row": "검토자", "recent": "최근 결함", "benchmark": "Benchmark", "apps": "취약 앱", "total": "종합",
           "of": "{t}개 중 {f}개", "runs": "{n}회", "run": "1회", "none": "안 잼", "decoys": "멀쩡한 {t}개 중 {d}개 잘못 짚음",
           "alone": "혼자"},
    "en": {"row": "Reviewer", "recent": "Recent flaws", "benchmark": "Benchmark", "apps": "Vulnerable apps",
           "total": "Total", "of": "{f} of {t}", "runs": "{n} runs", "run": "1 run", "none": "not run",
           "decoys": "{d} of {t} decoys flagged", "alone": "alone"},
}


def version_key(v):
    return tuple(int(p) if p.isdigit() else 0 for p in str(v or "0").split("."))


def row_key(run):
    return (run.get("model") or "", run.get("tool") or "", run.get("version") or "", run.get("draft") or "")


def row_label(key, lang):
    model, tool, version, draft = key
    if not tool:
        return f"{model} {L[lang]['alone']}"
    name = f"{tool} {version} {draft}".strip()
    return f"{model} + {name}" if model else name


def spread(values, fmt):
    lo, hi = min(values), max(values)
    return fmt(lo) if lo == hi else f"{fmt(lo)}~{fmt(hi)}"


def runs_note(t, n):
    return t["run"] if n == 1 else t["runs"].format(n=n)


def cell(runs, kind, sets, lang):
    """(score 0-100 or None, the counts behind it)."""
    t = L[lang]
    if kind == "recent":
        rs = [r for r in runs if r["set"] == "recent"]
        if not rs:
            return None, t["none"]
        total = sets["recent"]["total"]
        score = sum(100 * r["found"] / total for r in rs) / len(rs)
        found = spread([r["found"] for r in rs], str)
        return score, f"{t['of'].format(t=total, f=found)}, {runs_note(t, len(rs))}"
    if kind == "benchmark":
        rs = [r for r in runs if r["set"] == "benchmark"]
        if not rs:
            return None, t["none"]
        real, decoys = sets["benchmark"]["real"], sets["benchmark"]["decoys"]
        score = sum(100 * (r["found"] / real - r["decoys"] / decoys) for r in rs) / len(rs)
        found = spread([r["found"] for r in rs], str)
        flagged = spread([r["decoys"] for r in rs], str)
        return score, (f"{t['of'].format(t=real, f=found)}, {t['decoys'].format(t=decoys, d=flagged)}, "
                       f"{runs_note(t, len(rs))}")
    parts, notes = [], []
    for app in APPS:
        rs = [r for r in runs if r["set"] == app]
        if not rs:
            notes.append(f"{app} {t['none']}")
            continue
        total = sets[app]["total"]
        parts.append(sum(100 * r["found"] / total for r in rs) / len(rs))
        notes.append(f"{app} {t['of'].format(t=total, f=spread([r['found'] for r in rs], str))}")
    if not parts:
        return None, t["none"]
    return (sum(parts) / len(parts) if len(parts) == len(APPS) else None), ", ".join(notes)


def board(data, show_all=False, lang="en"):
    """Rows of (label, {set: (score, note)}, total or None), best total first, rows with gaps after."""
    sets = data["sets"]
    rows = {}
    for run in data["runs"]:
        rows.setdefault(row_key(run), []).append(run)
    if not show_all:
        rows = {k: v for k, v in rows.items() if not k[3]}
        latest = {}
        for model, tool, version, _ in rows:
            if tool:
                k = (model, tool)
                latest[k] = max(latest.get(k, version), version, key=version_key)
        rows = {k: v for k, v in rows.items() if not k[1] or latest[(k[0], k[1])] == k[2]}
    out = []
    for key, runs in rows.items():
        cells = {kind: cell(runs, kind, sets, lang) for kind in WEIGHTS}
        scored = [kind for kind in WEIGHTS if cells[kind][0] is not None]
        total = (sum(WEIGHTS[k] * cells[k][0] for k in WEIGHTS) / sum(WEIGHTS.values())
                 if len(scored) == len(WEIGHTS) else None)
        out.append((row_label(key, lang), cells, total))
    out.sort(key=lambda r: (r[2] is None, -(r[2] or 0), r[0]))
    return out


def markdown(rows, lang="en"):
    t = L[lang]
    head = [t["row"]] + [f"{t[k]} ({w})" for k, w in WEIGHTS.items()] + [t["total"]]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for label, cells, total in rows:
        cols = [label]
        for kind in WEIGHTS:
            score, note = cells[kind]
            cols.append(note if score is None else f"{score:.0f} ({note})")
        cols.append("" if total is None else f"{total:.0f}")
        lines.append("| " + " | ".join(cols) + " |")
    return "\n".join(lines)


def main(argv):
    at = argv.index("--lang") if "--lang" in argv[:-1] else None
    lang = "ko" if at is not None and argv[at + 1] == "ko" else "en"
    paths = [a for a in argv if a.endswith(".json")]
    with open(paths[0] if paths else os.path.join(HERE, "scores.json"), encoding="utf-8") as f:
        data = json.load(f)
    print(markdown(board(data, "--all" in argv, lang), lang))


if __name__ == "__main__":
    main(sys.argv[1:])
