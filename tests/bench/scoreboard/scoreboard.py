"""One score per reviewer, from the runs of every test set. Usage: python scoreboard.py [scores.json] [--all] [--lang ko]

A row is a model with or without a tool (haetae, Semgrep, /security-review ...), or a tool with no model. Each test set
gives a row a score of up to 100, the mean over the row's runs:
  recent     recall on flaws from advisories published days to weeks before the run (read against each advisory by
             hand)
  benchmark  OWASP Benchmark score, TPR - FPR, as the Benchmark scores it (below 0 when more decoys are flagged than
             flaws found)
  juice      recall on OWASP Juice Shop's marked code flaws
  nodegoat   recall on OWASP NodeGoat's marked flaws
The total weighs them 50, 30, 10 and 10 and is left out while a row lacks a set: a missing set is not a zero.
Without --all, a tool shows only its latest version, and runs of a draft wording (marked "draft") are left out.
Below the table, each tool is set against the same model without it; no significance test is run.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WEIGHTS = {"recent": 50, "benchmark": 30, "juice": 10, "nodegoat": 10}
L = {
    "ko": {"row": "검토자", "recent": "최신 결함 탐지율", "benchmark": "OWASP Benchmark 점수",
           "juice": "OWASP Juice Shop 탐지율", "nodegoat": "OWASP NodeGoat 탐지율", "total": "종합 점수",
           "weight": "가중치 {w}", "none": "측정 안 함", "precision": "정밀도",
           "notes": ["탐지율 = 찾은 결함 수 / 표본 결함 수. 괄호는 (찾은 수/표본 수, n = 측정 횟수), n 이 2 이상이면 "
                     "평균과 범위.",
                     "OWASP Benchmark 점수 = TPR - FPR (Benchmark 공식 채점). 표본: 실제 결함 {real}건, 결함이 아닌 사례 "
                     "{decoys}건. 정밀도 = 맞게 짚은 수 / 짚은 수, 측정마다 구해 평균.",
                     "종합 점수 = 가중 평균. 한 항목이라도 측정이 없으면 비운다."],
           "versus": "{a} 대 {b}: 종합 {d:+.1f}점 (항목별 최소 측정 횟수 {na} 대 {nb}, 통계 검정 전)"},
    "en": {"row": "Reviewer", "recent": "Recent-flaw recall", "benchmark": "OWASP Benchmark score",
           "juice": "OWASP Juice Shop recall", "nodegoat": "OWASP NodeGoat recall", "total": "Weighted score",
           "weight": "weight {w}", "none": "not run", "precision": "precision",
           "notes": ["Recall = flaws found / flaws in the set. In brackets (found/in the set, n = runs); for n of 2 or "
                     "more, the mean and the range.",
                     "OWASP Benchmark score = TPR - FPR, as the Benchmark scores it. Sample: {real} real flaws and "
                     "{decoys} cases that are not flaws. Precision = right flags / all flags, the mean of each run's.",
                     "Weighted score = the weighted mean, left out while any set has no run."],
           "versus": "{a} against {b}: {d:+.1f} points (fewest runs in a set {na} against {nb}; no significance "
                     "test yet)"},
}


def version_key(v):
    return tuple(int(p) if p.isdigit() else 0 for p in str(v or "0").split("."))


def row_key(run):
    return (run.get("model") or "", run.get("tool") or "", run.get("version") or "", run.get("draft") or "")


def row_label(key):
    model, tool, version, draft = key
    if not tool:
        return model
    name = f"{tool} {version} {draft}".strip()
    return f"{model} + {name}" if model else name


def mean(values):
    return sum(values) / len(values)


def counts(values, of, n):
    lo, hi = min(values), max(values)
    found = str(lo) if lo == hi else f"{lo}~{hi}"
    return f"{found}/{of}, n={n}"


def cell(runs, kind, sets, lang):
    """(score 0-100 or None, the text shown, number of runs)."""
    t = L[lang]
    rs = [r for r in runs if r["set"] == kind]
    if not rs:
        return None, t["none"], 0
    if kind == "benchmark":
        real, decoys = sets[kind]["real"], sets[kind]["decoys"]
        tpr = mean([100 * r["found"] / real for r in rs])
        fpr = mean([100 * r["decoys"] / decoys for r in rs])
        flagged = [r for r in rs if r["found"] + r["decoys"]]
        parts = [f"TPR {tpr:.1f}%", f"FPR {fpr:.1f}%"]
        if flagged:
            precision = mean([100 * r["found"] / (r["found"] + r["decoys"]) for r in flagged])
            parts.append(f"{t['precision']} {precision:.1f}%")
        parts.append(f"n={len(rs)}")
        return tpr - fpr, f"{tpr - fpr:.1f} ({', '.join(parts)})", len(rs)
    total = sets[kind]["total"]
    score = mean([100 * r["found"] / total for r in rs])
    return score, f"{score:.1f}% ({counts([r['found'] for r in rs], total, len(rs))})", len(rs)


def board(data, show_all=False, lang="en"):
    """Rows of (key, label, {set: (score, text, runs)}, total or None), best total first, rows with gaps after."""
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
        total = (sum(WEIGHTS[k] * cells[k][0] for k in WEIGHTS) / sum(WEIGHTS.values())
                 if all(cells[k][0] is not None for k in WEIGHTS) else None)
        out.append((key, row_label(key), cells, total))
    out.sort(key=lambda r: (r[3] is None, -(r[3] or 0), r[1]))
    return out


def fewest_runs(cells):
    return min(runs for _, _, runs in cells.values())


def versus(rows, lang="en"):
    """A line for each tool row with a total, set against the same model with no tool."""
    t = L[lang]
    plain = {key[0]: (label, cells, total) for key, label, cells, total in rows if key[0] and not key[1]}
    lines = []
    for key, label, cells, total in rows:
        base = plain.get(key[0])
        if not key[1] or total is None or base is None or base[2] is None:
            continue
        lines.append(t["versus"].format(a=label, b=base[0], d=total - base[2],
                                        na=fewest_runs(cells), nb=fewest_runs(base[1])))
    return lines


def markdown(rows, lang="en"):
    t = L[lang]
    head = [t["row"]] + [f"{t[k]} ({t['weight'].format(w=w)})" for k, w in WEIGHTS.items()] + [t["total"]]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for _, label, cells, total in rows:
        cols = [label] + [cells[kind][1] for kind in WEIGHTS] + ["" if total is None else f"{total:.1f}"]
        lines.append("| " + " | ".join(cols) + " |")
    return "\n".join(lines)


def main(argv):
    at = argv.index("--lang") if "--lang" in argv[:-1] else None
    lang = "ko" if at is not None and argv[at + 1] == "ko" else "en"
    paths = [a for a in argv if a.endswith(".json")]
    with open(paths[0] if paths else os.path.join(HERE, "scores.json"), encoding="utf-8") as f:
        data = json.load(f)
    rows = board(data, "--all" in argv, lang)
    print(markdown(rows, lang))
    print()
    benchmark = data["sets"].get("benchmark", {})
    for note in L[lang]["notes"]:
        print("- " + note.format(real=benchmark.get("real", 0), decoys=benchmark.get("decoys", 0)))
    for line in versus(rows, lang):
        print("- " + line)


if __name__ == "__main__":
    main(sys.argv[1:])
