"""Score /haetae:review on the cleaned Juice Shop.
Usage: python score.py <truth.json> <review.json>... [--out <score.json>] [--scope <path>...]

A flaw is found when a finding is in one of its files within `window` lines of a marked line.
Juice Shop gives no CWE, so only the place counts: read the matched titles before quoting a number,
since a finding can land on a marked line for another reason (results.md keeps what was dropped by
hand). Each finding counts for one flaw at most, and the pairing that finds the most flaws is used.

Two counts are printed. "marked" is every flaw the maintainers mark. "code flaws" leaves out the
puzzles that are not defects in code (hidden pages, leftover addresses on a list) and counts the
guessable security questions in one data file as the one design flaw they are.

A finding within the window of two flaws that matched only one of them is listed as "near two flaws": most often a
title that joins two flaws (0.6.11: "Review update has no ownership check and accepts operator objects as _id" held
forgedReview and noSqlReviews). The list is read from a saved review.json, so a run needs no new session to show it.

A run's .haetae/findings.json is what `haetae merge` saved: the same findings, with a line moved to where the
finding's own evidence is (0.7.8). run.sh scores it when it holds the review, and review.json otherwise.

--scope keeps only the flaws marked in those paths, for a run that reviewed part of the copy (run.sh with SCOPES=...).
It goes last, after the review files.

--out writes every flaw with found or missed and the finding that matched, for both counts, so a run's misses can
be read later without its transcripts. Keep that file next to the run's row in results.md.
"""
import json
import re
import sys

args = sys.argv[1:]
out = None
if "--out" in args:
    at = args.index("--out")
    out = args[at + 1]
    del args[at:at + 2]
scope = []
if "--scope" in args:
    at = args.index("--scope")
    scope = [p.strip("/").replace("\\", "/") for p in args[at + 1:]]
    del args[at:]
truth = json.load(open(args[0], encoding="utf-8"))
if scope:
    truth["flaws"] = [fl for fl in truth["flaws"]
                      if any(f == p or f.startswith(p + "/") for f, _ in fl["at"] for p in scope)]
    print(f"scope {' '.join(scope)}: {len(truth['flaws'])} marked flaws")
win = truth["window"]
findings = []
for path in args[1:]:
    try:
        # .haetae/findings.json also holds the pattern scan's leads; only the review's own findings count
        findings += [f for f in json.load(open(path, encoding="utf-8"))["findings"] if f.get("source", "review") == "review"]
    except (OSError, ValueError, KeyError):
        print(f"no findings in {path}")

PUZZLES = {"scoreBoardChallenge", "web3SandboxChallenge", "tokenSaleChallenge", "adminSectionChallenge",
           "redirectCryptoCurrencyChallenge"}


def where(f):
    loc = f.get("location") or {}
    file = re.sub(r"^(?:\./)+", "", str(loc.get("file", "")).replace("\\", "/"))
    m = re.match(r"\d+", str(loc.get("line") or 0))
    return file, int(m.group()) if m else 0


def near(f, flaw):
    file, line = where(f)
    return any((file == fl or file.endswith("/" + fl)) and abs(line - at) <= win for fl, at in flaw["at"])


def match(flaws):
    """Maximum matching between flaws and findings: {flaw index: finding index}."""
    cand = [[i for i, f in enumerate(findings) if near(f, flaw)] for flaw in flaws]
    owner = {}

    def take(k, seen):
        for i in cand[k]:
            if i not in seen:
                seen.add(i)
                if i not in owner or take(owner[i], seen):
                    owner[i] = k
                    return True
        return False

    for k in range(len(flaws)):
        take(k, set())
    return {k: i for i, k in owner.items()}


def code_flaws(flaws):
    out, questions = [], []
    for flaw in flaws:
        if set(flaw["id"].split("+")) <= PUZZLES:
            continue
        if all(f.endswith("securityQuestions.yml") for f, _ in flaw["at"]):
            questions += flaw["at"]
        else:
            out.append(flaw)
    if questions:
        out.append({"id": "securityQuestions", "at": questions})
    return out


def record(flaws, got):
    rows = []
    for k, flaw in enumerate(flaws):
        row = {"id": flaw["id"], "at": flaw["at"], "found": k in got}
        if k in got:
            f = findings[got[k]]
            file, line = where(f)
            row["finding"] = {"title": f.get("title"), "cwe": f.get("cwe"), "file": file, "line": line}
        rows.append(row)
    return rows


marked = truth["flaws"]
got = match(marked)
print(f"marked: found {len(got)}/{len(marked)}, findings {len(findings)}, not on a marked line {len(findings) - len(got)}")
for k, flaw in enumerate(marked):
    if k in got:
        f = findings[got[k]]
        print(f"  found  {flaw['id'][:48]:48} {f.get('cwe')} {f.get('severity')} {str(f.get('title'))[:70]}")
    else:
        print(f"  MISSED {flaw['id']}")
shared = []
for i, f in enumerate(findings):
    near_ids = [flaw["id"] for flaw in marked if near(f, flaw)]
    lost = [fid for k, fid in ((k, flaw["id"]) for k, flaw in enumerate(marked)) if fid in near_ids and k not in got]
    if len(near_ids) > 1 and lost:
        shared.append({"title": f.get("title"), "cwe": f.get("cwe"), "near": near_ids, "missed": lost})
if shared:
    print(f"near two flaws, one of them missed: {len(shared)}")
    for row in shared:
        print(f"  {str(row['title'])[:70]} ({row['cwe']}) near {', '.join(row['near'])}; missed {', '.join(row['missed'])}")
code = code_flaws(marked)
code_got = match(code)
print(f"code flaws: found {len(code_got)}/{len(code)}")
for k, flaw in enumerate(code):
    if k not in code_got:
        print(f"  MISSED {flaw['id']}")
if out:
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"window": win, "findings": len(findings), "near_two": shared,
                   "marked": record(marked, got), "code_flaws": record(code, code_got)}, fh, ensure_ascii=False, indent=1)
    print(f"per-flaw record: {out}")
