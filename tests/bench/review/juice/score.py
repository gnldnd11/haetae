"""Score /haetae:review on the cleaned Juice Shop. Usage: python score.py <truth.json> <review.json>...

A flaw is found when a finding is in one of its files within `window` lines of a marked line.
Juice Shop gives no CWE, so only the place counts: read the matched titles before quoting a number,
since a finding can land on a marked line for another reason (results.md keeps what was dropped by
hand). Each finding counts for one flaw at most, and the pairing that finds the most flaws is used.

Two counts are printed. "marked" is every flaw the maintainers mark. "code flaws" leaves out the
puzzles that are not defects in code (hidden pages, leftover addresses on a list) and counts the
guessable security questions in one data file as the one design flaw they are.
"""
import json
import re
import sys

truth = json.load(open(sys.argv[1], encoding="utf-8"))
win = truth["window"]
findings = []
for path in sys.argv[2:]:
    try:
        findings += json.load(open(path, encoding="utf-8"))["findings"]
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


marked = truth["flaws"]
got = match(marked)
print(f"marked: found {len(got)}/{len(marked)}, findings {len(findings)}, not on a marked line {len(findings) - len(got)}")
for k, flaw in enumerate(marked):
    if k in got:
        f = findings[got[k]]
        print(f"  found  {flaw['id'][:48]:48} {f.get('cwe')} {f.get('severity')} {str(f.get('title'))[:70]}")
    else:
        print(f"  MISSED {flaw['id']}")
code = code_flaws(marked)
print(f"code flaws: found {len(match(code))}/{len(code)}")
