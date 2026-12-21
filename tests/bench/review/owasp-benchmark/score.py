"""Score /haetae:review on the OWASP Benchmark sample. Usage: python score.py <truth.json> <review.json or .haetae/findings.json>...

Each case is one servlet that either has a flaw of its kind or is a decoy that looks like one. A case counts as
flagged when a finding in its file names a CWE of its kind (a finding of another kind in the same file is not
counted either way, as in the Benchmark's own scoring). Printed: real flaws found, decoys flagged, and the
Benchmark score, which is the found rate minus the decoy rate (0 for a tool that guesses, 100 for a perfect one).
"""
import json
import re
import sys

KIND_CWES = {"cmdi": {77, 78}, "crypto": {326, 327}, "hash": {327, 328, 916}, "ldapi": {90}, "pathtraver": {22, 23, 36, 73},
             "securecookie": {614}, "sqli": {89, 564}, "trustbound": {501}, "weakrand": {330, 331, 338},
             "xpathi": {643}, "xss": {79, 80}}

truth = json.load(open(sys.argv[1], encoding="utf-8"))["cases"]
flagged = {}
for path in sys.argv[2:]:
    try:
        findings = json.load(open(path, encoding="utf-8"))["findings"]
    except (OSError, ValueError, KeyError):
        print(f"no findings in {path}")
        continue
    for f in findings:
        if f.get("source", "review") != "review":  # .haetae/findings.json also holds the scan's leads
            continue
        file = re.sub(r"^(?:\./)+", "", str((f.get("location") or {}).get("file", "")).replace("\\", "/"))
        cwe = re.search(r"\d+", str(f.get("cwe") or ""))
        for rel in truth:
            if file == rel or file.endswith("/" + rel) or rel.endswith("/" + file):
                if cwe and int(cwe.group()) in KIND_CWES[truth[rel]["kind"]]:
                    flagged[rel] = True

rows = {}
for rel, case in truth.items():
    r = rows.setdefault(case["kind"], [0, 0, 0, 0])  # found, real, flagged decoys, decoys
    hit = flagged.get(rel, False)
    if case["real"]:
        r[0] += hit
        r[1] += 1
    else:
        r[2] += hit
        r[3] += 1
tp, p, fp, n = (sum(r[i] for r in rows.values()) for i in range(4))
for kind, (a, b, c, d) in sorted(rows.items()):
    print(f"  {kind:13} found {a}/{b}  decoys flagged {c}/{d}")
print(f"real flaws found {tp}/{p}, decoys flagged {fp}/{n}, score {round(100 * (tp / p - fp / n))}")
