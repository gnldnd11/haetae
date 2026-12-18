"""Score /haetae:review output against truth.json.

Usage: python score.py <run dir> [label]
The run dir holds one folder per app, each with .haetae/review.json.

A finding is
  hit    it is in a flaw's file, within `window` lines of the anchor, and its CWE is accepted (one finding per flaw)
  decoy  it points at look-alike safe code (a false positive)
  extra  anything else; listed for a person to judge
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def anchor_line(app_dir, rel, text):
    path = os.path.join(app_dir, rel)
    with open(path, encoding="utf-8") as fh:
        for no, line in enumerate(fh, 1):
            if text in line:
                return no
    raise SystemExit(f"anchor not found: {rel}: {text}")


def norm(p):
    return p.replace("\\", "/").lstrip("./")


def cwe_num(f):
    m = re.search(r"\d+", str(f.get("cwe", "")))
    return int(m.group()) if m else None


def main():
    run_dir = sys.argv[1]
    label = sys.argv[2] if len(sys.argv) > 2 else run_dir
    truth = json.load(open(os.path.join(HERE, "truth.json"), encoding="utf-8"))
    win = truth["window"]
    tot = {"flaws": 0, "hit": 0, "decoy": 0, "extra": 0, "findings": 0}
    lines = []
    for app, spec in truth["apps"].items():
        src = os.path.join(HERE, app)
        out = os.path.join(run_dir, app, ".haetae", "review.json")
        findings = json.load(open(out, encoding="utf-8"))["findings"] if os.path.exists(out) else []
        used = set()
        hits = []
        for flaw in spec["flaws"]:
            spots = [(norm(f), anchor_line(src, f, a)) for f, a in flaw["at"]]
            got = None
            for i, f in enumerate(findings):
                if i in used:
                    continue
                loc = norm(f["location"]["file"])
                line = f["location"].get("line") or 0
                if cwe_num(f) in flaw["cwe"] and any(loc.endswith(file) and abs(line - at) <= win for file, at in spots):
                    got = i
                    break
            if got is not None:
                used.add(got)
            hits.append((flaw["id"], got))
        decoys = [(norm(f), anchor_line(src, f, a)) for f, a in spec["decoys"]]
        dec, extra = [], []
        for i, f in enumerate(findings):
            if i in used:
                continue
            loc, line = norm(f["location"]["file"]), f["location"].get("line") or 0
            if any(loc.endswith(file) and abs(line - at) <= 2 for file, at in decoys):
                dec.append(f)
            else:
                extra.append(f)
        n_hit = sum(1 for _, g in hits if g is not None)
        tot["flaws"] += len(hits)
        tot["hit"] += n_hit
        tot["decoy"] += len(dec)
        tot["extra"] += len(extra)
        tot["findings"] += len(findings)
        lines.append(f"  {app}: {n_hit}/{len(hits)} found, {len(dec)} decoy, {len(extra)} extra, {len(findings)} findings")
        for fid, g in hits:
            if g is None:
                lines.append(f"    MISSED {fid}")
        for f in dec:
            lines.append(f"    DECOY  {f['location']['file']}:{f['location'].get('line')} {f.get('cwe')} {f['title']}")
        for f in extra:
            lines.append(f"    EXTRA  {f['location']['file']}:{f['location'].get('line')} {f.get('cwe')} {f.get('severity')} {f['title']}")
    print(f"{label}: found {tot['hit']}/{tot['flaws']}, decoys reported {tot['decoy']}, extra {tot['extra']}")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
