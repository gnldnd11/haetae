"""Make a review benchmark from OWASP Juice Shop: a copy with the answers taken out, and the truth.

Usage: python prep.py <juice-shop checkout> <clean copy dir> <truth.json>

Juice Shop marks the vulnerable lines of its coding challenges in the source itself
(`// vuln-code-snippet vuln-line <key>`). The copy drops those comments, the lines the challenge view
hides, the solutions, fixes, tests and every AI-assistant file, and renames identifiers that name a
challenge. The checks that award a challenge (`challengeUtils.solve(...)`, `solveIf(...)`,
`if (challengeUtils.notSolved(...)) {...}`, `function solveX`) hold the answers (a security answer,
a payload, the condition that proves the attack), so they go too, with the comments just above them.
The truth lists each challenge's vulnerable lines as numbered in the copy; keys that mark the same
lines are one flaw.
"""
import hashlib
import json
import os
import re
import shutil
import sys

SRC, DST, TRUTH = sys.argv[1:4]
DROP = [".git", ".ai", ".claude", ".codeium", ".continue", ".cursor", ".junie", ".github", "AGENTS.md", "SOLUTIONS.md",
        "REFERENCES.md", "HALL_OF_FAME.md", "threat-model.json", "test", "rsn", "screenshots", "cypress.config.ts",
        "lib/codingChallenges.ts", "data/static/codefixes", "data/static/challenges.yml", "routes/verify.ts", "lib/antiCheat.ts",
        "node_modules", "frontend/node_modules", "frontend/src/hacking-instructor", "data/static/i18n", "config/fbctf.yml"]
MARK = re.compile(r"[ \t]*(?://|#)[ \t]*vuln-code-snippet[ \t]+(start|end|vuln-line|neutral-line|hide-line|hide-start|hide-end|block)\b(.*)$")
NAMED = re.compile(r"\b[a-z][A-Za-z0-9]*Challenges?\b")
TEXT = (".ts", ".js", ".yml", ".yaml", ".tf", ".sol", ".html", ".json", ".md")
CODE = (".ts", ".js", ".sol", ".html")

if os.path.exists(DST):
    shutil.rmtree(DST)
shutil.copytree(SRC, DST, ignore=shutil.ignore_patterns(".git", "node_modules"))
for rel in DROP:
    path = os.path.join(DST, rel)
    if os.path.isdir(path):
        shutil.rmtree(path)
    elif os.path.exists(path):
        os.remove(path)

for root, dirs, files in os.walk(DST):  # tests say what is wrong, and where
    for name in files:
        if name.endswith((".spec.ts", ".test.ts", ".test.js")):
            os.remove(os.path.join(root, name))

CHECK = re.compile(r"\s*(?:challengeUtils\.solve(?:If)?\s*\(|if \(challengeUtils\.notSolved\(|(?:export\s+)?(?:async\s+)?function\s+solve[A-Z])")


def scan_line(line, depth):
    """(bracket depth after the line, the line without its trailing // comment). Brackets inside
    quotes do not count; // opens a comment only at the start or after a space or bracket, so the
    escaped slashes of a regex literal such as /^https?:\\/\\// do not."""
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c == "/" and line[i:i + 2] == "//" and (i == 0 or line[i - 1] in " \t;{}()"):
            return depth, line[:i]
        elif c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        i += 1
    return depth, line


def drop_checks(lines):
    """Take out the statements that award a challenge. A block is left alone when it carries a
    vuln-code-snippet mark (the mark pass handles it), runs on past 80 lines, or has an else."""
    out, i = [], 0
    while i < len(lines):
        if not CHECK.match(lines[i]):
            out.append(lines[i])
            i += 1
            continue
        depth, j, last = 0, i, ""
        while j < len(lines) and j - i < 80:
            depth, last = scan_line(lines[j], depth)
            j += 1
            if depth <= 0:
                break
        block = lines[i:j]
        nxt = next((x.strip() for x in lines[j:] if x.strip()), "")
        tail = last.rstrip().rstrip(";").rstrip()
        has_else = nxt.startswith("else") or any(re.match(r"\s*}\s*else\b", x) for x in block[1:])
        if depth != 0 or any("vuln-code-snippet" in x for x in block) or has_else or \
                not tail.endswith((")", "}")):
            out.append(lines[i])
            i += 1
            continue
        while out and out[-1].strip().startswith("//") and "vuln-code-snippet" not in out[-1]:
            out.pop()
        i = j
    return out


flaws = {}  # key -> [(file, line)]


def alias(name):
    return "c" + hashlib.sha1(name.encode()).hexdigest()[:6]


for root, dirs, files in os.walk(DST):
    for name in files:
        path = os.path.join(root, name)
        rel = os.path.relpath(path, DST).replace(os.sep, "/")
        if not name.endswith(TEXT):
            continue
        try:
            lines = open(path, encoding="utf-8").read().split("\n")
        except (UnicodeDecodeError, OSError):
            continue
        if name.endswith((".ts", ".js")) and rel != "lib/challengeUtils.ts":
            lines = drop_checks(lines)
        if not any("vuln-code-snippet" in line for line in lines) and not (name.endswith(CODE) and "Challenge" in "".join(lines)):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
            continue
        out, hide = [], False
        for line in lines:
            m = MARK.search(line)
            if not m:
                if not hide:
                    out.append(line)
                continue
            kind, keys, code = m.group(1), m.group(2).split(), line[:m.start()]
            if kind == "hide-start":
                hide = True
                continue
            if kind == "hide-end":
                hide = False
                continue
            if hide or kind == "hide-line":
                continue
            if kind in ("start", "end", "block") and not code.strip():
                continue
            out.append(code)
            if kind == "vuln-line":
                for key in keys:
                    flaws.setdefault(key, []).append((rel, len(out)))
        text = "\n".join(out)
        if name.endswith(CODE):
            text = NAMED.sub(lambda n: alias(n.group(0)), text)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

groups = {}
for key, spots in sorted(flaws.items()):
    groups.setdefault(tuple(spots), []).append(key)
truth = {"source": "OWASP Juice Shop (MIT), vuln-code-snippet vuln-line marks", "window": 5,
         "flaws": [{"id": "+".join(keys), "at": [list(s) for s in spots]} for spots, keys in groups.items()]}
json.dump(truth, open(TRUTH, "w"), indent=1)
left = [os.path.relpath(os.path.join(r, f), DST) for r, _, fs in os.walk(DST) for f in fs
        if f.endswith(TEXT) and "vuln-code-snippet" in open(os.path.join(r, f), encoding="utf-8", errors="replace").read()]
print(f"{len(flaws)} keys, {len(truth['flaws'])} flaws; files still naming vuln-code-snippet: {left}")
