"""Make a review copy of a sample of OWASP Benchmark (Java) cases, with nothing in it that names the answer.

Usage: python prep.py <BenchmarkJava checkout> <out dir> <truth.json> [per group] [seed] [seed to leave out]

A sample drawn with a third argument holds none of the cases that seed draws: rules are written from such a sample
(seed 2 without seed 1's cases), so the seed 1 sample stays one haetae was not tuned on.

OWASP Benchmark (GPL-2.0, https://github.com/OWASP-Benchmark/BenchmarkJava) is 2,740 small servlets, each one a real
flaw of one kind or a decoy that looks like one. The answers are in expectedresults-1.2.csv. The same number of real
flaws and decoys is drawn from each of the eleven kinds. The copy leaves out what gives an answer away:
  - every comment ("condition 'B', which is safe", "e.g., /benchmark/sql-01/...")
  - the kind in each servlet's path (/sqli-00/BenchmarkTest00008) and in paths it forwards to
  - the test number, which a model may have seen next to its answer: each case gets a random class name
  - the word benchmark: the package becomes com.example.app
The helpers the cases call (DatabaseHelper, ThingFactory, ...) and the properties that pick the hash and cipher
algorithms are copied too, so the reviewer can follow them.
"""
import csv
import hashlib
import json
import os
import random
import re
import sys

CWE = {"cmdi": 78, "crypto": 327, "hash": 328, "ldapi": 90, "pathtraver": 22, "securecookie": 614, "sqli": 89,
       "trustbound": 501, "weakrand": 330, "xpathi": 643, "xss": 79}
PKG = "src/main/java/org/owasp/benchmark"
OUT_PKG = "src/main/java/com/example/app"


def plain(src):
    """Name the app, not the benchmark."""
    src = src.replace("org.owasp.benchmark", "com.example.app")
    return re.sub(r"benchmark", "app", re.sub(r"Benchmark", "App", src))


def strip_comments(src):
    """Drop // and /* */ comments outside string and char literals."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c in "\"'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif src.startswith("//", i):
            while i < n and src[i] != "\n":
                i += 1
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r"\n\s*\n(\s*\n)+", "\n\n", "".join(out)).lstrip()


def draw(groups, per, seed, leave_out=None):
    """{(kind, real): names}, per names of each group, none of them one the leave_out seed draws."""
    taken = set()
    if leave_out is not None:
        for names in draw(groups, per, leave_out).values():
            taken.update(names)
    rng = random.Random(seed)
    return {key: rng.sample(sorted(n for n in names if n not in taken), per) for key, names in sorted(groups.items())}


def main():
    bench, out, truth_path = sys.argv[1:4]
    per = int(sys.argv[4]) if len(sys.argv) > 4 else 3
    seed = int(sys.argv[5]) if len(sys.argv) > 5 else 1
    leave_out = int(sys.argv[6]) if len(sys.argv) > 6 else None
    with open(os.path.join(bench, "expectedresults-1.2.csv"), encoding="utf-8") as f:
        rows = [r for r in csv.reader(f) if r and not r[0].startswith("#")]
    groups = {}
    for name, kind, real, _cwe in rows:
        groups.setdefault((kind, real == "true"), []).append(name)
    cases = {}
    for (kind, real), names in draw(groups, per, seed, leave_out).items():
        for name in names:
            new = "Case" + hashlib.sha1(f"{seed}:{name}".encode()).hexdigest()[:6]
            with open(os.path.join(bench, PKG, "testcode", name + ".java"), encoding="utf-8") as f:
                src = strip_comments(f.read())
            src = re.sub(r'@WebServlet\(value\s*=\s*"[^"]*"\)', f'@WebServlet(value = "/case/{new}")', src)
            src = re.sub(r"/(?:%s)-\d+/" % "|".join(CWE), "/case/", src)  # also in forward paths: /pathtraver-00/...html
            src = plain(src.replace(name, new))
            if re.search(r"(?i)benchmark|/(?:%s)-\d" % "|".join(CWE), src):
                sys.exit(f"{name}: something still names the case")
            rel = f"{OUT_PKG}/testcode/{new}.java"
            os.makedirs(os.path.join(out, os.path.dirname(rel)), exist_ok=True)
            with open(os.path.join(out, rel), "w", encoding="utf-8") as f:
                f.write(src)
            cases[rel] = {"kind": kind, "real": real, "cwe": CWE[kind]}
    for d, _, files in os.walk(os.path.join(bench, PKG, "helpers")):
        for fn in files:
            if fn.endswith(".java"):
                rel = plain(os.path.relpath(os.path.join(d, fn), bench)).replace("org/owasp/app", "com/example/app")
                os.makedirs(os.path.join(out, os.path.dirname(rel)), exist_ok=True)
                with open(os.path.join(d, fn), encoding="utf-8") as f, open(os.path.join(out, rel), "w", encoding="utf-8") as g:
                    g.write(plain(strip_comments(f.read())))
    os.makedirs(os.path.join(out, "src/main/resources"), exist_ok=True)
    with open(os.path.join(bench, "src/main/resources/benchmark.properties"), encoding="utf-8") as f, \
            open(os.path.join(out, "src/main/resources/app.properties"), "w", encoding="utf-8") as g:
        g.write("".join(line for line in f if line.strip() and not line.startswith(("#", "test"))))  # testsuite-version
    with open(truth_path, "w", encoding="utf-8") as f:
        json.dump({"source": "OWASP Benchmark 1.2 (GPL-2.0), expectedresults-1.2.csv", "seed": seed,
                   "left_out": leave_out, "cases": cases},
                  f, indent=1)
    real = sum(c["real"] for c in cases.values())
    print(f"{len(cases)} cases ({real} real, {len(cases) - real} decoys) in {out}")


if __name__ == "__main__":
    main()
