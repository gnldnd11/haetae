"""Pick the cases of the recent-CVE benchmark from GitHub's reviewed advisories, by a rule fixed before any run.

Usage: python make_cases.py <first day> <last day> [per ecosystem] > cases.json   (needs the gh CLI, signed in)

Juice Shop, NodeGoat and the OWASP Benchmark are public for years, so a model may know their flaws. These are flaws
whose advisories are recent. Their fix commits are often public months earlier (`fixed`, the fix's commit date), so a
model trained after that date may have seen the fix, though not the advisory. The rule, in order:

1. Reviewed advisories of severity high or critical, published in the window, for npm, pip, go and maven.
2. Exactly one GitHub commit among its references, the fix, with one parent, and at least one CWE.
3. The fix changes at most 40 files, of which 1 to 3 are source files that already existed (haetae's code
   extensions, not tests, docs, examples or vendored code), with at most 120 lines changed in them: a fix that
   points at a place, not a rewrite.
4. Per ecosystem, newest first, one advisory per repository, the first `per ecosystem` (default 3).

No case is dropped or swapped after this by hand. prep.py fetches the parent of each fix, the code as it was
before the fix, and marks the lines the fix changed.
"""
import json
import re
import subprocess
import sys

CODE_EXT = re.compile(r"\.(?:[cm]?[jt]sx?|py|rb|go|java|kt|php|cs|rs|scala|exs?)$")
NOT_SOURCE = re.compile(r"(^|/)(tests?|__tests__|specs?|testdata|fixtures?|e2e|docs?|examples?|samples?|vendor|third_party)/"
                        r"|[._-](test|spec)\.[a-z]+$|_test\.(go|py)$|(^|/)test_[^/]*\.py$|Tests?\.java$|\.d\.ts$|\.min\.js$",
                        re.I)
COMMIT = re.compile(r"https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})")
ECOSYSTEMS = ["npm", "pip", "go", "maven"]


def gh(path, **params):
    """A list endpoint, every page."""
    args = ["gh", "api", "-X", "GET", path, "--paginate", "--slurp"] + [f"-f{k}={v}" for k, v in params.items()]
    pages = json.loads(subprocess.run(args, check=True, capture_output=True, text=True).stdout)
    return [x for page in pages for x in page]


def gh_one(path):
    return json.loads(subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout)


def source_files(commit):
    return [f for f in commit.get("files") or []
            if CODE_EXT.search(f["filename"]) and not NOT_SOURCE.search(f["filename"]) and f["status"] != "added"]


def main():
    first, last = sys.argv[1], sys.argv[2]
    per = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    cases = []
    for eco in ECOSYSTEMS:
        found = []
        for sev in ("critical", "high"):
            found += gh("/advisories", type="reviewed", ecosystem=eco, severity=sev, published=f"{first}..{last}",
                        per_page=100)
        found.sort(key=lambda a: (a["published_at"], a["ghsa_id"]), reverse=True)
        repos, taken = set(), 0
        for adv in found:
            fixes = sorted({m.groups() for ref in adv.get("references") or [] for m in [COMMIT.match(ref)] if m})
            cwes = [c["cwe_id"] for c in adv.get("cwes") or []]
            if len(fixes) != 1 or not cwes or fixes[0][0].lower() in repos:
                continue
            repo, sha = fixes[0]
            try:
                commit = gh_one(f"repos/{repo}/commits/{sha}")
            except (subprocess.CalledProcessError, ValueError):
                continue
            src = source_files(commit)
            changed = sum(f["additions"] + f["deletions"] for f in src)
            if (len(commit.get("parents") or []) != 1 or len(commit.get("files") or []) > 40
                    or not 1 <= len(src) <= 3 or changed > 120 or any(f.get("patch") is None for f in src)):
                continue
            repos.add(repo.lower())
            cases.append({"id": adv["ghsa_id"], "cve": adv.get("cve_id"), "published": adv["published_at"][:10],
                          "ecosystem": eco, "severity": adv["severity"], "cwes": cwes, "summary": adv["summary"],
                          "repo": repo, "fix": commit["sha"], "parent": commit["parents"][0]["sha"],
                          "fixed": commit["commit"]["committer"]["date"][:10],
                          "files": [f["filename"] for f in src]})
            taken += 1
            if taken == per:
                break
    json.dump({"window": [first, last], "rule": "make_cases.py", "cases": cases}, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
