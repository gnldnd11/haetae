"""Weekly security watch. Prints a markdown report of what changed upstream.

Checks:
  1. gitleaks secret rules that are not in watch/secret-rules.txt (new secret formats)
  2. critical advisories published in the window for the watched ecosystems
  3. advisories of any severity for watched AI packages
  4. commits to the OWASP standards repositories in the window

Standard library only. Set GITHUB_TOKEN to raise the API rate limit.
Usage: python watch/watch.py [--out report.md]
Exit code: 0 always. The first line of the report is "NEW: <count>".
"""
import argparse
import datetime as dt
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
API = "https://api.github.com"


def get(url, raw=False):
    headers = {"User-Agent": "ai-secure-dev-watch", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith(API):
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
        body = r.read().decode("utf-8", errors="replace")
    return body if raw else json.loads(body)


def known_rules():
    ids = set()
    with open(os.path.join(HERE, "secret-rules.txt"), encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                ids.add(line.split()[0])
    return ids


def new_gitleaks_rules(cfg):
    toml = get(cfg["gitleaks_config"], raw=True)
    upstream = re.findall(r'^id\s*=\s*"([^"]+)"', toml, re.M)
    known = known_rules()
    return [i for i in upstream if i not in known]


def advisories(params):
    q = urllib.parse.urlencode({"type": "reviewed", "per_page": 100, **params})
    return get(f"{API}/advisories?{q}")


def fmt_adv(a):
    pkgs = sorted({v["package"]["name"] for v in a.get("vulnerabilities") or [] if v.get("package")})
    cwes = ", ".join(c["cwe_id"] for c in a.get("cwes") or []) or "-"
    return f"| [{a['ghsa_id']}]({a['html_url']}) | {a['severity']} | {', '.join(pkgs)[:60]} | {cwes} | {a['summary'][:90]} |"


def standards_changes(cfg, since):
    rows = []
    for repo, label in cfg["standards_repos"].items():
        try:
            commits = get(f"{API}/repos/{repo}/commits?since={since}T00:00:00Z&per_page=100")
        except urllib.error.HTTPError as e:
            rows.append(f"| {label} | error {e.code} | |")
            continue
        if commits:
            rows.append(f"| {label} | {len(commits)} commits | [{repo}](https://github.com/{repo}/commits) |")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    args = ap.parse_args()
    with open(os.path.join(HERE, "sources.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    since = (dt.date.today() - dt.timedelta(days=cfg["window_days"])).isoformat()

    sections, new = [], 0

    rules = new_gitleaks_rules(cfg)
    if rules:
        new += len(rules)
        sections.append(
            "## New secret formats (gitleaks)\n\nAdd a pattern and a test, then list the ID in `watch/secret-rules.txt`.\n\n"
            + "\n".join(f"- `{r}`" for r in rules)
        )

    crit = {}
    for eco in cfg["critical_ecosystems"]:
        for a in advisories({"severity": "critical", "ecosystem": eco, "published": f">={since}"}):
            crit[a["ghsa_id"]] = a
    if crit:
        new += len(crit)
        sections.append(
            f"## Critical advisories since {since}\n\nCheck whether a rule in `skills/secure-coding` or `security-reviewer` should cover the weakness class.\n\n"
            "| ID | Severity | Package | CWE | Summary |\n|---|---|---|---|---|\n"
            + "\n".join(fmt_adv(a) for a in crit.values())
        )

    ai = {}
    for pkg in cfg["ai_packages"]:
        for a in advisories({"affects": pkg, "published": f">={since}"}):
            ai[a["ghsa_id"]] = a
    if ai:
        new += len(ai)
        sections.append(
            f"## AI package advisories since {since}\n\nCheck whether `skills/ai-app-security` needs a new rule.\n\n"
            "| ID | Severity | Package | CWE | Summary |\n|---|---|---|---|---|\n"
            + "\n".join(fmt_adv(a) for a in ai.values())
        )

    std = standards_changes(cfg, since)
    if std:
        new += len(std)
        sections.append(
            f"## Standards repositories changed since {since}\n\nCheck for a new edition or renamed items, then update `skills/standards-map/mapping.md`.\n\n"
            "| Standard | Change | Link |\n|---|---|---|\n" + "\n".join(std)
        )

    report = f"NEW: {new}\n\n# Security watch {dt.date.today().isoformat()}\n\n" + (
        "\n\n".join(sections) if sections else "Nothing new."
    )
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(report + "\n")
    print(report)


if __name__ == "__main__":
    main()
