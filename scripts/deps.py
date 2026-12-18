"""Dependency check: read lockfiles and manifests, ask OSV.dev which versions have known vulnerabilities.

Standard library only. Network: api.osv.dev (package names and versions are sent, nothing else).
Set HAETAE_OFFLINE=1 to turn it off on closed networks.
"""
import json
import math
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

OSV = "https://api.osv.dev/v1"
TIMEOUT = 15
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".gradle", ".venv", "venv",
             "__pycache__", ".next", ".nuxt", "coverage", ".haetae", ".idea", ".vscode"}

# ------------------------------------------------------------------ parsing
# Each parser returns [(ecosystem, name, version, line, exact)].


def _line_of(text, needle, start=0):
    i = text.find(needle, start)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def parse_package_lock(text):
    out = []
    try:
        d = json.loads(text)
    except ValueError:
        return out
    pk = d.get("packages")
    if isinstance(pk, dict):
        for path, info in pk.items():
            if "node_modules/" not in path or not isinstance(info, dict) or not info.get("version") or info.get("link"):
                continue  # paths outside node_modules are the project's own workspaces
            name = info.get("name") or path.split("node_modules/")[-1]
            out.append(("npm", name, info["version"], _line_of(text, f'"{path}"'), True))
        return out

    def walk(deps):
        for name, info in (deps or {}).items():
            if isinstance(info, dict) and info.get("version") and not str(info["version"]).startswith(("file:", "git", "http")):
                out.append(("npm", name, info["version"], _line_of(text, f'"{name}"'), True))
                walk(info.get("dependencies"))
    walk(d.get("dependencies"))
    return out


def parse_yarn_lock(text):
    out = []
    for m in re.finditer(r'^"?((?:@[^/@\s"]+/)?[^@\s",]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:? "?([^"\s]+)"?', text, re.M):
        if "@workspace:" not in m.group(0).split("\n", 1)[0]:
            out.append(("npm", m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1, True))
    return out


def parse_pnpm_lock(text):
    out = []
    for m in re.finditer(r"^ {2}'?/?((?:@[^/@\s']+/)?[^@\s'(/]+)[@/](\d[^:\s'(]*)", text, re.M):
        out.append(("npm", m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1, True))
    return out


def parse_package_json(text):
    out = []
    try:
        d = json.loads(text)
    except ValueError:
        return out
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (d.get(key) or {}).items():
            m = re.fullmatch(r"[\^~=v]?\s*(\d+\.\d+\.\d+[\w.+-]*)", str(spec).strip())
            if m:
                out.append(("npm", name, m.group(1), _line_of(text, f'"{name}"'), not str(spec)[:1] in "^~"))
    return out


def parse_requirements(text):
    out = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(2), no, True))
    return out


def parse_toml_packages(eco):
    def parse(text):
        out = []
        for m in re.finditer(r'^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text, re.M):
            block = text[m.end():].split("[[package]]", 1)[0]
            source = re.search(r"^source\s*=\s*(.*)$", block, re.M)
            if eco == "crates.io" and not source:
                continue  # the project's own crates have no source
            if source and re.search(r"\b(?:editable|virtual|directory|path)\s*=", source.group(1)):
                continue
            out.append((eco, m.group(1), m.group(2), text.count("\n", 0, m.start()) + 2, True))
        return out
    return parse


def parse_pipfile_lock(text):
    out = []
    try:
        d = json.loads(text)
    except ValueError:
        return out
    for sec in ("default", "develop"):
        for name, info in (d.get(sec) or {}).items():
            v = str((info or {}).get("version", ""))
            if v.startswith("=="):
                out.append(("PyPI", name, v[2:], _line_of(text, f'"{name}"'), True))
    return out


def parse_pom(text):
    out = []
    pm = re.search(r"<properties>(.*?)</properties>", text, re.S)
    props = dict(re.findall(r"<([A-Za-z0-9_.-]+)>\s*([^<${}\s]+)\s*</\1>", pm.group(1))) if pm else {}
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        body = m.group(1)
        g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", body)
        a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", body)
        v = re.search(r"<version>\s*([^<\s]+)\s*</version>", body)
        if not (g and a and v):
            continue
        ver = v.group(1)
        ref = re.fullmatch(r"\$\{([^}]+)\}", ver)
        if ref:
            ver = props.get(ref.group(1), "")
        if ver and "$" not in ver:
            out.append(("Maven", f"{g.group(1)}:{a.group(1)}", ver, text.count("\n", 0, m.start()) + 1, True))
    return out


def parse_gradle(text):
    out = []
    for m in re.finditer(r"""["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):(\d[A-Za-z0-9_.+-]*)["']""", text):
        out.append(("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), text.count("\n", 0, m.start()) + 1, True))
    return out


def parse_go_mod(text):
    out = []
    for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+(v\d[^\s]*)", text, re.M):
        out.append(("Go", m.group(1), m.group(2).split("+")[0], text.count("\n", 0, m.start()) + 1, True))
    return out


def parse_gemfile_lock(text):
    out = []
    for m in re.finditer(r"^ {4}([A-Za-z0-9_.-]+) \(([0-9][^)\s-]*)[^)]*\)$", text, re.M):
        out.append(("RubyGems", m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1, True))
    return out


def parse_composer_lock(text):
    out = []
    try:
        d = json.loads(text)
    except ValueError:
        return out
    for sec in ("packages", "packages-dev"):
        for p in d.get(sec) or []:
            if p.get("name") and p.get("version"):
                out.append(("Packagist", p["name"], str(p["version"]).lstrip("v"), _line_of(text, f'"{p["name"]}"'), True))
    return out


PARSERS = {
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "package.json": parse_package_json,
    "Pipfile.lock": parse_pipfile_lock,
    "poetry.lock": parse_toml_packages("PyPI"),
    "uv.lock": parse_toml_packages("PyPI"),
    "Cargo.lock": parse_toml_packages("crates.io"),
    "pom.xml": parse_pom,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "go.mod": parse_go_mod,
    "Gemfile.lock": parse_gemfile_lock,
    "composer.lock": parse_composer_lock,
}
LOCKS_FOR = {"package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json")}


def parser_for(name):
    if name in PARSERS:
        return PARSERS[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements
    return None


def collect(root):
    """Return [(ecosystem, name, version, file, line, exact)], one per package version, lockfiles first."""
    seen, out = set(), []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(files, key=lambda n: (n == "package.json", n)):
            parse = parser_for(fn)
            if not parse:
                continue
            if any(lock in files for lock in LOCKS_FOR.get(fn, ())):
                continue
            path = os.path.join(dirpath, fn)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            rel = os.path.relpath(path, root).replace("\\", "/")
            for eco, name, ver, line, exact in parse(text):
                key = (eco, name.lower() if eco == "PyPI" else name, ver)
                if key not in seen:
                    seen.add(key)
                    out.append((eco, name, ver, rel, line, exact))
    return out


# ------------------------------------------------------------------ OSV


def _post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode())


def _get(url):
    with urllib.request.urlopen(url, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode())


def query(pkgs, post=_post, get=_get):
    """pkgs: [(eco, name, version, ...)]. Return {index: [vuln detail dicts]}."""
    hits = {}
    for start in range(0, len(pkgs), 500):
        chunk = pkgs[start:start + 500]
        todo = [(start + i, {"package": {"ecosystem": p[0], "name": p[1]}, "version": p[2]}) for i, p in enumerate(chunk)]
        while todo:
            res = post(f"{OSV}/querybatch", {"queries": [q for _, q in todo]})
            more = []
            for (idx, q), r in zip(todo, res.get("results", [])):
                r = r or {}
                ids = [v["id"] for v in r.get("vulns") or []]
                if ids:
                    hits.setdefault(idx, []).extend(ids)
                if r.get("next_page_token"):
                    more.append((idx, dict(q, page_token=r["next_page_token"])))
            todo = more
    all_ids = sorted({i for ids in hits.values() for i in ids})
    with ThreadPoolExecutor(8) as ex:
        details = dict(zip(all_ids, ex.map(lambda i: get(f"{OSV}/vulns/{i}"), all_ids)))
    return {k: [details[i] for i in ids] for k, ids in hits.items()}


def severity_of(v):
    s = str((v.get("database_specific") or {}).get("severity", "")).upper()
    if s in ("CRITICAL", "HIGH"):
        return "high"
    if s in ("MODERATE", "MEDIUM"):
        return "medium"
    if s == "LOW":
        return "low"
    for sev in v.get("severity") or []:
        score = cvss3_score(str(sev.get("score", "")))
        if score is not None:
            return "high" if score >= 7 else "medium" if score >= 4 else "low"
    return "medium"


def cvss3_score(vector):
    """CVSS 3.x base score from a vector string, or None."""
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p) if vector.startswith("CVSS:3") else {}
    try:
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0}[m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    raw = min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10)
    return math.ceil(raw * 10 - 1e-9) / 10


def fixed_versions(v, eco, name):
    out = []
    for aff in v.get("affected") or []:
        p = aff.get("package") or {}
        if p.get("ecosystem", "").split(":")[0] != eco or p.get("name", "").lower() != name.lower():
            continue
        for rng in aff.get("ranges") or []:
            out += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return sorted(set(out))


def advisory_label(v):
    cves = [a for a in v.get("aliases") or [] if a.startswith("CVE-")]
    return cves[0] if cves else v["id"]


SEV_RANK = {"high": 0, "medium": 1, "low": 2}


def findings(root, lang, post=_post, get=_get):
    """Return (findings, package_count)."""
    pkgs = collect(root)
    hits = query(pkgs, post, get) if pkgs else {}
    out = []
    for idx in sorted(hits, key=lambda k: (min(SEV_RANK[severity_of(v)] for v in hits[k]), pkgs[k][1])):
        eco, name, ver, rel, line, exact = pkgs[idx]
        vulns = sorted(hits[idx], key=lambda v: SEV_RANK[severity_of(v)])
        worst = severity_of(vulns[0])
        labels = [advisory_label(v) for v in vulns]
        summary = vulns[0].get("summary") or vulns[0].get("details", "")[:120]
        # Per advisory, the lowest fix above the current version (stays on the same release line
        # when that line got a patch); the target must satisfy all of them.
        above = [[f for f in fixed_versions(v, eco, name) if _vkey(f) > _vkey(ver)] for v in vulns]
        target = max((min(fs, key=_vkey) for fs in above if fs), key=_vkey, default=None)
        unfixed = sum(1 for fs in above if not fs)
        malicious = [v["id"] for v in vulns if v["id"].startswith("MAL-")]
        if malicious:
            worst = "high"
        if malicious and lang == "ko":
            title, fix = f"{name} {ver}: 악성 패키지", f"바로 지우고, 설치된 환경의 비밀값을 바꾸세요. 이름이 잘못됐거나 이 버전만 침해된 것일 수 있으니 확인하세요. ({malicious[0]})"
        elif malicious:
            title, fix = f"{name} {ver}: malicious package", f"Remove it now and rotate secrets on machines that installed it. Either the name is wrong or this release was hijacked; check which. ({malicious[0]})"
        elif lang == "ko":
            title = f"{name} {ver}: 취약점 {len(vulns)}개" + (f", {target} 이상 필요" if target else ", 고친 버전 없음")
            fix = f"{target} 이상으로 올리세요. ({', '.join(labels[:5])}{' …' if len(labels) > 5 else ''})" if target else "고쳐진 버전이 아직 없어요. 대체 패키지나 완화책을 검토하세요."
        else:
            title = f"{name} {ver}: {len(vulns)} vuln{'s' if len(vulns) > 1 else ''}" + (f", needs {target}+" if target else ", no fix yet")
            fix = f"Upgrade to {target} or later. ({', '.join(labels[:5])}{' …' if len(labels) > 5 else ''})" if target else "No fixed version yet. Consider a replacement or a mitigation."
        if target and unfixed and not malicious:
            fix += f" {unfixed}개는 고친 버전이 아직 없어요." if lang == "ko" else f" {unfixed} of them {'has' if unfixed == 1 else 'have'} no fixed version yet."
        out.append({
            "id": f"D-{len(out) + 1:02d}",
            "source": "deps",
            "severity": worst,
            "title": title,
            "description": summary,
            "location": {"file": rel, "line": line},
            "package": {"ecosystem": eco, "name": name, "version": ver, "exact": exact},
            "advisories": [{"id": v["id"], "label": advisory_label(v), "severity": severity_of(v),
                            "fixed": fixed_versions(v, eco, name), "summary": v.get("summary", "")} for v in vulns],
            "cwe": "CWE-1395",
            "owasp": "A03",
            "kisa": "K7-02",
            "confidence": "confirmed" if exact else "suspected",
            "status": "open",
            "fix": fix,
        })
    return out, len(pkgs)


def _vkey(v):
    """Sort key for versions. A pre-release (1.2.0-rc1) sorts before its release."""
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)", v)
    if not m:
        return ([], 0, v)
    nums = [int(x) for x in m.group(1).split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    pre = bool(re.match(r"[-._]?(?:a|b|rc|alpha|beta|dev|pre|m|snapshot|canary|next)[-._]?\d*", m.group(2), re.I))
    return (nums, 0 if pre else 1, m.group(2))
