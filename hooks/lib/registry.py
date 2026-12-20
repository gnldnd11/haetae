"""Check package names against the public registry before they are installed.

AI agents sometimes invent package names, and attackers register those names
("slopsquatting"). This looks each name up on npm or PyPI and reports names that do
not exist, packages with very few downloads, and pinned versions with known
vulnerabilities (OSV.dev).

Standard library only. Only package names and versions leave the machine.
Any network problem means "no information": the hook falls back to its plain question.
Set HAETAE_OFFLINE=1 to skip all lookups (closed networks, private registries).
"""
import json
import os
import re
import shlex
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 3
MAX_PACKAGES = 8
FEW_DOWNLOADS = 500  # per week

NPM_VERBS = re.compile(r"^(?:npm|pnpm|yarn|bun)$")
SPEC_SPLIT = re.compile(r"(===|==|>=|<=|~=|!=|>|<)")


def _npm_name(tok):
    """'@scope/pkg@1.2.3' -> ('@scope/pkg', '1.2.3'). None for paths, URLs, git."""
    if tok.startswith((".", "/", "~")) or ":" in tok or tok.endswith((".tgz", ".tar.gz")):
        return None
    if tok.startswith("@"):
        scope, _, rest = tok.partition("/")
        if not rest:
            return None
        name, _, ver = rest.partition("@")
        name = f"{scope}/{name}"
    else:
        name, _, ver = tok.partition("@")
        if "/" in name:  # github shorthand user/repo
            return None
    if not re.fullmatch(r"(?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+", name, re.I):
        return None
    return name, ver


def _pypi_name(tok):
    if tok.startswith((".", "/", "~")) or "://" in tok or tok.endswith((".whl", ".tar.gz", ".zip")) or "/" in tok:
        return None
    tok = re.sub(r"\[[^\]]*\]", "", tok)
    parts = SPEC_SPLIT.split(tok, 1)
    name = parts[0].strip()
    ver = parts[2].strip() if len(parts) == 3 and parts[1] in ("==", "===") else ""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        return None
    return name, ver


def parse_install(command):
    """Return [(ecosystem, name, version)] for npm/pnpm/yarn/bun and pip/uv/poetry installs."""
    from patterns import join_continued_lines, uncommented  # loaded here: the manifest hook needs no shell reading

    out = []
    try:  # npm install \ on one line and the names on the next is one command; a comment names no package
        command = uncommented(join_continued_lines(command))
    except Exception:  # the hook asks its plain question after this; it must not fail here  # noqa: BLE001
        command = command.replace("\\\n", "")
    for segment in re.split(r"&&|\|\||;|\n|\|", command):
        try:
            words = shlex.split(segment, posix=True)
        except ValueError:
            words = segment.split()
        words = [w for w in words if w not in ("sudo",)]
        while words and "=" in words[0] and not words[0].startswith("-"):
            words = words[1:]  # FOO=bar npm i x
        if len(words) < 3:
            continue
        tool = os.path.basename(words[0]).lower()
        if tool.startswith("python") and words[1:3] == ["-m", "pip"]:
            words = ["pip"] + words[3:]
            tool = "pip"
        args = []
        if NPM_VERBS.match(tool) and words[1] in ("i", "install", "add"):
            eco, args, pick = "npm", words[2:], _npm_name
        elif tool in ("pip", "pip3") and words[1] == "install":
            eco, args, pick = "PyPI", words[2:], _pypi_name
        elif tool == "uv" and (words[1] == "add" or words[1:3] == ["pip", "install"]):
            eco, args, pick = "PyPI", words[2:] if words[1] == "add" else words[3:], _pypi_name
        elif tool == "poetry" and words[1] == "add":
            eco, args, pick = "PyPI", words[2:], _pypi_name
        else:
            continue
        skip_next = False
        for w in args:
            if skip_next:
                skip_next = False
                continue
            if w.startswith("-"):
                # options that take a value
                if w in ("-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                         "--extra-index-url", "-t", "--target", "--registry", "--prefix", "-f", "--find-links",
                         "--tag", "-w", "--workspace", "--filter", "--group", "-G"):
                    skip_next = True
                if w.startswith(("--registry", "--index-url", "-i", "--extra-index-url")):
                    return []  # private registry: public lookups would be wrong
                continue
            got = pick(w)
            if got:
                out.append((eco, got[0], got[1]))
    return out[:MAX_PACKAGES]


def _fetch(url, data=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "haetae", "Accept": "application/json",
                                                          **({"Content-Type": "application/json"} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, OSError, ValueError):
        return None, None


def lookup(eco, name, ver, fetch=_fetch):
    """Return dict: exists (True/False/None), weekly (int/None), vulns ([ids]).

    Without a pinned version the latest release is looked up and checked, because that is what
    gets installed. Asking OSV about the bare name would also return malware advisories for
    single hijacked releases of well-known packages.
    """
    info = {"exists": None, "weekly": None, "vulns": []}
    if eco == "npm":
        meta = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@") + "/latest"
        stats = "https://api.npmjs.org/downloads/point/last-week/" + urllib.parse.quote(name, safe="@/")
    else:
        meta = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json"
        stats = f"https://pypistats.org/api/packages/{urllib.parse.quote(re.sub(r'[-_.]+', '-', name).lower())}/recent"
    with ThreadPoolExecutor(2) as ex:
        stats_job = ex.submit(fetch, stats)
        code, d = fetch(meta)
        info["exists"] = True if code == 200 else False if code == 404 else None
        if not info["exists"]:
            return info
        if not re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", ver or ""):
            d = d if isinstance(d, dict) else {}
            ver = d.get("version") if eco == "npm" else (d.get("info") or {}).get("version")
        if ver:
            code, d = fetch("https://api.osv.dev/v1/query",
                            json.dumps({"package": {"ecosystem": eco, "name": name}, "version": ver}).encode())
            if code == 200 and isinstance(d, dict):
                info["vulns"] = [v["id"] if v["id"].startswith("MAL-")
                                 else next((x for x in v.get("aliases") or [] if x.startswith("CVE-")), v["id"])
                                 for v in d.get("vulns") or []]
        code, d = stats_job.result()
        if code == 200 and isinstance(d, dict):
            info["weekly"] = d.get("downloads") if eco == "npm" else (d.get("data") or {}).get("last_week")
    return info


def private_registry(cwd="."):
    """True when npm or pip is pointed at a non-public index; public lookups would mislead."""
    for var in ("NPM_CONFIG_REGISTRY", "npm_config_registry", "PIP_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX"):
        if os.environ.get(var) and "registry.npmjs.org" not in os.environ[var] and "pypi.org" not in os.environ[var]:
            return True
    for fn in (".npmrc", "pip.conf", "pip.ini", ".yarnrc.yml"):
        try:
            with open(os.path.join(cwd, fn), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        for m in re.finditer(r"(?:registry|index-url|npmRegistryServer)\s*[=:]\s*['\"]?(\S+)", text):
            if "registry.npmjs.org" not in m.group(1) and "pypi.org" not in m.group(1):
                return True
    return False


def added_in_manifest(filename, old, new):
    """Packages present in new manifest text but not in old: [(eco, name, version)]."""
    def names(text):
        if filename == "package.json":
            return {(m.group(1), re.sub(r"^[\^~=v]+", "", m.group(2)) if re.fullmatch(r"[\^~=v]*\d[\w.+-]*", m.group(2)) else "")
                    for m in re.finditer(r'"((?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+)"\s*:\s*"([^"]*)"', text, re.I)
                    if not m.group(1) in ("name", "version", "description", "main", "license", "type", "author", "private")}
        out = set()
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line and not line.startswith("-"):
                got = _pypi_name(line.replace(" ", ""))
                if got:
                    out.add(got)
        return out
    eco = "npm" if filename == "package.json" else "PyPI"
    before = {n.lower() for n, _ in names(old)}
    return [(eco, n, v) for n, v in sorted(names(new)) if n.lower() not in before][:MAX_PACKAGES]


def check(command, fetch=_fetch):
    """Return (notes, worst) for a shell command. worst is 'malicious', 'missing', 'risky' or None."""
    return check_packages(parse_install(command), fetch)


def check_packages(pkgs, fetch=_fetch):
    if os.environ.get("HAETAE_OFFLINE") == "1" or private_registry():
        return [], None
    if not pkgs:
        return [], None
    with ThreadPoolExecutor(len(pkgs)) as ex:
        infos = list(ex.map(lambda p: lookup(*p, fetch=fetch), pkgs))
    notes, worst = [], None
    for (eco, name, ver), info in zip(pkgs, infos):
        label = (f"{name}=={ver}" if eco == "PyPI" else f"{name}@{ver}") if ver else name
        if info["exists"] is False:
            notes.append(f"{label} does not exist on {eco}. The name may be made up; an attacker can register it later (slopsquatting).")
            worst = worst if worst == "malicious" else "missing"
            continue
        mal = [v for v in info["vulns"] if v.startswith("MAL-")]
        if mal:
            notes.append(f"{label} is a known malicious package ({', '.join(mal[:3])}). Do not install it: the name may be a typo of a real package, or this release was hijacked.")
            worst = "malicious"
            continue
        if info["vulns"]:
            notes.append(f"{label} has {len(info['vulns'])} known vulnerabilit{'y' if len(info['vulns']) == 1 else 'ies'} ({', '.join(info['vulns'][:3])}).")
            worst = worst or "risky"
        if isinstance(info["weekly"], int) and info["weekly"] < FEW_DOWNLOADS:
            notes.append(f"{name} has only {info['weekly']} downloads in the last week. Check that it is the package you meant.")
            worst = worst or "risky"
    return notes, worst
