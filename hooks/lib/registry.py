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


INDEX_VARS = ("NPM_CONFIG_REGISTRY", "npm_config_registry", "PIP_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX")
EXTRA_INDEX_VARS = ("PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_INDEX", "PIP_FIND_LINKS", "UV_FIND_LINKS")  # lists
CONFIG_FILE_VARS = ("NPM_CONFIG_USERCONFIG", "npm_config_userconfig", "PIP_CONFIG_FILE")
CONFIG_NAMES = (".npmrc", "pip.conf", "pip.ini", ".yarnrc.yml")
MACHINE_CONFIG_FILES = ("/etc/pip.conf", "/etc/xdg/pip/pip.conf", "/Library/Application Support/pip/pip.conf")
INDEX_SETTING = re.compile(r"(?:registry|index-url|npmRegistryServer)\s*[=:]\s*['\"]?(\S+)")  # extra-index-url too

# The rest of this block is for private_registry_near only; private_registry above (the install hooks) is unchanged.
NEAR_CONFIG_NAMES = CONFIG_NAMES + (".yarnrc",)
YARN1_SETTING = re.compile(r"""^\s*['"]?(?:@[^\s'"]+:)?registry['"]?\s+['"]?([^\s'"]+)""", re.M)  # registry "https://..."
# pip.conf: a value goes on over the lines after it indented deeper than its key (configparser), blank ones included.
PIP_SETTING = re.compile(r"^([ \t]*)(?:extra-index-url|index-url|find-links)[ \t]*[=:]([^\n]*(?:\n(?:[ \t]*\n)*\1[ \t]+\S[^\n]*)*)",
                         re.M | re.I)
PUBLIC_HOSTS = frozenset(("registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "pypi.python.org",
                          "files.pythonhosted.org"))  # depsources too


def _elsewhere(url):
    return "registry.npmjs.org" not in url and "pypi.org" not in url


def _file_points_elsewhere(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return False
    return any(_elsewhere(m.group(1)) for m in INDEX_SETTING.finditer(text))


def _index_vars_point_elsewhere():
    return any(os.environ.get(var) and _elsewhere(os.environ[var]) for var in INDEX_VARS)


def private_registry(cwd="."):
    """True when npm or pip is pointed at a non-public index; public lookups would mislead."""
    if _index_vars_point_elsewhere():
        return True
    return any(_file_points_elsewhere(os.path.join(cwd, fn)) for fn in CONFIG_NAMES)


def user_config_files():
    """npm, yarn and pip settings that apply in every project: the user's, the machine's and the active virtualenv's."""
    home = os.path.expanduser("~")
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    files = [os.path.join(home, ".npmrc"), os.path.join(home, ".yarnrc.yml"), os.path.join(home, ".yarnrc"), os.path.join(xdg, "pip", "pip.conf"),
             os.path.join(home, ".pip", "pip.conf"), os.path.join(home, "Library", "Application Support", "pip", "pip.conf")]
    files += MACHINE_CONFIG_FILES
    files += [os.path.join(os.environ[var], "pip", "pip.ini") for var in ("APPDATA", "ProgramData") if os.environ.get(var)]
    if os.environ.get("VIRTUAL_ENV"):
        files += [os.path.join(os.environ["VIRTUAL_ENV"], fn) for fn in ("pip.conf", "pip.ini")]
    return files + [os.environ[var] for var in CONFIG_FILE_VARS if os.environ.get(var)]


def private_registry_near(folders):
    """private_registry, wider, for the unasked dependency notice: extra indexes in the environment, the user's own
    npm, yarn and pip settings, and the settings files in each of folders (yarn 1's .yarnrc included). Nobody asked
    for that lookup, so any hint of a private index turns it off; private package names must not leave the machine.
    What lockfiles say about where their packages come from is depsources' part."""
    if any(_near_elsewhere(os.environ[var]) for var in INDEX_VARS if os.environ.get(var)):
        return True
    if any(_near_elsewhere(word) for var in EXTRA_INDEX_VARS for word in re.split(r"[\s,]+", os.environ.get(var, "")) if word):
        return True
    settings = user_config_files() + [os.path.join(d, fn) for d in folders for fn in NEAR_CONFIG_NAMES]
    return any(_near_file_points_elsewhere(path) for path in dict.fromkeys(settings))


def _near_elsewhere(value):
    """Any index but the public npm and PyPI ones, told by the host of the URL alone: a longer host or a path that
    holds pypi.org is elsewhere. So is a value without a host (a folder, a typo). uv's name=URL is read for the URL."""
    url = value.strip().strip("'\"")
    eq = url.find("=")
    if 0 <= eq < url.find("://"):
        url = url[eq + 1:]
    try:
        host = urllib.parse.urlsplit(url).hostname
    except ValueError:  # an odd port or bracket
        return True
    return (host or "") not in PUBLIC_HOSTS


def _near_file_points_elsewhere(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return False
    values = [m.group(1) for m in INDEX_SETTING.finditer(text)]
    if os.path.basename(path) == ".yarnrc":
        values += [m.group(1) for m in YARN1_SETTING.finditer(text)]
    values += [word for m in PIP_SETTING.finditer(text) for word in m.group(2).split()]
    return any(_near_elsewhere(v) for v in values)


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
