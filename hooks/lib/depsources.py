"""Where the packages of a project come from, for the unasked dependency notice (depnotice).

A lockfile says where it fetched each package, and classify() gives one of three answers:
  public    the public npm or PyPI registry, or no source given: the package may be sent to OSV.dev
  withhold  git, a code host (CODE_HOSTS) or a local path: this package is left out by name, the rest are sent
  off       any other host, taken for a private registry: nothing of the project is sent
A Maven dependency with a systemPath, a Go module that go.mod replaces with a local folder and a crate from git
are withheld too. Maven and Gradle packages are all left out when Maven or Gradle is set to fetch from a repository
of its own (~/.m2/settings.xml, .mvn/maven.config, a pom.xml's repositories, a Gradle maven { url }), Go modules
all when GOPROXY names a proxy of its own, and those that GOPRIVATE, GONOPROXY or GONOSUMDB names, crates all when
Cargo.lock names a registry other than crates.io. RubyGems and Composer sources are not read.

Standard library only. A file that cannot be read says nothing; deps.packages_in reads nothing from it either.
"""
import glob
import json
import os
import re
import sys
import urllib.parse

from registry import PUBLIC_HOSTS

PUBLIC, WITHHOLD, OFF = "public", "withhold", "off"
CODE_HOSTS = frozenset(("github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"))
GIT_PREFIXES = ("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:", "gist:", "ssh:")
LOCAL_PREFIXES = ("file:", "link:", "portal:", "workspace:", "exec:")
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
DRIVE = re.compile(r"[A-Za-z]:[\\/]")
SCP_LIKE = re.compile(r"[\w.-]+@[\w.-]+:")  # user@host:path, git over ssh
VERSION = re.compile(r"\d[\w.+-]*")

REQUIREMENTS_INDEX = re.compile(r"^\s*(?:-i|--index-url|--extra-index-url|-f|--find-links)(?:\s*=\s*|\s+)['\"]?([^\s'\"]+)", re.M)
YARN_ENTRY = re.compile(r"^(\S[^\n]*):\n((?:[ \t]+[^\n]*(?:\n|$))*)", re.M)
YARN_NAME = re.compile(r'^((?:@[^/@\s"]+/)?[^@\s",]+)@')  # the name deps.parse_yarn_lock reads
YARN_SOURCE = re.compile(r'^[ \t]+(resolved|resolution:)[ \t]+"?([^"\s]+)"?', re.M)
PNPM_ENTRY = re.compile(r"^ {2}(\S[^\n]*):[ \t]*\n((?: {3}[^\n]*(?:\n|$))*)", re.M)
PNPM_NAME = re.compile(r"^'?/?((?:@[^/@\s']+/)?[^@\s'(/]+)[@/]")  # the name deps.parse_pnpm_lock reads
PNPM_RESOLUTION = re.compile(r"^( +)resolution:([^\n]*(?:\n\1 [^\n]*)*)", re.M)
PNPM_FIELD = re.compile(r"(?<![\w-])(tarball|repo|directory|type):\s*['\"]?([^\s,}'\"]+)")
TOML_PACKAGE = re.compile(r"^\[\[package\]\][ \t]*$", re.M)
TOML_NAME = re.compile(r'^name\s*=\s*"([^"]+)"', re.M)
TOML_STRING = re.compile(r'\b([A-Za-z_-]+)\s*=\s*"([^"]*)"')
UV_SOURCE = re.compile(r"^source\s*=\s*\{([^}\n]*)\}", re.M)
POETRY_SOURCE = re.compile(r"^\[package\.source\][ \t]*\n((?:[^\[\n][^\n]*(?:\n|$)|\n)*)", re.M)
PIPFILE_VCS = ("git", "hg", "svn", "bzr", "path")
CRATES_IO = frozenset(("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"))
CARGO_SOURCE = re.compile(r"^source\s*=\s*(.*)$", re.M)  # as deps.parse_toml_packages reads it

# Public Maven repositories, for pom.xml and Gradle alike. Not maven.pkg.jetbrains.space: it holds private spaces too.
MAVEN_HOSTS = frozenset(("repo.maven.apache.org", "repo1.maven.org", "maven.google.com", "plugins.gradle.org", "jitpack.io",
                         "oss.sonatype.org", "s01.oss.sonatype.org", "repo.spring.io"))
JVM_MANIFESTS = frozenset(("pom.xml", "build.gradle", "build.gradle.kts"))
GRADLE_SCRIPTS = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
XML_URL = re.compile(r"<url>\s*([^<]*?)\s*</url>")
SETTINGS_REPOSITORY = re.compile(r"<(mirror|repository|pluginRepository)\b[^>]*>(.*?)</\1\s*>", re.S)
POM_REPOSITORIES = re.compile(r"<(repositories|pluginRepositories)\b[^>]*>(.*?)</\1\s*>", re.S)  # not distributionManagement
POM_DEPENDENCY = re.compile(r"<dependency>(.*?)</dependency>", re.S)  # read as deps.parse_pom reads it, comments too
POM_GROUP = re.compile(r"<groupId>\s*([^<\s]+)\s*</groupId>")  # the first in the block, as deps.parse_pom takes it
POM_ARTIFACT = re.compile(r"<artifactId>\s*([^<\s]+)\s*</artifactId>")
MAVEN_CONFIG_SETTINGS = re.compile(r"(?:^|\s)(?:-s|--settings|-gs|--global-settings)(?:[=\s]|$)")
GRADLE_COMMENT = re.compile(r"/\*.*?\*/|(?<![:\"'\w])//[^\n]*", re.S)
GRADLE_REPOSITORY = re.compile(r"\b(?:maven|ivy)\s*([{(])")
GRADLE_PUBLISHING = re.compile(r"(?:\bpublishing(?:\s*\.\s*repositories)?|\bconfigure\s*<\s*PublishingExtension\s*>)\s*\{")
GRADLE_URL = re.compile(r"\b(?:url|setUrl)\b\s*[=:(]?\s*")
GRADLE_LITERAL = re.compile(r"""(?:(?:java\.net\.)?(?:uri|URI|URL)\s*\(\s*)?(['"])([^'"$\\\n]*)\1""")
BLOCK_LIMIT = 4000  # characters of one maven { } block read; a repository block is a few lines
GO_PRIVATE_VARS = ("GOPRIVATE", "GONOPROXY", "GONOSUMDB")
GO_VARS = GO_PRIVATE_VARS + ("GOPROXY",)
GO_PUBLIC_PROXIES = frozenset(("proxy.golang.org", "goproxy.io", "goproxy.cn"))
GO_REPLACE = re.compile(r"^[ \t]*replace[ \t]*\((.*?)^[ \t]*\)|^[ \t]*replace[ \t]+([^\n]+)", re.M | re.S)
GO_REPLACE_LINE = re.compile(r'^[ \t]*"?([^\s"]+)"?(?:[ \t]+\S+)?[ \t]*=>[ \t]*"?([^\s"]+)', re.M)
GO_LOCAL = re.compile(r"\.\.?(?:[/\\]|$)|/|[A-Za-z]:[\\/]")  # go.mod: a path that starts with ./ ../ or / is a folder


# ------------------------------------------------------------------ one source


def _host(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:  # not a URL a tool could fetch as written; not the public registry either
        return ""


def classify(source):
    """public, withhold or off for where one package came from: a URL, a path or a yarn protocol."""
    s = str(source or "").strip()
    low = s.lower()
    if not s or VERSION.fullmatch(s) or low.startswith("npm:"):
        return PUBLIC
    if low.startswith("patch:"):  # yarn 2+: a package from elsewhere with a patch on top; the elsewhere decides
        inner = _ref(urllib.parse.unquote(s[6:].split("#", 1)[0]))
        return classify(inner) if inner else WITHHOLD
    if low.startswith(GIT_PREFIXES) or SCP_LIKE.match(s):
        return WITHHOLD
    if low.startswith(LOCAL_PREFIXES) or DRIVE.match(s) or not SCHEME.match(s):
        return WITHHOLD  # a path; without a scheme also user/repo, the GitHub short form
    if not low.startswith(("https://", "http://")):
        return OFF  # another way to fetch packages, taken for a private one
    host = _host(s)
    return PUBLIC if host in PUBLIC_HOSTS else WITHHOLD if host in CODE_HOSTS else OFF


def classify_index(url):
    """public or off for an index that a whole lockfile or requirements file fetches from."""
    return PUBLIC if _host(str(url or "")) in PUBLIC_HOSTS else OFF


def _ref(spec):
    """'name@ref' -> 'ref'; a scoped name starts with @. '' when there is no ref."""
    at = spec.find("@", 1)
    return spec[at + 1:] if at > 0 else ""


def _names_a_source(ref):
    """A yarn range (^1.2.0, ~1.2, latest) names no source; a protocol, URL or path does."""
    return bool(SCHEME.match(ref) or DRIVE.match(ref) or "/" in ref)


# ------------------------------------------------------------------ what was found


class Sources:
    """off: nothing of the project may be sent. keeps(eco, name): whether one package may be."""

    def __init__(self):
        self.off = False
        self.withheld = set()  # (ecosystem, name key)
        self.ecosystems = set()  # left out whole; "Maven" holds Maven and Gradle packages
        self.go_private = []  # the values of GO_PRIVATE_VARS that are set

    def note(self, eco, name, verdict):
        if verdict == OFF:
            self.off = True
        elif verdict == WITHHOLD and name:
            self.withheld.add((eco, _key(eco, name)))

    def keeps(self, eco, name):
        if self.off or eco in self.ecosystems or (eco, _key(eco, name)) in self.withheld:
            return False
        return not (eco == "Go" and any(go_private_match(globs, name) for globs in self.go_private))


def _key(eco, name):
    name = str(name)
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def read(paths, folders, stop=None):
    """Sources of the lockfiles and manifests in paths. folders: where the settings that apply to them live
    (depnotice.config_folders). stop, when given, is called before each file, as in deps.packages_in."""
    src = Sources()
    for path in paths:
        if stop is not None and stop():
            return src
        reader = _reader(os.path.basename(path))
        text = _text(path) if reader else None
        if text is not None:
            reader(text, src)
    names = {os.path.basename(p) for p in paths}
    if names & JVM_MANIFESTS and _jvm_private(paths, folders):
        src.ecosystems.add("Maven")
    if "go.mod" in names:
        go = go_settings()
        src.go_private = [go[var] for var in GO_PRIVATE_VARS if var in go]
        if _go_proxy_private(go.get("GOPROXY", "")):
            src.ecosystems.add("Go")
    return src


def _reader(name):
    if name.startswith("requirements") and name.endswith(".txt"):
        return _requirements
    return READERS.get(name)


def _text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:  # gone or unreadable
        return None


def _json(text):
    try:
        d = json.loads(text)
    except (ValueError, RecursionError):  # deps reads no package from it either
        return {}
    return d if isinstance(d, dict) else {}


def _items(value):
    return value.items() if isinstance(value, dict) else ()


# ------------------------------------------------------------------ lockfiles


def _requirements(text, src):
    for m in REQUIREMENTS_INDEX.finditer(text):
        src.note("PyPI", None, classify_index(m.group(1)))


def _npm_lock(text, src):
    d = _json(text)
    if isinstance(d.get("packages"), dict):  # lockfileVersion 2 and 3, named as deps.parse_package_lock names them
        for path, info in d["packages"].items():
            if "node_modules/" in path and isinstance(info, dict):
                name = info.get("name") or path.split("node_modules/")[-1]
                src.note("npm", name, classify(info.get("resolved") or info.get("version")))
        return
    todo = [d.get("dependencies")]
    while todo:  # lockfileVersion 1: a tree, walked without recursion
        for name, info in _items(todo.pop()):
            if isinstance(info, dict):
                src.note("npm", name, classify(info.get("resolved") or info.get("version")))
                todo.append(info.get("dependencies"))


def _yarn_lock(text, src):
    """yarn 1 (resolved "URL") and yarn 2+ (resolution: "name@protocol"), and the ranges each entry is for."""
    for m in YARN_ENTRY.finditer(text):
        specs = [s.strip().strip('"') for s in m.group(1).split(",")]
        name = YARN_NAME.match(specs[0])
        refs = [r for r in (_ref(s) for s in specs) if _names_a_source(r)]
        refs += [_ref(v) if kw == "resolution:" else v for kw, v in YARN_SOURCE.findall(m.group(2))]
        for ref in refs:
            src.note("npm", name and name.group(1), classify(ref))


def _pnpm_lock(text, src):
    for entry in PNPM_ENTRY.finditer(text):
        name = PNPM_NAME.match(entry.group(1))
        for res in PNPM_RESOLUTION.finditer(entry.group(2)):
            fields = dict(PNPM_FIELD.findall(res.group(2)))
            git = fields.get("type") in ("git", "directory") or "repo" in fields or "directory" in fields
            src.note("npm", name and name.group(1), WITHHOLD if git else classify(fields.get("tarball")))


def _pipfile_lock(text, src):
    d = _json(text)
    sources = (d.get("_meta") if isinstance(d.get("_meta"), dict) else {}).get("sources")
    for source in sources if isinstance(sources, list) else ():
        if isinstance(source, dict) and source.get("url"):
            src.note("PyPI", None, classify_index(source["url"]))
    for section in ("default", "develop"):
        for name, info in _items(d.get(section)):
            if isinstance(info, dict):
                local = info.get("editable") or any(k in info for k in PIPFILE_VCS)
                src.note("PyPI", name, WITHHOLD if local else classify(info.get("file")))


def _toml_lock(text, src):
    """poetry.lock ([package.source]) and uv.lock (source = { ... })."""
    for block in TOML_PACKAGE.split(text)[1:]:
        name = TOML_NAME.search(block)
        name = name and name.group(1)
        uv = UV_SOURCE.search(block)
        if uv:
            src.note("PyPI", name, _uv_verdict(dict(TOML_STRING.findall(uv.group(1)))))
        poetry = POETRY_SOURCE.search(block)
        if poetry:
            src.note("PyPI", name, _poetry_verdict(dict(TOML_STRING.findall(poetry.group(1)))))


def _uv_verdict(source):
    if "registry" in source:
        return classify_index(source["registry"])
    return classify(source["url"]) if "url" in source else WITHHOLD  # git, path, directory, editable, virtual


def _poetry_verdict(source):
    if source.get("type") == "legacy":
        return classify_index(source.get("url"))
    return classify(source.get("url")) if source.get("type") == "url" else WITHHOLD  # git, directory, file


def _cargo_lock(text, src):
    """A crate from git is withheld; one from a registry other than crates.io leaves Cargo out, as its names may
    be private. A crate without a source is the project's own, which deps does not read."""
    for block in TOML_PACKAGE.split(text)[1:]:
        source = CARGO_SOURCE.search(block)
        where = source.group(1).strip().strip("\"'") if source else ""
        if not where or where in CRATES_IO:
            continue
        if where.startswith("git+"):
            name = TOML_NAME.search(block)
            src.note("crates.io", name and name.group(1), WITHHOLD)
        else:
            src.ecosystems.add("crates.io")


def _pom(text, src):
    """A dependency with a systemPath is a jar on disk: withheld, named as deps.parse_pom names it."""
    for m in POM_DEPENDENCY.finditer(text):
        group, artifact = POM_GROUP.search(m.group(1)), POM_ARTIFACT.search(m.group(1))
        if "<systemPath>" in m.group(1) and group and artifact:
            src.note("Maven", "%s:%s" % (group.group(1), artifact.group(1)), WITHHOLD)


def _go_mod(text, src):
    """A module that replace points to a folder on disk is withheld; one replaced by another module is not."""
    for m in GO_REPLACE.finditer(text):
        for line in GO_REPLACE_LINE.finditer(m.group(1) or m.group(2)):
            if GO_LOCAL.match(line.group(2)):
                src.note("Go", line.group(1), WITHHOLD)


READERS = {"package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "yarn.lock": _yarn_lock,
           "pnpm-lock.yaml": _pnpm_lock, "Pipfile.lock": _pipfile_lock, "poetry.lock": _toml_lock, "uv.lock": _toml_lock,
           "Cargo.lock": _cargo_lock, "pom.xml": _pom, "go.mod": _go_mod}


# ------------------------------------------------------------------ Maven and Gradle


def _jvm_private(paths, folders):
    """Maven or Gradle is set to fetch from a repository other than the public ones."""
    found = [p for p in paths if os.path.basename(p) in JVM_MANIFESTS]
    poms = [p for p in found if os.path.basename(p) == "pom.xml"] + [os.path.join(d, "pom.xml") for d in folders]
    scripts = [p for p in found if os.path.basename(p) != "pom.xml"]
    scripts += [os.path.join(d, n) for d in folders for n in GRADLE_SCRIPTS] + _gradle_user_scripts()
    return (_maven_settings_private(os.path.join(os.path.expanduser("~"), ".m2", "settings.xml"))
            or any(_maven_config_settings(os.path.join(d, ".mvn", "maven.config")) for d in folders)
            or any(_pom_private(p) for p in _unique(poms)) or any(_gradle_private(p) for p in _unique(scripts)))


def _unique(paths):
    return list(dict.fromkeys(os.path.abspath(p) for p in paths))


def _maven_settings_private(path):
    """settings.xml names a mirror or a repository: Maven fetches from there."""
    text = XML_COMMENT.sub("", _text(path) or "")
    return any(XML_URL.search(m.group(2)) for m in SETTINGS_REPOSITORY.finditer(text))


def _maven_config_settings(path):
    """.mvn/maven.config hands Maven a settings file of the project's own (-s, -gs), which this does not read."""
    return bool(MAVEN_CONFIG_SETTINGS.search(_text(path) or ""))


def _pom_private(path):
    text = XML_COMMENT.sub("", _text(path) or "")
    urls = [u for m in POM_REPOSITORIES.finditer(text) for u in XML_URL.findall(m.group(2))]
    return any(_host(u) not in MAVEN_HOSTS for u in urls)  # ${a.property} has no host: not known to be public


def _gradle_user_scripts():
    """Init scripts, which apply to every Gradle build of the user."""
    home = os.environ.get("GRADLE_USER_HOME") or os.path.join(os.path.expanduser("~"), ".gradle")
    found = sorted(glob.glob(os.path.join(glob.escape(home), "init.d", "*.gradle*")))
    return [os.path.join(home, "init.gradle"), os.path.join(home, "init.gradle.kts")] + found


def _gradle_private(path):
    """A maven { } or ivy { } repository whose url is not a literal URL on one of MAVEN_HOSTS.
    mavenCentral(), google() and gradlePluginPortal() have no url and are public."""
    text = _without_publishing(GRADLE_COMMENT.sub("", _text(path) or ""))
    for m in GRADLE_REPOSITORY.finditer(text):
        body = _balanced(text, m.start(1))
        if m.group(1) == "(" and not re.match(r"\s*(?:['\"]|url\b)", body):
            continue  # maven(MavenPublication) names a publication, not a repository
        if not _gradle_public(body):
            return True
    return False


def _without_publishing(text):
    """The script with its publishing { } blocks left out: they name where a build uploads, not where it fetches."""
    out, at = [], 0
    for m in GRADLE_PUBLISHING.finditer(text):
        if m.start() >= at:  # not inside a block already left out
            out.append(text[at:m.start()])
            at = _closing(text, m.end() - 1) + 1
    return "".join(out) + text[at:]


def _balanced(text, start):
    """The text inside the bracket at start, up to its match, at most BLOCK_LIMIT characters."""
    return text[start + 1:_closing(text, start, BLOCK_LIMIT)]


def _closing(text, start, limit=None):
    """The index of the bracket that closes the one at start, or of the end of what was read."""
    opener, closer, depth = text[start], "}" if text[start] == "{" else ")", 0
    end = len(text) if limit is None else min(len(text), start + limit)
    for i in range(start, end):
        depth += (text[i] == opener) - (text[i] == closer)
        if depth == 0:
            return i
    return end


def _gradle_public(body):
    urls = [GRADLE_LITERAL.match(body, m.end()) for m in GRADLE_URL.finditer(body)]
    if body.lstrip()[:1] in ("'", '"'):  # maven("https://...")
        urls.append(GRADLE_LITERAL.match(body.lstrip()))
    return bool(urls) and all(u and _host(u.group(2)) in MAVEN_HOSTS for u in urls)


# ------------------------------------------------------------------ Go


def go_settings():
    """GO_VARS that are set, from the environment or else from the file `go env -w` writes, as the go command reads
    them. A module that GOPRIVATE, GONOPROXY or GONOSUMDB names skips the public proxy or checksum database, so its
    path may be private."""
    saved, out = None, {}
    for var in GO_VARS:
        value = os.environ.get(var)
        if not value:
            saved = _go_env_file() if saved is None else saved
            value = saved.get(var)
        if value:
            out[var] = value
    return out


def _go_proxy_private(value):
    """GOPROXY names a proxy other than GO_PUBLIC_PROXIES before direct or off, read as cmd/go reads the list:
    split on , and |, and a word with . : or / but no :/ that is not an absolute path gets https:// in front."""
    for entry in re.split(r"[,|]", value):
        entry = entry.strip()
        if entry in ("direct", "off"):
            return False  # the go command stops at either; what follows is never asked
        bare = ":/" not in entry and not (os.path.isabs(entry) or entry.startswith("/"))
        if bare and any(c in entry for c in ".:/"):
            entry = "https://" + entry
        if entry and _host(entry) not in GO_PUBLIC_PROXIES:
            return True
    return False


def _go_env_path():
    """GOENV, or go/env in Go's os.UserConfigDir(). None when there is none."""
    if os.environ.get("GOENV"):
        return None if os.environ["GOENV"] == "off" else os.path.abspath(os.environ["GOENV"])
    home, xdg = os.environ.get("HOME"), os.environ.get("XDG_CONFIG_HOME")
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
    elif sys.platform == "darwin":
        base = home and os.path.join(home, "Library", "Application Support")
    else:
        base = (xdg if os.path.isabs(xdg) else None) if xdg else home and os.path.join(home, ".config")
    return os.path.join(base, "go", "env") if base else None


def _go_env_file():
    """KEY=VALUE lines, read as cmd/go reads them: a line that does not start with A-Z is skipped."""
    path = _go_env_path()
    out = {}
    for line in ((_text(path) if path else None) or "").split("\n"):
        key, eq, value = line.partition("=")
        if eq and "A" <= line[:1] <= "Z":
            out[key] = value
    return out


def go_private_match(globs, target):
    """module.MatchPrefixPatterns of Go: globs is a comma-separated list of path.Match patterns, each matched
    against as many leading path elements of target as it has. A malformed pattern matches nothing."""
    for pattern in globs.split(","):
        pattern = pattern[:-1] if pattern.endswith("/") else pattern
        n, parts = pattern.count("/"), target.split("/")
        if pattern and len(parts) > n and _go_matches(pattern, "/".join(parts[:n + 1])):
            return True
    return False


def _go_matches(pattern, name):
    try:
        return _go_match(pattern, name)
    except ValueError:  # path.ErrBadPattern, which MatchPrefixPatterns takes for no match
        return False


def _go_match(pattern, name):
    """path.Match of Go, ported line for line (src/path/match.go); ValueError for a malformed pattern."""
    while pattern:
        star, chunk, pattern = _go_scan_chunk(pattern)
        if star and not chunk:
            return "/" not in name  # a trailing * matches the rest unless it has a /
        rest = _go_chunk(chunk, name)
        if rest is not None and (not rest or pattern):
            name = rest
            continue
        rest = _go_skip(chunk, name, last=not pattern) if star else None
        if rest is None:
            return False
        name = rest
    return not name


def _go_scan_chunk(pattern):
    star = pattern.startswith("*")
    pattern, inrange, i = pattern.lstrip("*"), False, 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            i += 1
        elif c in "[]":
            inrange = c == "["
        elif c == "*" and not inrange:
            return star, pattern[:i], pattern[i:]
        i += 1
    return star, pattern, ""


def _go_skip(chunk, name, last):
    """The star before chunk takes one more character at a time, never a slash."""
    for i, c in enumerate(name):
        if c == "/":
            return None
        rest = _go_chunk(chunk, name[i + 1:])
        if rest is not None and not (last and rest):
            return rest
    return None


def _go_chunk(chunk, s):
    """matchChunk: the rest of s after chunk, or None. The whole chunk is read either way, to find bad patterns."""
    failed, i = False, 0
    while i < len(chunk):
        failed = failed or not s
        c = chunk[i]
        if c == "[":
            i, hit = _go_class(chunk, i + 1, None if failed else s[0])
            s, failed = (s if failed else s[1:]), failed or not hit
            continue
        if c == "\\":
            i += 1
            if i == len(chunk):
                raise ValueError("bad pattern")
        if not failed:
            failed, s = (s[0] == "/") if c == "?" else (chunk[i] != s[0]), s[1:]
        i += 1
    return None if failed else s


def _go_class(chunk, i, r):
    """A [class] from just after its [: (index after its ], whether r is in it)."""
    negated = chunk[i:i + 1] == "^"
    i, match, ranges = i + negated, False, 0
    while not (chunk[i:i + 1] == "]" and ranges):
        lo, i = _go_esc(chunk, i)
        hi = lo
        if chunk[i] == "-":
            hi, i = _go_esc(chunk, i + 1)
        match = match or (r is not None and lo <= r <= hi)
        ranges += 1
    return i + 1, match != negated


def _go_esc(chunk, i):
    """getEsc: one character of a class, with its escape; a class that does not close is malformed."""
    if i >= len(chunk) or chunk[i] in "-]":
        raise ValueError("bad pattern")
    if chunk[i] == "\\":
        i += 1
    if i + 1 >= len(chunk):
        raise ValueError("bad pattern")
    return chunk[i], i + 1
