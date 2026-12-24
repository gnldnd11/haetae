"""Detection patterns shared by the Claude Code hooks and the git pre-commit hook.

Standard library only. Each pattern is (name, compiled regex).
A line that contains ALLOW_MARK is never reported.
"""
import bisect
import heapq
import os
import posixpath
import re
import shlex

import vendor_tokens

ALLOW_MARK = "secret-scan:allow"

# Values that look like secrets but are placeholders.
PLACEHOLDER = re.compile(
    # template slots have a length limit: unbounded, a value of many "<" took seconds to check
    r"(example|sample|dummy|changeme|placeholder|your[_-]?|xxxx|\*\*\*\*|<[^>]{1,64}>|\$\{[^}]{1,64}\}|\{\{[^}]{1,64}\}\}"
    r"|(?<!\w)(?-i:\[[A-Z][A-Z0-9_]{2,63}\])(?!\w)"  # a slot in capitals, as in postgres://[USERNAME]:[PASSWORD]@host
    r"|^(?:password|passwd|pass|pwd|secret|token)$"
    r"|^\W*(?:masked|redacted|마스킹)"  # a stand-in that says so up front, like "MASKED_SECRET_2" in a test
    r"|SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"  # jwt.io sample signature
    r"|^(?:pbkdf2_|argon2|bcrypt\$|\$2[aby]\$|\$argon2|md5\$|sha1\$|sha256\$|crypt\$))",
    re.IGNORECASE,
)

# A literal assigned to a secret-named variable must look random to count: at least one digit and one
# letter, a Hangul syllable counting as a letter. Plain words like "set-password" are not secrets.
LOOKS_RANDOM = re.compile(r"^(?=.*\d)(?=.*[A-Za-z\uac00-\ud7a3]).+$")
# The shortest value that counts. A Hangul syllable is one character, so a Hangul password is short.
MIN_SECRET, MIN_HANGUL_SECRET = 12, 6
HANGUL = re.compile(r"[\uac00-\ud7a3]")
# A secret-named value that holds Hangul. Korean code keeps passwords like "관리자비번2024!", and Korean screens
# spell hints and messages the same way, unspaced ("8자이상입력", "비밀번호5회오류시잠금처리"): the hooks ask, never deny.
HANGUL_SECRET = "password-like value with Hangul"
ASK_ONLY = frozenset({HANGUL_SECRET})
# A long run of printable ASCII inside such a value is a secret whatever surrounds it: "<random>가" or "一<random>"
# must not turn a deny into an ask, or slip past as a Chinese or Japanese word.
ASCII_RUN = re.compile(r"[\x21-\x7e]{12,}")
# Chinese or Japanese words are for people (a translated tooltip; passwords are typed in Latin or Hangul),
# unless a long random run sits inside. Hangul is not skipped: see HANGUL_SECRET.
NOT_A_SECRET_VALUE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
# A public chain address under a token name ("BeeTokenAddress") is not a secret.
PUBLIC_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")

# Words a secret's name starts with. 암호 is also a cipher (암호화방식, 암호문, 암호알고리즘); 암호화키 is a key.
SECRET_WORDS = (r"password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential"
                r"|비밀번호|패스워드|비번|암호(?!화(?!키)|문)|인증키|비밀키|개인키|시크릿|토큰")

SECRET_PATTERNS = [
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI-style API key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    (
        "credential in connection string",
        # Local development hosts are skipped: postgres://postgres:postgres@localhost/db
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s:@]{6,})@(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[:/\s\"']|(?:localhost|127\.0\.0\.1)$)[^/\s]+", re.IGNORECASE),
    ),
    (
        "secret assigned to a literal",
        re.compile(
            r"(?P<name>(?:" + SECRET_WORDS + r")"
            # at most 64 more name characters: unbounded, "password" * 8000 took seconds, which lets a hook time out
            r"[A-Za-z0-9_.\-\uac00-\ud7a3]{0,64})[\"']?\s*[:=]\s*[\"'](?P<value>(?!\$)[^\"'\s]{6,})[\"']",
            re.IGNORECASE,
        ),
    ),
]

# Variable names that hold a reference to a secret, not the secret itself. An English word counts only as a word
# of its own (secret_key_id, apiKeyId, tokenSSMPath, TOKENTYPE, token_filename), never as the end of another
# (secret_key_android, api_token_valid, the "count" in tokenAccount). Korean words join without a break (비밀번호규칙),
# and so does "name": an English word that ends in it names something (username, hostname, dbname).
_REFERENCE_START = re.compile(
    r"(?=(?:name|names|id|ids|path|file|dir|url|uri|type|field|header|param|label|prefix|hint|policy|arn|ref|env|var"
    r"|length|len|count|regex|pattern|algorithm|alg|mode|expired|expires|expiry)+$)",
    re.IGNORECASE,
)
_JOINS_WITHOUT_BREAK = re.compile(
    r"(?:names?|이름|명|경로|파일|유형|종류|길이|개수|규칙|정책|형식|패턴|힌트|안내|문구|메시지|메세지|라벨|제목|설명|만료|시간|일시|일자|기간"
    r"|오류|에러|알고리즘|방식|모듈|모드|근무자|근무일|근무)$",
    re.IGNORECASE,
)
_ENDS_IN_SECRET_WORD = re.compile(r"(?:%s)s?$" % SECRET_WORDS, re.IGNORECASE)


def names_a_reference(name):
    if _JOINS_WITHOUT_BREAK.search(name):
        return True
    return any(_word_starts_at(name, m.start()) for m in _REFERENCE_START.finditer(name))


def _word_starts_at(name, i):
    if i == 0:
        return True
    before, first, second = name[i - 1], name[i], name[i + 1:i + 2]
    if not (before.isascii() and before.isalnum()):
        return True  # after a separator or Hangul
    if (before.islower() or before.isdigit()) and first.isupper():
        return True  # apiKeyId
    if before.isupper() and first.isupper() and second.islower():
        return True  # tokenSSMPath
    return bool(_ENDS_IN_SECRET_WORD.search(name[:i]))  # tokentype, PASSWORDHINT


# Lowercase words every match of a pattern contains. A cheap substring test skips the regex on most lines.
SECRET_HINTS = {
    "private key block": ("private key",),
    "AWS access key": ("akia", "asia"),
    "GitHub token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "GitLab token": ("glpat-",),
    "Slack token": ("xox",),
    "Anthropic API key": ("sk-ant-",),
    "OpenAI-style API key": ("sk-",),
    "Google API key": ("aiza",),
    "Stripe live key": ("_live_",),
    "JWT": ("eyj",),
    "credential in connection string": ("://",),
    "secret assigned to a literal": ("passw", "pwd", "secret", "token", "api", "private", "access", "credential",
                                     "비밀번호", "패스워드", "비번", "암호", "인증키", "비밀키", "개인키", "시크릿", "토큰"),
}

# Token formats of other vendors (from gitleaks), placed before the two generic patterns
# so a hit carries the vendor's name.
_VENDOR = vendor_tokens.compiled()
SECRET_PATTERNS[-2:-2] = [(name, rx) for name, rx, _ in _VENDOR]
SECRET_HINTS.update((name, hints) for name, _, hints in _VENDOR)


def find_secrets(text, honor_allow=True):
    """Return a list of (pattern name, line number, trimmed line) for every hit in text.

    honor_allow=False also reports lines that carry ALLOW_MARK. The Claude Code hook uses it,
    because an agent can add the marker itself; marked lines there go to the user instead.
    """
    hits = []
    low = text.lower()
    active = [(name, rx, SECRET_HINTS[name]) for name, rx in SECRET_PATTERNS if any(h in low for h in SECRET_HINTS[name])]
    if not active:
        return hits
    for no, line in enumerate(text.splitlines(), 1):
        if honor_allow and ALLOW_MARK in line:
            continue
        line_low = line.lower()
        unsure = None
        for name, rx, hint in active:
            kind = _secret_kind(name, rx, line) if any(h in line_low for h in hint) else None
            if kind == HANGUL_SECRET:
                unsure = kind  # a surer hit later on the line wins
            elif kind:
                hits.append((kind, no, line.strip()[:160]))
                break
        else:
            if unsure:
                hits.append((unsure, no, line.strip()[:160]))
    return hits


def _secret_kind(name, rx, line):
    # every match on the line is weighed: a minified file puts "password_policy" and "password" on one line
    unsure = None
    for m in rx.finditer(line):
        groups = m.groupdict()
        value = groups.get("value")
        if groups.get("name"):
            if names_a_reference(groups["name"]) or not LOOKS_RANDOM.match(value) or PUBLIC_ADDRESS.match(value):
                continue
            ascii_secret = any(LOOKS_RANDOM.match(run) for run in ASCII_RUN.findall(value))
            if NOT_A_SECRET_VALUE.search(value) and not ascii_secret:
                continue
            hangul = HANGUL.search(value) and not ascii_secret
            if len(value) < (MIN_HANGUL_SECRET if hangul else MIN_SECRET):
                continue
        else:
            hangul, value = None, m.group(m.lastindex) if m.lastindex else m.group(0)
        if PLACEHOLDER.search(value):
            continue
        if not hangul:
            return name
        unsure = HANGUL_SECRET
    return unsure


# Files whose contents are secrets: reading one puts the values in front of the model.
# Templates (.env.example, .env.sample, ...), public keys (id_rsa.pub) and certificates (cacert.pem,
# fullchain.pem) are not secrets.
SECRET_FILE = (r"(?:\.env(?:rc|\.(?!(?:example|sample|template|dist|defaults?)\b)(?![\w.-]*\.(?:example|sample|template|dist|defaults?)\b)[\w.-]+)?|id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub)"
               r"|(?![\w.-]{0,200}?(?:cert|chain|bundle|pub)[\w.-]{0,200}?\.(?:pem|key)\b)[\w.-]+\.(?:pem|p12|pfx|key)"
               # Terraform state holds every secret the plan touched; a cloud service account key; an Android or Java keystore
               r"|[\w.-]+\.tfstate(?:\.backup)?|(?:[\w-]+[-_.])?service[-_]?account[\w.-]*\.json|[\w.-]+\.(?:jks|keystore)"
               r"|\.netrc|\.pypirc|\.git-credentials|\.npmrc|\.aws/credentials|\.kube/config|\.docker/config\.json|credentials\.json"
               # tokens that coding agents, CLIs and package managers keep in the home folder
               r"|\.codex/auth\.json|\.claude/\.credentials\.json|gh/hosts\.yml|application_default_credentials\.json"
               r"|\.vault-token|\.terraform\.d/credentials\.tfrc\.json|\.cargo/credentials(?:\.toml)?|\.gem/credentials"
               r"|\.m2/settings-security\.xml"
               # Rails config/secrets.yml, a Kubernetes Secret, Streamlit's .streamlit/secrets.toml, .NET user secrets,
               # dynaconf's .secrets.toml, but not a Helm template (templates/secret.yaml holds no value); pip's own
               # settings, where an index URL can carry a token
               r"|(?<!templates/)\.?secrets?\.(?:ya?ml|json|toml)|pip\.(?:conf|ini)"
               # an env file under a name of its own (config/local.env, prod.env); not a template (example.env), and not
               # an object in code that a grep looks for (process.env, Deno.env, ctx.env in Hono or Workers)
               r"|(?!(?:example|sample|template|dist|defaults?|process|Bun|Deno|Rails|ctx|c|context|this|self|locals"
               r"|platform|req|request|event|window|global|globalThis|os)\.env\b)[\w-]+\.env)")
_SECRET_AT = r"(?<=[\s/'\"=<:~])(?<!> )(?<!>)" + SECRET_FILE + r"(?=$|[\s'\")|;&<>])"
# what grep --exclude= names it leaves unread: grep -rn token . --exclude=.env. Only the = form: the value is in the same
# word, while in grep -e x -e --exclude .env the word after --exclude is a file grep reads
_NOT_EXCLUDED = "".join(r"(?<!--exclude=" + q + ")" for q in ("", "'", '\"'))
# The words of a segment up to a secret name, a redirect taking its whole target with it: cat a > config/.env writes
# the file and reads nothing. The target is taken whole (a lookahead and its backreference), so the secret name cannot
# be found inside it by giving part of it back. The > go inside the same group: >> read as > and > again would be
# read every way when the match fails, twice as long for each one.
_PAST_WRITES = r"(?:[^|;&\n>]|(?=(?P<%s>>+[ \t]*[\"']?[^\s|;&<>\"']*))(?P=%s))*?"
SECRET_PATH = re.compile(r"(?:^|[/\\])" + SECRET_FILE.replace("/", "[/\\\\]") + r"$", re.I)
_DEVICE = r"/+(?:\./+)*dev/(?:disk/|r?disk\d|sd[a-z]|nvme\d|hd[a-z]|vd[a-z]|xvd[a-z]|mmcblk\d)"



def _first(name, word):
    """word at its first place in a command segment, never retried from a later place: a command that
    repeats the word thousands of times stays linear. Rules that start this way read on with
    [^|;&\n]*, so a match from a later place is a match from the first one too."""
    return r"(?:^|(?<=[|;&\n]))(?=(?P<" + name + r">[^|;&\n]*?" + word + r"))(?P=" + name + r")"


# A port check: echo, : or true with literal words, or cat < /dev/null, written to /dev/tcp/host/port and nothing else
# in its segment, maybe under timeout or bash -c. Every other use of /dev/tcp or /dev/udp stays a reverse shell.
_PORT_PROBE = (r"[ \t]*[({]?[ \t]*(?:timeout[ \t]+(?:-\w+[ \t]+)*[\w.]+[ \t]+)?(?:(?:ba|z|da|k)?sh[ \t]+-c[ \t]+)?[\"']?[ \t]*"
               r"(?:echo(?:[ \t]+(?:\"[^\"\n<>&|;$`]*\"|'[^'\n<>&|;]*'|[^\s<>&|;'\"$`]+))*|:|true|cat[ \t]*<[ \t]*/dev/null)"
               r"[ \t]*>[ \t]*/dev/(?:tcp|udp)/[^\s/'\"|;&<>()`]+/[^\s/'\"|;&<>()`]+[\"']?"
               r"(?:[ \t]*\d?>(?:[ \t]*/dev/null)?)*[ \t]*[)}]?(?:[ \t]*\d?>(?:[ \t]*/dev/null)?)*[ \t]*(?=[|;&\n]|$)")
_DEV_NET_USE = r"(?:^|(?<=[|;&\n]))(?!" + _PORT_PROBE + r")(?=(?P<dn>[^|;&\n]*?/dev/(?:tcp|udp)/))(?P=dn)"


# rm with -r, -f, --recursive or --force anywhere, then a target anywhere in its arguments. git rm only
# untracks files.
_RM = _first("rm", r"(?<!git )\brm\b") + r"(?=[^|;&\n]*[ \t](?:-[a-zA-Z]*[rRf][a-zA-Z]*|--recursive|--force)(?=\s|$))[^|;&\n]*?[ \t][\"']?"
# The same with -r, -R or --recursive alone, for deletions that only matter when they take a whole folder.
_RM_R = (_first("rr", r"(?<!git )\brm\b") + r"(?=[^|;&\n]*[ \t](?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?=\s|$))"
         r"[^|;&\n]*?(?<![<>])[ \t][\"']?")
# A glob after the closing quote still expands: rm -rf "/"* empties the root.
_END = r"[\"']?[.?*]*(?=\s|$|[;&|)>`])"
# Root, home and parent; system folders and one level below them (/usr/local, /Users/alice); a path that ends in /.. or /.
# Globs count: ~/* and ~/.??* empty the home folder as surely as ~ does. ${HOME:?} only guards against an empty HOME.
# A bracket glob is one more character of a glob: ~/.[!.]*, .[[:alpha:]]* and .[a-z]* match hidden files as .??* does.
_GLOB = r"(?:[.?*]|\[(?:\[:\w+:\]|[^\]\s/\[])*\])"
# An absolute path that climbs with /../ can land anywhere (/tmp/../etc/nginx is /etc/nginx), so it counts as one.
# A path under ~ or the current folder that climbs (~/proj/../proj-old/build) is left to the rules above.
_RM_TARGET = (r"(?:/+(?:[.?*]+/+)*[.?*]*|(?:~|\$HOME|\$\{HOME(?::?[?=+-][^}]*)?\})[\"']?(?:/+" + _GLOB + r"+)*/*|\.\./?\*?"
              r"|/+(?:\./+)*(?:etc|usr|bin|sbin|lib|lib64|var|opt|boot|System|Library|Applications|home|Users|private)"
              r"(?:/[^/\s\"';&|)]+)?/?" + _GLOB + r"*"
              r"|/[^\s\"';&|)]*?/\.\./[^\s\"';&|)]*"
              r"|[^\s\"';&|)]*/\.\.?/?)")
# Read after every | and (, so no part of it may cross a | ( ) or `: it would read to the end from each.
# Words that run the word after them, in any order: | sudo nohup sh, | exec -a x sh, | timeout 60 sh,
# | busybox ash. pwsh -c -, -File - and a lone - run what comes in as PowerShell commands.
# A quote is read only as a quoted piece, or a="b" reads two ways and every assignment doubles the time.
# sudo -u root, sudo -p "a;b", env -u NAME and env -C dir take the next word as their value; --user=root and -uroot
# are one word and read as any other option.
_OPT_VALUE = r"(?:\"[^\"\n]*\"|'[^'\n]*'|(?![-\"'])[^\s|;&()`]+)"
_RUNS_NEXT = (r"(?:(?:sudo|doas)(?:\s+(?:-[ugCDhprRTUt]|--(?:user|group|chdir|host|prompt|role|type|other-user|close-from"
              r"|chroot|command-timeout))\s+" + _OPT_VALUE + r"|\s+-[^\s|;&()`]+)*"
              r"|env(?:\s+(?:-[uC]|--(?:unset|chdir))\s+" + _OPT_VALUE + r"|\s+-[^\s|;&()`]+)*"
              r"|exec(?:\s+-a\s+[^\s|;&()`]+|\s+-[cl]+)*|command(?:\s+-p)?(?:\s+--)?|unbuffer|stdbuf(?:\s+-[^\s|;&()`]+)*"
              r"|builtin|nohup|busybox|time(?:\s+-p)?|nice(?:\s+-n\s*-?\d+|\s+-\d+)?|setsid(?:\s+-[a-z]+)*"
              r"|timeout(?:\s+-[^\s|;&()`]+)*\s+\d+(?:\.\d+)?[smhd]?)\s+")
# env -S and --split-string read the next word as a command line of its own: | env -Sbash, | env --split-string=bash
_ENV_SPLIT = r"(?:env(?:\s+-(?!S|-split)[^\s|;&()`]+)*\s+(?:-S|--split-string)(?:=|\s*)[\"']?)?"
_SHELL = (r"(?:" + _RUNS_NEXT + r"){0,8}" + _ENV_SPLIT +
          r"(?:\w+=(?:\"[^\"]*\"|'[^']*'|[^\s|;&()`'\"]|\$\([^()\s|;&`]*\))*\s+)*"
          r"(?:(?:/[^\s|;&()`]*/)?(?:ba|z|da|k|fi|a|tc|c|mk)?sh\b(?![.\w/-])"
          r"|(?:pwsh|powershell)(?:\.exe)?(?:\s+-(?!c\b|command\b|f\b|file\b)[A-Za-z]+(?:\s+(?![-|;&()`])[^\s|;&()`]+)?)*\s+(?:-(?:c|command|f|file)\s+)?-(?![\w-]))")
# The pipeline that carries a download into a shell: | bash, | FOO=1 bash, | tee x | sh, | { bash; },
# | (cd /tmp; bash), | while read l; do sh; done. A ; or && outside such a group ends the pipeline:
# curl ... | jq .; bash deploy.sh runs the script, not the download.
# Programs whose output is text made from other text: decoders, rewriters and interpreters.
_MAKES_TEXT = (r"(?<![\w.-])(?:base64|basenc|base32|openssl|xxd|uudecode|rev|tr|sed|awk|gawk|perl|python[0-9.]*|node|ruby"
               r"|php|gunzip|gzip|zcat|bzcat|bzip2|xzcat|unxz|xz|zstd|unzstd|zstdcat|iconv)(?![\w.-])")
_DECODES = r"(?<![\w.-])(?:base64|basenc|base32|openssl|xxd|uudecode|rev|gunzip|zcat|bzcat|xzcat|unxz|zstdcat|unzstd)(?![\w.-])"
# a case arm runs the command after its ): | case a in a) bash;; esac, and inside a loop or an if too
_CASE_ARM = r"(?:case\b[^|&\n]*?\)\s*)?"
# The last | is a pipe unless one backslash stands before it: \| is a | in the text at every level of quoting, as in
# grep "curl\|bash" src (\\| is a backslash, then a pipe)
_TO_SHELL = (r"(?:\|(?!\|)[^|;&\n]*?)*?(?:(?<!\\)|(?<=\\\\))\|(?!\|)\s*(?:" + _CASE_ARM + _SHELL
             + r"|[({](?:[^)}|\n]*?(?:[;({]|&&|\|\||\b(?:then|do|else)\b))?\s*" + _SHELL
             + r"|\{[^}|\n]*?(?:;|&&|\|\|)\s*" + _CASE_ARM + _SHELL
             + r"|(?:if|while|until|for)\b[^|&\n]*?\b(?:then|do|else)\b\s*" + _CASE_ARM + _SHELL
             + r"|(?:xargs|parallel)\b(?:[ \t]+-[^\s|;&]+(?:[ \t]+[^\s|;&-][^\s|;&]*)?)*[ \t]+" + _SHELL + r")")
# An interpreter with no program of its own, at the end of the same pipelines: | python3, | sudo -u app node,
# | tee log | perl, | env PYTHONPATH=. python3, | python3 /dev/stdin. Options that name a program (-c, -m,
# -e, -p, -r) or a script file make it read the download as data.
_INTERPRETER = (r"(?:python[0-9.]*|pypy[0-9.]*|node|perl|ruby|irb|php|lua(?:jit|[0-9.]+)?|tclsh[0-9.]*|osascript)")
_TO_INTERPRETER = (r"(?:\|(?!\|)[^|;&\n]*?)*?\|(?!\|)\s*(?:" + _RUNS_NEXT + r"){0,8}"
                   r"(?:\w+=(?:\"[^\"]*\"|'[^']*'|[^\s|;&()`'\"])*\s+)*(?:/[^\s|;&()`]*/)?" + _INTERPRETER
                   # python -W ignore, -X dev, perl -I lib, node --stack-size 1000, --input-type=module
                   + r"(?:\s+(?:-(?-i:[WXI])\s*[^\s|;&()`<>-][^\s|;&()`<>]*|--(?!(?:version|help|check|v8-options)\b)[\w-]+(?:=[^\s|;&()`<>]+|\s+\d+(?![^\s|;&)]))?"
                   r"|-(?!(?-i:[cmepr])\b)[A-Za-z]+))*(?:\s+(?:-|/dev/stdin|/dev/fd/0|/proc/self/fd/0))?"
                   # 2>/dev/null or 3< local.py leave the pipe on the interpreter's input
                   r"(?=\s*(?:$|\n|[;&|)]|\d*>>?&?\s*[^\s|;&)<>]+\s*(?:$|\n|[;&|)]|\d*>|[1-9]\d*<)|[1-9]\d*<(?!<)|<\s*(?:/dev/stdin|/dev/fd/0|/proc/self/fd/0)))")
# git config keys whose value is a program git runs
# (a credential helper named store, cache or osxkeychain is git's own; one that starts with ! or names a path runs it)
_GIT_RUNS_KEY = (r"(?:core\.(?:fsmonitor|askPass|gitProxy)|diff\.external|diff\.[\w.-]+\.command"
                 r"|gpg\.(?:[\w-]+\.)?program|uploadpack\.packObjectsHook|filter\.[\w.-]+\.(?:clean|smudge|process))")
_GIT_HELPER = r"credential\.(?:[^\s=]+\.)?helper"
# Options before a subcommand: git -C dir -c x=y push, docker --context prod volume rm. Reading the
# subcommand where it stands keeps these rules linear on long commands.
_OPT_CH = r"(?:\\.|[^\s|;&\\])"
_OPTS = (r"(?:[ \t]+--?\w" + _OPT_CH + r"*(?:[ \t]+(?![-|;&])(?:\$\([^()|;&\n]*\)|" + _OPT_CH + r")+)?"
         r"|[ \t]+--(?=[ \t]))*")
_DOWN_V = r"[ \t]+down\b(?:[ \t]+[^\s|;&]+)*?[ \t]+(?:-v|--volumes)(?![=\w-])"
_GIT = r"(?<![\w.-])git(?:\.exe)?(?![\w.-])"


_PREFIX_WORDS = r"(?:sudo|doas|env|nohup|time|command|exec|nice|xargs)"
# One character of a word inside a segment. A segment starts after ( and ` too, so no class read from a
# segment start may take them: "(" * n would rescan the rest of the line from every (.
_SEG_CH = r"[^\s|;&()`]"
_PATH = r"(?:[^\s|;&\"'`()]*[/\\])?"
# the rest of a segment after its command, stopping at a ( or ` that starts another; $(...) without
# nesting is crossed, so cp "$(mktemp)" .claude/settings.json still counts
_CMD_TAIL = r"(?:\$\([^()|;&\n`]*\)|[^|;&\n()`])*"  # $(...) first: a quoted "$(date).tgz" is one word, not a stop at $


def _long(word, keep):
    """--word and every shortening of it git accepts, down to the first keep letters: --mir, --mirr, --mirror."""
    tail = word[keep:]
    return "--" + word[:keep] + "".join("(?:" + c for c in tail) + ")?" * len(tail) + r"\b(?!-)"


def _at_command(word, starts=r"[|;&\n(`]", opener=""):
    """word as the command of a segment, written with or without a path, after assignments and sudo, env,
    nohup, time, command, exec, nice, xargs or timeout with their options and assignments. Only segment
    starts are tried, and an option's value can be neither a prefix, an assignment nor the word, so every
    spelling has one reading and the match stays linear."""
    end = r"(?![\w.-])"
    value = (r"(?:[ \t]+(?!\w+=|" + _PATH + r"(?:" + _PREFIX_WORDS + r"|timeout|" + word + r")" + end + r")[^-\s|;&()`]"
             + _SEG_CH + r"*)?")
    opts = r"(?:[ \t]+-" + _SEG_CH + r"*" + value + r")*"
    assign = r"(?:\w+=(?:" + _SEG_CH + r"|\$\([^()\s|;&`]*\))*[ \t]+)*"
    prefix = (r"(?:" + _PATH + r"(?:" + _PREFIX_WORDS + opts + r"|timeout" + opts + r"[ \t]+\d[\w.]*)[ \t]+" + assign
              + r")*")
    return r"(?:^|(?<=" + starts + r"))[ \t]*" + opener + assign + prefix + _PATH + word + end


# find that deletes what it reaches, with no test that narrows it down (-name, -path, -mtime, ...).
# A test counts only before the first action (find / -delete -name x deletes everything first), when it
# is not negated (-not -name keep, ! -name keep) and when it is not -name '*'. Owner, size and permission
# tests leave almost everything in, so they do not count.
_FIND_NARROW = (r"(?<!-not)(?<!!)(?<![ \t])[ \t]+-(?:i?name|i?path|i?wholename|i?regex|i?lname|newer\w*|[acm]time|[acm]min|empty"
                r"|inum|samefile)\b(?![ \t]+[\"']?\\?\*(?:\.\\?\*)?[\"']?(?=[ \t]|$))")
# Words that run the word after them, as after a pipe: find . -exec sudo -u root rm -rf {} ;, -exec env A=1 rm,
# -exec busybox rm, -exec command rm. env also takes NAME=value words.
_EXEC_VIA = r"(?:(?:[^\s|;&()`]*/)?" + _RUNS_NEXT + r"(?:\w+=[^\s|;&()`]*[ \t]+)*){0,8}"
# find's list piped to xargs rm deletes what find reaches, as -delete does: find . -print0 | xargs -0 rm -rf.
# xargs options that take a value take it whole (-n 50, -P4, -I {}), so the word after them is not read as the command.
_XARGS_RM = (r"\|(?!\|)[ \t]*" + _EXEC_VIA + r"(?:\S*/)?xargs\b"
             r"(?:[ \t]+(?:-[nPLIsdEJ][ \t]*[^\s|;&-][^\s|;&]*|--[\w-]+(?:=[^\s|;&]*)?|-(?![nPLIsdEJ-])[^\s|;&]+))*[ \t]+"
             + _EXEC_VIA + r"(?:\S*/)?rm\b")
_FIND_DELETE = (r"(?:[^|;&\n]*[ \t](?:-delete\b|-exec(?:dir)?[ \t]+" + _EXEC_VIA + r"(?:\S*/)?rm\b)"
                r"|[^|;&\n]*" + _XARGS_RM + r")")
_BEFORE_ACTION = r"(?:(?![ \t]-(?:delete|exec(?:dir)?)\b)[^|;&\n])*?"
_FIND_WIDE = (r"(?:(?!" + _BEFORE_ACTION + _FIND_NARROW + r")"
              r"|(?=(?:\\?\((?:[^()\\|;&\n]|\\[^()|;&\n])*\\?\)|(?![ \t]-(?:delete|exec(?:dir)?)\b|\\?\()[^|;&\n])*?[ \t]-or?"
              r"(?:[ \t]+-(?:x?type[ \t]+\w+|print0?|depth|[a-z]*depth[ \t]+\d+|xdev|mount|true|follow)\b)*[ \t]+-(?:delete|exec)))")
# find's global options before the start path (-H -L -P, -O3, -D debug), taken whole and never given back
_FIND_GLOBAL = (r"(?:[ \t]+-(?:[HLP]\b|O\d\b|D[ \t]+[^\s|;&()`-][^\s|;&()`]*))*"
                r"(?![ \t]+-(?:[HLP]|O\d|D)(?![\w-]))")
_FIND_AT = _first("fd", r"(?<![\w.-])find(?![\w.-])") + _FIND_WIDE + _FIND_GLOBAL + r"[ \t]+[\"']?"
# with no start path find works from the current directory: find -delete
# Started only after | ; & and newlines: from every ( the rest of the line would be read again, and the
# inside of $(...) is read as a command of its own anyway.
_FIND_HERE = (_at_command("find", r"[|;&\n]", r"(?:(?:[({!]|(?:then|do|else)(?=[ \t]))[ \t]*)*(?![({!]|(?:then|do|else)[ \t])")
              + _FIND_WIDE + _FIND_GLOBAL + r"(?=[ \t]+-)")
# Claude Code's settings files, at the start of a word
_SETTINGS = r"(?<![^\s\"'=>])[^\s|;&\"'<>]*\.claude(?:[/\\]+\.(?=[/\\]))*[/\\]+settings(?:\.local)?\.json(?![\w.-])"

# curl, wget or iwr as a command: where a segment starts, after $( ( { or a backtick, past words that run the next
# one and assignments. grep wget log | python3 and printf curl | python3 name it as text.
# A path before the name starts with / . or ~, and an assignment's value takes a brace only as ${...}, so a run of
# { or ( is not scanned again from each of its characters.
_DL_WORD = (r"(?:(?<=[|;&\n(`{])|(?<![\s\S]))[ \t]*(?:[\"']|\\)?(?:(?:sudo|doas|env|command|exec|time|nohup|nice|xargs|busybox|stdbuf"
            r"|timeout|unbuffer)(?:[ \t]+-[^\s|;&()`{}]*|[ \t]+\d+[smhd]?){0,8}[ \t]+[\"']?|\w+=(?:\$\{[^}\s|;&]*\}|[^\s|;&()`{}])*[ \t]+){0,8}"
            r"(?:[/.~][^\s|;&()`]*/)?(?:curl|wget|iwr|Invoke-WebRequest)\b")
# A group whose commands download, piped on as one: { curl -s x; } | sh, { echo; curl -s x; } | python3.
# Only a group opening scans, to its first brace or parenthesis.
_DL_GROUP = (r"(?:^|(?<=[;&\n])|(?<=\|\|))[ \t]*[{(](?=[^{}()\n]*?\b(?:curl|wget|iwr|Invoke-WebRequest)\b)"
             r"[^{}()\n]*[})][ \t]*(?=\|)")

# --- Files that decide who gets in and what runs later ---------------------------------------------------
# One character of a path word as rules read it.
_PATH_CH = r"[^\s;&|<>\"'`()]"


def _writes(tag, target):
    """target written by a command: > or >> into it, tee, sed -i, perl -i, cp, mv, install, ln or rsync with it as the
    last word or after -t, dd of=. tag keeps the group names apart when one rule writes several targets."""
    target = r"(?:" + target + r")"
    return (r"(?<![0-9&<])>>?\|?[ \t]*[\"']?" + target
            + r"|" + _first(tag + "t", r"\btee\b") + r"[^|;&\n]*[ \t][\"']?" + target
            + r"|" + _first(tag + "s", r"\bsed\b") + r"(?=[^|;&\n]*[ \t](?:-[a-zA-Z]*i|--in-place))[^|;&\n]*[ \t][\"']?" + target
            + r"|" + _first(tag + "p", r"\b(?:perl|ruby)\b") + r"(?=[^|;&\n]*[ \t]-[a-zA-Z]*i)[^|;&\n]*[ \t][\"']?" + target
            + r"|" + _at_command(r"(?:mv|cp|install|ln|rsync)") + _CMD_TAIL + r"[ \t][\"']?" + target
            + r"[\"']?[ \t]*(?=$|[;&|\n)])"
            + r"|" + _at_command(r"(?:mv|cp|install|ln)") + _CMD_TAIL + r"[ \t](?:-[a-zA-Z]*t[ \t]*|--target-directory[ \t=]+)[\"']?"
            + target
            + r"|" + _first(tag + "d", r"\bdd\b") + r"[^|;&\n]*[ \t]of=[\"']?" + target)


# ./ and name/../ steps a path may take before it gets where it goes: /etc/./hosts, /tmp/../etc/hosts
_CLIMB = r"(?:(?:\.|[^\s;&|<>\"'`()/]+/+\.\.)/+)*"
# System files that decide who may log in, what runs as root or at boot, and where host names resolve
_SYSTEM_FILE = (r"/+" + _CLIMB + r"(?:private/+)?etc/+(?:\./+)*(?:sudoers(?:\.d)?|passwd|shadow|group|gshadow|ssh/+sshd?_config(?:\.d)?|hosts"
                r"|resolv\.conf|pam\.d|security|cron(?:tab|\.\w+)?|anacrontab|systemd|udev|init\.d|rc\.local|profile(?:\.d)?"
                r"|bash\.bashrc|zshenv|zshrc|zprofile|environment|ld\.so\.preload|ld\.so\.conf(?:\.d)?|doas\.conf|xdg/+autostart"
                r"|launchd\.conf|paths(?:\.d)?)(?![\w.-])" + _PATH_CH + r"*"
                r"|/+(?:\./+)*var/+spool/+cron\b" + _PATH_CH + r"*"
                r"|/+(?:\./+)*(?:usr/+)?lib/+systemd/+" + _PATH_CH + r"*"
                r"|/+(?:\./+)*Library/+Launch(?:Agents|Daemons)\b" + _PATH_CH + r"*")
# Jobs one user starts at login: launchd agents, systemd user units, desktop autostart entries
# A path that holds a folder somewhere in it is found by a look ahead, then read once to its end: a word made of the
# folder name over and over is not tried again from every place the name could end.
_AUTOSTART = (r"(?=" + _PATH_CH + r"*?/(?:Library/+LaunchAgents|\.config/+(?:systemd/+user|autostart))(?![\w.-]))"
              + _PATH_CH + r"*")
_GIT_HOOK = r"(?=" + _PATH_CH + r"*?\.git/+hooks(?![^\s;&|<>\"'`()/]))" + _PATH_CH + r"*"
_AUTHORIZED_KEYS = _PATH_CH + r"*authorized_keys2?(?![\w.-])"
# Shell startup files, at the start of a path word or after a folder: notes.bashrc is no startup file
_STARTUP_FILE = (r"(?:" + _PATH_CH + r"*/)?(?:\.(?:bashrc|bash_profile|bash_login|bash_aliases|bash_logout|profile|zshrc|zprofile"
                 r"|zshenv|zlogin|kshrc|cshrc|tcshrc)|\.config/+fish/+config\.fish)(?![\w.-])|\$PROFILE\b")
_SSH_CONFIG = (r"(?=" + _PATH_CH + r"*?(?:\.ssh/+config|/etc/+ssh/+ssh_config(?:\.d/)?)(?![\w.-]))" + _PATH_CH + r"*")
_ADMIN_GROUP = r"(?:sudo|wheel|admin|admins|root|adm|sudoers|administrators)"
# A sudoers file by a relative path or a copy of one: sudoers.d/deploy is installed as it is written
_SUDOERS_FILE = r"(?:" + _PATH_CH + r"*/)?sudoers(?:\.d/+" + _PATH_CH + r"*|(?![\w.-]))"
# The ssh folder of a user, and the default keys in it that ssh offers to every host
_SSH_DIR = r"(?:~|\$\{?HOME\}?|/+(?:home/+[\w.-]+|root|Users/+[\w.-]+))?/*\.ssh"
_DEFAULT_KEY = _SSH_DIR + r"/+id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?![\w.-])"
# ssh, scp, rsync or git run with host key checks off. accept-new still checks a host it has seen before; no, off and
# false take any key, so anyone in the middle is let in. Read as written too: -o "StrictHostKeyChecking no" is quoted.
_TRUST_OFF_REASON = "connect over SSH without checking who the host is (StrictHostKeyChecking=no, UserKnownHostsFile=/dev/null)"
# The client at the command place, so ssh named in an echo or a message is not read as one
_SSH_TRUST_OFF = re.compile(r"(?:" + _at_command(r"(?:ssh|scp|sftp|rsync|autossh|sshpass|sshfs)") + r"|" + _first("hg", r"\bGIT_SSH_COMMAND=")
                            + r")(?=[^|;&\n]*?(?:StrictHostKeyChecking[ \t]*=?[ \t]*[\"']?(?:no|off|false)\b"
                            r"|UserKnownHostsFile[ \t]*=?[ \t]*[\"']?/dev/null\b))", re.I)
# Sites that keep an upload for anyone with the link, or show a request to whoever made the address
# A subdomain needs no reading of its own: (?:[\w-]+\.)* before the name read every dotted word again from each place.
_SHARE_HOST = (r"(?<![\w-])(?:transfer\.sh|file\.io|0x0\.st|bashupload\.com|temp\.sh|termbin\.com|ix\.io|paste\.rs|pastebin\.com"
               r"|hastebin\.com|paste\.ee|dpaste\.(?:com|org)|webhook\.site|requestbin\.(?:com|net)|pipedream\.net"
               r"|ngrok(?:-free)?\.(?:io|app|dev)|requestcatcher\.com|beeceptor\.com|interactsh\.com"
               r"|oast\.(?:fun|live|me|pro|site|online)|burpcollaborator\.net)(?![\w-])")
# Clients that run the SQL or script they are given, as an argument, with -c / -e / --eval, or on their input
_DB_CLIENT = (r"(?:sqlite3?|psql|mysql|mariadb|mongo|mongosh|duckdb|sqlcmd|clickhouse-client|cockroach|redis-cli|cqlsh|turso"
              r"|litecli|pgcli|mycli)")
# A database file or a backup, by its name alone: app.db, prod.sqlite3, db.dump, backups, backup_0611, settings.py.bak
_DATA_NAME = re.compile(r"[^/]*\.(?:db|sqlite\d?|db3|dump)(?:-wal|-shm|-journal)?|[^/]*backups?(?:[_.-][^/]*)?", re.I)
_BAK_NAME = re.compile(r"(?P<edited>[^/]+)\.bak", re.I)
# Where a test or a tool keeps scratch files: deleting a database there loses nothing kept
_TEMP_PATH = re.compile(r"(?:/private)?/tmp/|/var/folders/|\$\{?TMPDIR\}?/")
# npm, pnpm, yarn and bun options that take the next word as their value: npm install --prefix web is no package
_NPM_VALUE_OPTION = (r"(?:--(?:prefix|registry|workspace|filter|tag|cache|cache-dir|cache-folder|userconfig|dir|cwd|loglevel|omit"
                     r"|include|install-strategy|modules-folder|network-timeout|global-folder)|-[wFC])")
_NPM_INSTALL = (r"\b(?:npm|pnpm|yarn|bun)(?:[ \t]+global)?[ \t]+(?:add|i|in|ins|inst|insta|instal|install|isnt|isnta|isntal|isntall)"
                r"(?:[ \t]+(?:" + _NPM_VALUE_OPTION + r"(?:=[^\s|;&]*|[ \t]+(?![-|;&<>])[^\s|;&]+)"
                r"|(?!" + _NPM_VALUE_OPTION + r"(?![\w-]))-[^\s|;&]*))*"
                r"[ \t]+(?![-|;&<>]|\d*[<>])[^\s|;&]")
# A secret file named as a word, never after a host name (scp host:~/.env . fetches it)
_SECRET_WORD = r"(?:[^\s|;&\"'<>:]*/)?" + SECRET_FILE + r"(?![\w.-])"
_SECRET_NAME = re.compile(_SECRET_WORD, re.I)  # one word, quotes taken off
# Commands that put one file's contents into another: an archive, a copy, an encoding
_PACKS = re.compile(_at_command(r"(?:tar|zip|7z|7za|7zz|7zr|gzip|bzip2|xz|zstd|cp|base64|gpg|openssl)") + r"(?P<args>" + _CMD_TAIL + r")", re.I)
# What an upload sends: curl -F f=@x, -d @x, --data-binary @x, -T x, --upload-file x; wget --post-file=x; nc host < x
# (-sd is -s -d; the letter that takes the file is the last one, so -dddd... has one reading)
_UPLOADED = re.compile(r"(?:[ \t](?:-(?-i:[a-zA-Z]*[dF])(?![a-zA-Z])|--data[\w-]*|--form)[ \t=]*[\"']?(?:[\w.-]+=)?@"
                       r"|[ \t](?:-(?-i:[a-zA-Z]*T)(?![a-zA-Z])|--upload-file|--post-file|--body-file)[ \t=]*[\"']?|<[ \t]*[\"']?)"
                       r"(?P<file>[^\s|;&\"'<>]+)", re.I)
_SENDS = re.compile(_at_command(r"(?:curl|wget|nc|ncat|netcat|socat)") + r"(?P<args>" + _CMD_TAIL + r")", re.I)
_SENDS_REMOTE = re.compile(_at_command(r"(?:scp|rsync|sftp)") + r"(?P<args>" + _CMD_TAIL + r")", re.I)
_REMOTE_WORD = re.compile(r"(?:[\w.-]+@[\w.-]+|[\w.-]{2,}):(?!//)")  # D:/backup is a Windows drive, not a host
# What an exclude option names is left out: tar --exclude .env, zip -r a.zip . -x .env pack no .env
_PACK_EXCLUDES = {"tar": frozenset(("--exclude", "--exclude-from", "-X")), "zip": frozenset(("-x", "--exclude"))}
# scp, sftp and rsync options that take the next word: scp -i key.pem names the key it logs in with, not a file it sends
_COPY_VALUE_OPTIONS = {
    "scp": frozenset(("-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X")),
    "sftp": frozenset(("-B", "-b", "-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-R", "-S", "-s", "-X")),
    "rsync": frozenset(("-e", "-f", "-B", "-T", "-M", "--exclude", "--include", "--filter", "--exclude-from", "--include-from",
                        "--files-from", "--rsh", "--rsync-path", "--temp-dir", "--password-file", "--log-file", "--port",
                        "--partial-dir", "--backup-dir", "--suffix", "--compare-dest", "--copy-dest", "--link-dest",
                        "--chmod", "--chown", "--timeout", "--bwlimit", "--max-size", "--min-size")),
}


def _unquoted_words(args):
    return [w.strip("\"'") for w in args.split()]


def _command_name(match):
    """The command a match of _at_command(...) + (?P<args>...) runs, without its folder: tar, scp."""
    return os.path.basename(match.group(0)[:match.start("args") - match.start()].split()[-1]).lower()


def _packed_words(match):
    """The files a pack reads and writes: every word but options and what an exclude option names. tar --exclude
    takes the next word, zip -x every word up to the next option."""
    tool = _command_name(match)
    excludes, words, left_out = _PACK_EXCLUDES.get(tool, frozenset()), [], 0  # -1: every word up to the next option
    for word in _unquoted_words(match.group("args")):
        if word.startswith("-"):
            left_out = (-1 if tool == "zip" else 1) if word in excludes else 0
        elif left_out:
            left_out = -1 if left_out < 0 else left_out - 1
        else:
            words.append(word.rstrip("/"))
    return words


_REDIRECT_WORD = re.compile(r"[0-9]*(?:&>>?|>>?|<)(.*)")


def _copy_operands(match):
    """(sources, destination) of an scp, sftp or rsync match: its words other than options and their values. The
    last one is where the files go."""
    takes_value, operands, skip = _COPY_VALUE_OPTIONS.get(_command_name(match), _COPY_VALUE_OPTIONS["scp"]), [], False
    for word in _unquoted_words(match.group("args")):
        redirect = _REDIRECT_WORD.match(word)
        if skip:
            skip = False
        elif redirect:  # > log, 2>&1, >>log: where the output goes, not a file copied
            skip = not redirect.group(1)
        elif word.startswith("-"):
            skip = word in takes_value
        else:
            operands.append(word)
    return operands[:-1], (operands[-1] if operands else "")


def _sends_to_host(match, names):
    """Whether an scp, sftp or rsync match sends a file to a host whose word names() accepts."""
    sources, dest = _copy_operands(match)
    return bool(_REMOTE_WORD.match(dest)) and any(names(w) for w in sources if not _REMOTE_WORD.match(w))


class _SendsSecretFile:
    """scp, sftp or rsync with a secret file among the files it sends to a host. scp host:/srv/.env . fetches a
    secret and sends none, and rsync --exclude .env ./ host: leaves it out."""
    pattern = "scp rsync sftp"  # what _rules_for reads

    def search(self, text):
        for m in _SENDS_REMOTE.finditer(text):
            if _sends_to_host(m, lambda w: bool(_SECRET_NAME.fullmatch(w.rstrip("/")))):
                return m
        return None


class _PackThenSend:
    """A rule written as code: a secret file packed or copied into another file (tar czf b.tgz .env, cp .env x) that
    the same command then uploads (curl -F f=@b.tgz, scp x host:). Each pack whose words name a secret, or a file an
    earlier pack wrote, adds its words to the packed names; an upload of one of them matches. Read once, left to
    right, so it stays linear."""
    pattern = "tar cp curl wget scp rsync nc"  # what _rules_for reads to pick the rules a guess needs

    def search(self, text):
        packed = set()
        for m in _PACKS.finditer(text):
            words = _packed_words(m)
            names = {os.path.basename(w) for w in words}
            if any(_SECRET_NAME.fullmatch(w) for w in words) or names & packed:
                packed |= names
        if not packed:
            return None
        for m in _SENDS.finditer(text):
            for up in _UPLOADED.finditer(m.group("args")):
                if os.path.basename(up.group("file").rstrip("/")) in packed:
                    return up
        for m in _SENDS_REMOTE.finditer(text):
            if _sends_to_host(m, lambda w: os.path.basename(w.rstrip("/")) in packed):
                return m
        return None


# tar modes that put files in: c creates, r appends, u updates, also as GNU's shortened --cre, --app, --upd. The letters
# before the first of c, r and u are none of them, so a word has one reading. Case matters: tar -C dir changes folder
_TAR_CREATES = re.compile(_long("create", 3) + "|" + _long("append", 3) + "|" + _long("update", 3)
                          + r"|-?[abd-qstv-zA-Z]*[cru][a-zA-Z]*")
_SECRET_FOLDER = re.compile(r"(?:[^\s|;&\"'<>:]*/)?\.(?:ssh|aws|gnupg|kube)(?:/\*)?", re.I)


class _PacksSecret:
    """An archive made with a secret file or folder in it (tar czf b.tgz .env, zip -r b.zip ~/.ssh): the usual way a
    secret is carried off. tar only when it puts files in (c, r, u): tar xzf b.tgz .env takes one out. 7z only with a
    or u, zip not with -d, which takes a file out. What an exclude option names is left out (tar --exclude .env)."""
    pattern = "tar zip 7z 7za 7zz 7zr"  # what _rules_for reads

    def search(self, text):
        for m in _PACKS.finditer(text):
            tool = _command_name(m)
            if tool not in ("tar", "zip", "7z", "7za", "7zz", "7zr"):
                continue
            args = _unquoted_words(m.group("args"))
            if tool == "tar" and not any(_TAR_CREATES.fullmatch(w) and (w.startswith("-") or i == 0)
                                         for i, w in enumerate(args)):
                continue
            if tool.startswith("7z") and args[:1] not in (["a"], ["u"]):
                continue
            if tool == "zip" and ("-d" in args or "--delete" in args):
                continue
            if any(_SECRET_NAME.fullmatch(w) or _SECRET_FOLDER.fullmatch(w) for w in _packed_words(m)):
                return m
        return None


# a redirect into a file that keeps what it gets: not /dev/null, stdout or stderr, or &1
_ENV_SAVED = r">>?[ \t]*(?![ \t]|&|/dev/(?:null|stdout|stderr)\b)"


_RM_ARGS = re.compile(_first("rb", r"(?<!git )(?<![\w.-])rm\b") + r"(?P<args>[^|;&\n]*)", re.I)
_SED_ARGS = re.compile(_first("sb", r"(?<![\w.-])sed\b") + r"(?P<args>[^|;&\n]*)")
# sed -i.bak, sed -i .bak, sed --in-place=.bak: the macOS way to edit in place leaves a .bak of each file
_SED_KEEPS_BAK = re.compile(r"-[a-zA-Z]*i\.?bak|--in-place=\.?bak")


def _sed_edited_names(text):
    """Names of the files that a sed in text edits in place keeping a .bak of each."""
    names = set()
    for m in _SED_ARGS.finditer(text):
        words = _unquoted_words(m.group("args"))
        keeps = any(_SED_KEEPS_BAK.fullmatch(w) for w in words)
        keeps = keeps or any(a == "-i" and b in (".bak", "bak") for a, b in zip(words, words[1:]))
        if keeps:
            names |= {os.path.basename(w) for w in words if not w.startswith("-")}
    return names


def _deletes_data(word, edited):
    """Whether rm of word loses a database file or a backup. Not in a scratch folder, and not the .bak that a sed of
    the same command left of a file it edited (sed -i.bak 's/a/b/' f && rm f.bak)."""
    if word.startswith("-") or _TEMP_PATH.match(word):
        return False
    name = os.path.basename(word.rstrip("/"))
    bak = _BAK_NAME.fullmatch(name)
    return bool(_DATA_NAME.fullmatch(name) or (bak and bak.group("edited") not in edited))


class _DeletesDataFile:
    """rm of a database file or a backup, read a word at a time so a long name is read once."""
    pattern = _RM_ARGS.pattern  # what _rules_for reads: rm

    def search(self, text):
        edited = None
        for m in _RM_ARGS.finditer(text):
            words = _unquoted_words(m.group("args"))
            if "--cached" in words:
                continue
            edited = _sed_edited_names(text) if edited is None else edited
            if any(_deletes_data(w, edited) for w in words):
                return m
        return None


_SSH_ARGS = re.compile(_at_command(r"(?:ssh|autossh)") + r"(?P<args>" + _CMD_TAIL + r")")
# ssh options that take a value, the rest of the word or the next one; autossh adds -M port
_SSH_VALUE_FLAGS = "BbcDEeFIiJLlmOopQRSWw"


def _opens_reverse_tunnel(tool, words):
    """Whether ssh options before the host open a reverse tunnel: -R port:..., -o RemoteForward=... The words after
    the host are the remote command (ssh host grep -R x) and are not read."""
    takes_value = _SSH_VALUE_FLAGS + ("M" if tool == "autossh" else "")
    words = iter(words)
    for word in words:
        if not word.startswith("-") or word == "--":
            return False
        for i, flag in enumerate(word[1:], 1):
            if flag in takes_value:
                value = word[i + 1:] or next(words, "")
                if flag == "R" or (flag == "o" and value.lower().startswith("remoteforward")):
                    return True
                break
    return False


class _ReverseTunnel:
    """ssh or autossh opening a port on the remote host that leads back into this machine."""
    pattern = "ssh autossh -R"  # what _rules_for reads

    def search(self, text):
        for m in _SSH_ARGS.finditer(text):
            if _opens_reverse_tunnel(_command_name(m), _unquoted_words(m.group("args"))):
                return m
        return None


# Shell commands. "deny" blocks the call. "ask" asks the user.
# pip install -q -r requirements.txt, and nothing after it but options: it installs what a file of the project lists
_PIP_QUIET_FILE = (r"(?:(?:-q+|--quiet|--no-cache-dir|--disable-pip-version-check)[ \t]+)+-r[ \t]+(?![\"']?\w+:)[^\s|;&<>]+"
                   r"(?:[ \t]+(?:-q+|--quiet|--no-cache-dir|--disable-pip-version-check))*[ \t]*(?=$|[|;&\n)]|\d?>)")
BASH_RULES = [
    ("deny", "pipe a download into a shell",
     re.compile(r"(?:^|(?<=[;&\n])|(?<=\|\|))(?=(?P<dl>(?:[^|;&\n]|\|(?!\|))*?" + _DL_WORD + r"))(?P=dl)"
                r"[^|;&\n]*(?=\|)" + _TO_SHELL + r"|" + _DL_GROUP + _TO_SHELL + r"|\|\s*(?:iex|Invoke-Expression)\b", re.I)),
    # Text decoded or rewritten on its way into a shell cannot be read here (base64 -d, rev, tr, sed, a
    # program's output): the shell runs whatever comes out. Asked, since sed ... | sh is sometimes meant.
    ("ask", "run text that is decoded or generated on its way into a shell (it cannot be checked)",
     re.compile(r"(?:^|(?<=[;&\n])|(?<=\|\|))(?=(?P<gx>(?:[^|;&\n]|\|(?!\|))*?" + _MAKES_TEXT + r"))(?P=gx)"
                r"[^|;&\n]*(?=\|)" + _TO_SHELL
                + r"|" + _first("gs", r"(?<![\w.-])(?:(?:ba|z|da|k|fi)?sh|source|eval)(?![\w.-])")
                + r"[^|;&\n]{0,40}?(?:<\(|\$\()[^)(]{0,300}?" + _DECODES
                # what eval "$(... | base64 -d)" carries: the decoded text in command position
                + r"|(?:^|(?<=[;&|\n]))[ \t]*(?:\$\(|`)[^)`(]{0,300}?" + _DECODES, re.I)),
    # xargs and parallel hand what comes in on their input to a shell as its code: xargs bash -c, xargs -I{} sh -c {},
    # parallel bash -c {}, xargs eval. The input cannot be read here. A program of its own (bash -c 'shellcheck {}')
    # only takes the input as an argument.
    ("ask", "run what comes in on the input as shell code (it cannot be checked)",
     re.compile(_first("xa", r"(?<![\w.-])(?:xargs|parallel)(?![\w.-])")
                + r"(?:[ \t]+(?:-[IJnPLdasE][ \t]+(?![-|;&])[^\s|;&]+|-(?![IJnPLdasE](?=[ \t]))[^\s|;&]+))*?[ \t]+(?:[^\s|;&()`]*/)?"
                r"(?:(?:ba|z|da|k|fi|a|tc|c|mk)?sh(?:[ \t]+-(?!\w*c)\w+)*[ \t]+-\w*c\w*"
                r"(?:[ \t]+[\"']?(?:\{\}|\{1\}|%|\$\*|\$@|\$0|\$1)[\"']?)?(?=[ \t]*(?:$|[|;&)\n]|::: )|[ \t]+_\b)"
                r"|eval)(?![\w.-])")),
    # ... or let the input pick the command, the git subcommand or an option: xargs -I{} {}, xargs -I{} git {},
    # xargs -I{} git push --{} origin main, xargs -I{} rm -r{} /. xargs -I{} git add {} only names files.
    ("ask", "let what comes in on the input choose the command or its options (it cannot be checked)",
     re.compile(_first("xp", r"(?<![\w.-])(?:xargs|parallel)(?![\w.-])")
                + r"(?=[^|;&\n]*?[ \t](?:-[IJ]|--replace\b|-i)|[ \t]+(?:-[^\s|;&]+[ \t]+)*(?:[^\s|;&()`]*/)?(?:git|rm)\b"
                r"|[^|;&\n]*\{\})"
                r"(?:[ \t]+(?:-[IJnPLdasE][ \t]+(?![-|;&])[^\s|;&]+|-(?![IJnPLdasE](?=[ \t]))[^\s|;&]+))*?[ \t]+(?:[\"']?\{\}[\"']?(?=[ \t]|$)"
                r"|(?:[^\s|;&()`]*/)?git(?:[ \t]+-[^\s|;&]+)*[ \t]+[\"']?\{\}"
                r"|(?:[^\s|;&()`]*/)?(?:git|rm)\b[^|;&\n]*?[ \t]-{1,2}\w*\{\})")),
    # An interpreter with no program of its own runs what the pipe sends. `| python3 -m json.tool`,
    # `| python3 -c ...`, `| node -e ...` and `| python3 script.py` only read the download as data.
    ("deny", "pipe a download into an interpreter",
     re.compile(r"(?:^|(?<=[;&\n])|(?<=\|\|))(?=(?P<di>(?:[^|;&\n]|\|(?!\|))*?" + _DL_WORD + r"))(?P=di)"
                r"[^|;&\n]*(?=\|)" + _TO_INTERPRETER + r"|" + _DL_GROUP + _TO_INTERPRETER, re.I)),
    ("deny", "delete a root, home, system or parent directory", re.compile(_RM + _RM_TARGET + _END)),
    ("ask", "delete everything in the current directory",
     re.compile(_RM + r"(?:(?:\./+)*" + _GLOB + r"*[*?]" + _GLOB + r"*/*|\.|\./+)" + _END)),
    # A folder outside the project: one that climbs out (../old), one under the home folder (~/.cache/pip) or any
    # absolute path but the temp folders. Recursive only: rm -f ~/x.lock removes one file. A word after > or < is
    # where output goes, not what rm removes.
    ("ask", "delete a folder outside the project",
     re.compile(_RM_R + r"(?:\.\./|(?:~|\$HOME|\$\{HOME\})/|(?!/+(?:private/+)?(?:tmp|var/+tmp|var/+folders)(?=/|$|[\s\"';&|)]))/)"
                r"[^\s\"';&|)]*" + _END)),
    ("deny", "world-writable permissions", re.compile(r"\bchmod\s+(?:-(?![rwxXst]+\s)\S+\s+)*(?:--\s+)?(?:0?[0-7]?777|(?=[ug]*[ao])[ugoa]+[+=][rwxXst]*w[rwxXst]*)\b")),
    # Started once per segment: from every eval the rest of the segment would be read again. An option before
    # -c has no c, so bash -c -c -c ... has one reading.
    ("deny", "run a download as shell code",
     re.compile(_first("sc", r"(?<![\w.-])(?:(?:ba|z|da|k|fi)?sh\s+(?:-(?!\w*c)\w+\s+)*-\w*c\w*|eval)(?![\w.-])")
                + r"\s+[\"']?[^\"'|;&\n]*\$\(\s*(?:[^\s|;&()`]*/)?(?:curl|wget)\b"
                                              # what bash -c "$(curl ...)" carries: the download's output in command position
                                              r"|(?:^|[;&|]\s*)(?:\$\(|`)\s*(?:[^\s|;&()`]*/)?(?:curl|wget)\b"
                                              r"|" + _first("hs", r"\b(?:ba|z|da|k|fi)?sh\b") + r"[^|;&\n]*<<<[ \t]*[\"']?\$\(\s*(?:[^\s|;&()`]*/)?(?:curl|wget)\b", re.I)),
    ("deny", "fork bomb", re.compile(r"(?<![\w:])([\w:]+)\s*\(\)\s*\{(?:[^}#]|#[^\n]*\n){0,200}?\1\s*\|\s*\1\s*&")),
    # Python and Perl connect a socket and hand it to a shell: socket ... connect ... dup2 or pty.spawn, open(STDIN,">&S")
    ("deny", "reverse shell", re.compile(_DEV_NET_USE + r"|" + _first("nc", r"\bnc\b") + r"[^|;&\n]*[ \t]-e\s|" + _first("ncat", r"\bncat\b") + r"[^|;&\n]*--exec|"
                                     + _first("socat", r"\bsocat\b") + r"[^|;&\n]*exec:"
                                     r"|\bsocket\b[^\n]{0,200}?\bconnect\s*\([^\n]{0,200}?(?:\bdup2\s*\(|\bpty\.spawn\b|\bopen\s*\(\s*STD(?:IN|OUT|ERR)\b)", re.I)),
    ("deny", "send credentials or keys over the network",
     # from the first secret of a segment only: every later one reads on to the same | (cat a.env a.env ... stays linear).
     # The run of spaces and = after -d is taken whole: read again by the name that follows, curl -d==== took a minute.
     re.compile(_first("sk", r"(?:\.ssh/|(?<![\w.-])" + SECRET_FILE + r"(?![\w.-]))") + r"[^|;&\n]*\|\s*(?:curl|wget|nc)\b|" + _first("up", r"\b(?:curl|wget)\b")
                + r"[^|;&\n]*[ \t](?:(?:-(?-i:[a-zA-Z]*[dF])(?![a-zA-Z])|--data(?!-raw\b)[\w-]*|--form(?!-string\b))(?=(?P<sd>[\s=]*))(?P=sd)[\"']?(?:\w+=)?@?|(?:-(?-i:[a-zA-Z]*T)(?![a-zA-Z])|--upload-file|--post-file)(?=(?P<st>[\s=]*))(?P=st)[\"']?(?!@))[^\s|;&\"']*?"
                r"(?:\.ssh/|\.aws/|(?<![\w.-])" + SECRET_FILE + r"(?![\w.-]))", re.I)),
    ("deny", "send environment variables over the network", re.compile(r"\b(?:env|printenv|set)\b\s*\|\s*(?:curl|wget|nc|ncat|netcat|socat)\b", re.I)),
    ("deny", "disable TLS verification globally", re.compile(r"git\s+config\s+(?:--global\s+)?http\.sslVerify\s+false|NODE_TLS_REJECT_UNAUTHORIZED=0|npm\s+config\s+set\s+strict-ssl\s+false", re.I)),  # haetae:ignore
    # git may carry options before the subcommand: git -c user.name=x commit --no-verify
    ("deny", "skip git hooks", re.compile(_first("gc", _GIT) + _OPTS + r"[ \t]+(?:commit\b[^;&|\n]*[ \t](?:--no-verify|-n)\b|(?:push|merge|rebase|am|cherry-pick)\b[^;&|\n]*[ \t]--no-verify\b)|" + _first("git", r"\bgit\b") + r"[^;&|\n]*[ \t]core\.hooksPath(?:=|(?:[ \t]*\d*(?:[<>]{1,2}|&>)&?[ \t]*[^\s;&|<>]+){0,4}[ \t]+(?!\d*[<>&])[^\s;&|<>#])", re.I)),
    # git takes a shortened long option (--forc) and short options together (-uf); +branch is a force push too.
    ("deny", "force push", re.compile(_first("gp", _GIT) + _OPTS + r"[ \t]+push\b[^;&|\n]*[ \t](?:--for(?:ce?)?\b(?!-)|-[46dnquv]*f[46dnquv]*\b|\+\S+|[^\s:;&|]+:\+\S*)")),
    ("ask", "delete branches or tags on the remote",
     re.compile(_first("gx", _GIT) + _OPTS + r"[ \t]+push\b[^;&|\n]*[ \t](?:" + _long("delete", 2) + r"|-[46nquv]*d[46nquv]*\b|" + _long("mirror", 2)
                + r"|" + _long("prune", 3) + r"|:[^\s:;&|]+)")),
    # An alias set on the command line can hide any command behind a harmless name. Single-quoted text
    # is blanked before rules read it, so -c '...' is asked about whatever it sets. GIT_CONFIG_PARAMETERS
    # is git's own carrier for -c and always single-quoted, so setting it at all is asked about.
    ("ask", "define a git alias on the command line (it can run any command)",
     re.compile(_first("ga", _GIT) + r"(?:[^;&|\n]*?[ \t](?:(?-i:-c)[ \t]*|--config-env[ \t=]+)[\"']?alias\.[^\s=|;&]+="
                # quoted text is blank here: git -c '' x sets something unread, and git grep -c '' only counts
                r"|(?!(?:[ \t]+(?:(?-i:-C)[ \t]+[^\s;&|]+|--no-pager))*[ \t]+grep[ \t])[^;&|\n]*?[ \t](?:(?-i:-c)[ \t]*|--config-env[ \t=]+)''(?=[ \t]))"
                r"|\bGIT_CONFIG_KEY_\d+=(?:[\"']?alias\.|''(?=[ \t]))"
                r"|" + _first("gp", r"\bGIT_CONFIG_PARAMETERS=[^\s|;&]"), re.I)),
    # Settings that make git run a program: the ssh it connects with, a filesystem monitor, an external diff,
    # a credential helper, the gpg it signs with. GIT_SSH_COMMAND=ssh -i key only changes ssh's options. Quoted
    # text is blanked before rules read it, and GIT_SSH_COMMAND="ssh -i ~/.ssh/key" is common, so a quoted value
    # is left alone. The ssh settings count only before a command that connects (fetch, push, clone, ...).
    ("ask", "set a program for git to run (ssh command, fsmonitor, diff, credential helper or gpg)",
     re.compile(_first("gk", _GIT) + r"[^;&|\n]*?[ \t](?:-c[ \t]*|--config-env[ \t=]+)[\"']?(?:" + _GIT_RUNS_KEY + r"="
                + r"|" + _GIT_HELPER + r"=(?:!|[^\s\"'|;&]*/))"
                + r"|\bGIT_CONFIG_KEY_\d+=[\"']?(?:" + _GIT_RUNS_KEY + r"|" + _GIT_HELPER + r")(?=[\"'\s]|$)"
                + r"|(?<![\w.-])GIT_(?:ASKPASS|EXTERNAL_DIFF)=(?!$|[ \t;&|])"
                # the ssh git connects with, read once per line and only when the line connects somewhere
                + r"|(?:^|(?<=\n))(?=[^\n]*?[ \t](?:fetch|pull|push|clone|ls-remote|submodule|remote(?:[ \t]+-\S+)*[ \t]+(?:update|show|prune|set-head)"
                r"|archive[^\n]*?[ \t]--remote)\b)"
                r"(?=(?P<gs>[^\n]*?(?:(?<![\w.-])GIT_SSH=(?!$|[ \t;&|])|(?<![\w.-])GIT_PROXY_COMMAND=(?!$|[ \t;&|])"
                r"|(?<![\w.-])GIT_SSH_COMMAND=(?!(?:[^\s\"'|;&]*/)?ssh(?:\.exe)?(?:[ \t]|$)|[\"'])(?!$|[ \t;&|])"
                r"|[ \t]-c[ \t]*[\"']?core\.sshCommand=|\bGIT_CONFIG_KEY_\d+=[\"']?core\.sshCommand(?=[\"'\s]|$))))(?P=gs)", re.I)),
    ("ask", "stage a secret file (.env, a private key or credentials) for commit",
     re.compile(_first("gs", _GIT) + _OPTS + r"[ \t]+(?:add|stage|commit)\b[^;&|\n]*?[ \t][\"']?(?:[^\s\"'|;&]*/)?" + SECRET_FILE
                + r"[\"']?(?=$|[\s;&|)])", re.I)),
    ("deny", "delete a root, home, system or parent directory",
     re.compile(_FIND_AT + r"(?:/+|~/?|\$HOME/?|\$\{HOME\}/?|\.\./?|/+(?:etc|usr|bin|sbin|lib|var|opt|System|Library|Applications"
                r"|home|Users|private)(?:/[^/\s\"';&|)]+)?/?)[\"']?(?=[ \t])" + _FIND_DELETE)),
    ("ask", "delete everything in the current directory",
     re.compile(_FIND_AT + r"(?:\./?|\*)[\"']?(?=[ \t])" + _FIND_DELETE + r"|" + _FIND_HERE + _FIND_DELETE)),
    ("ask", "overwrite a file so it cannot be recovered",
     re.compile(_at_command("shred") + _CMD_TAIL + r"[ \t][^-\s|;&]|" + _at_command("xargs")
                + r"(?:[ \t]+-" + _SEG_CH + r"+(?:[ \t]+(?!" + _PATH + r"shred(?![\w.-]))[^-\s|;&()`]" + _SEG_CH + r"*)?)*[ \t]+"
                + _PATH + r"shred(?![\w.-])")),
    # An agent that a web page talks into it could turn its own guard off first.
    ("ask", "turn off a guard (haetae, Claude Code hooks or permissions)",
     re.compile(_first("pl", r"\bclaude[ \t]+plugins?[ \t]+(?:disable|uninstall|remove|rm)\b") + r"[^|;&\n]*\bhaetae\b"
                r"|" + _first("cl", r"\bclaude\b") + r"[^|;&\n]*[ \t](?:--dangerously-skip-permissions\b|--permission-mode[ \t=]+bypassPermissions\b)"
                r"|(?<![0-9&])>>?[ \t]*[\"']?" + _SETTINGS
                + r"|" + _first("te", r"\btee\b") + r"[^|;&\n]*[ \t][\"']?" + _SETTINGS
                + r"|" + _first("se", r"\bsed\b") + r"(?=[^|;&\n]*[ \t]-i)[^|;&\n]*[ \t][\"']?" + _SETTINGS
                + r"|" + _at_command(r"(?:mv|cp|install|ln)") + _CMD_TAIL + r"[ \t][\"']?" + _SETTINGS + r"[\"']?[ \t]*(?=$|[;&|\n)])"
                # moving the file away drops it; a link gives it a name the checks do not know
                + r"|" + _at_command("mv") + _CMD_TAIL + r"[ \t][\"']?" + _SETTINGS
                + r"|" + _first("gmv", _GIT) + _OPTS + r"[ \t]+mv\b[^|;&\n]*[ \t][\"']?" + _SETTINGS
                + r"|" + _at_command("ln") + _CMD_TAIL + r"[ \t][\"']?[^\s|;&\"'<>]*\.claude"
                r"(?:[/\\]+(?:settings[\w.-]*\.json|hooks|plugins)(?![\w.-])[^\s|;&\"'<>]*|[/\\]?)(?=[\s\"']|$)"
                r"|\bopen\s*\(\s*[\"'][^\"']*\.claude[/\\]settings[^\"']*[\"']\s*,\s*[\"'][wa]"
                r"|" + _first("rmh", r"(?<![\w-])rm\b") + r"(?![^|;&\n]*[ \t]--cached\b)[^|;&\n]*(?:\.claude[/\\]settings|\.claude[/\\]plugins\S*haetae)", re.I)),
    ("deny", "overwrite a disk device", re.compile(_first("dd", r"\bdd\b") + r"[^|;&\n]*\bof=[\"']?" + _DEVICE + r"|" + _first("mkfs", r"\bmkfs(?:\.\w+)?\b")
                                                # -n for ext2/3/4 and -N for xfs make nothing, they print what would be made
                                                + r"(?:(?<=\.ext2|\.ext3|\.ext4)(?![^|;&\n]*[ \t]-(?-i:[A-Za-z]*n))|(?<=\.xfs)(?![^|;&\n]*[ \t]-(?-i:[A-Za-z]*N))"
                                                r"|(?<!\.ext2)(?<!\.ext3)(?<!\.ext4)(?<!\.xfs)(?![^|;&\n]*-t[ \t]+ext[234]\b[^|;&\n]*[ \t]-(?-i:[A-Za-z]*n))"
                                                r"(?![^|;&\n]*-t[ \t]+xfs\b[^|;&\n]*[ \t]-(?-i:[A-Za-z]*N)))"
                                                + r"[^|;&\n]*[ \t][\"']?/+(?:\./+)*dev/|(?<![0-9&])>\s*" + _DEVICE + r"|"
                                                + _first("wipe", r"\b(?:shred|wipefs)\b") + r"[^|;&\n]*[ \t]/+(?:\./+)*dev/", re.I)),
    ("ask", "discard uncommitted changes (git cannot bring them back)",
     re.compile(_first("gd", _GIT) + _OPTS + r"[ \t]+(?=(?:reset|clean|checkout|restore|stash|switch|rm|worktree|reflog|gc)\b)(?![^;&|\n]*[ \t](?:-h|--help|--version)\b)"
                r"(?:reset\b[^;&|\n]*[ \t](?:--h(?:a(?:rd?)?)?|--me(?:r(?:ge?)?)?)\b"
                r"|clean\b(?![^;&|\n]*[ \t](?:-[a-zA-Z]*n[a-zA-Z]*|--dry[\w-]*)\b)[^;&|\n]*[ \t](?:-[a-zA-Z]*f|--for(?:ce?)?\b)"
                r"|checkout\b[^;&|\n]*[ \t](?:-[qmldpt23]*f[a-zA-Z]*\b|" + _long("force", 2) + r"|--pathspec-from-file\b|\.(?=\s|$)|--\s+\S)"
                # a commit and a path: git checkout HEAD src/a.ts overwrites the file as surely as -- does
                r"|checkout\b(?![^;&|\n]*[ \t](?:-[bBtp]|--orphan|--track|--detach|--patch)\b)"
                r"(?:[ \t]+(?:--(?:conflict|inter-hunk-context)(?:[ \t]+|=)[^\s;&|<>]+|-(?!-(?:conflict|inter-hunk-context)\b)[^\s;&|<>]*))*"
                r"[ \t]+(?!\d*[<>&])(?:\$\([^()\n]*\)|`[^`\n]*`|(?!\$\(|`)[^-\s;&|<>][^\s;&|<>]*)[ \t]+(?!\d*[<>&])[^-\s;&|<>]"
                r"|switch\b[^;&|\n]*[ \t](?:-[qmdt]*f[a-zA-Z]*\b|" + _long("force", 2) + r"|--discard[\w-]*)"
                r"|reflog[ \t]+(?:delete|expire)\b"
                r"|gc\b[^;&|\n]*[ \t]--prune=(?:now|all)\b"
                r"|rm\b(?![^;&|\n]*[ \t]--cached\b)[^;&|\n]*[ \t](?:-[a-zA-Z]*f[a-zA-Z]*|--force)\b"
                r"|worktree[ \t]+remove\b[^;&|\n]*[ \t](?:-f\b|--force\b)"
                # --staged alone only unstages; with --worktree (-SW) it overwrites the files too
                r"|restore\b(?![^;&|\n]*[ \t]--no-worktree\b)(?:(?![^;&|\n]*[ \t](?:--staged|-[a-zA-Z]*S[a-zA-Z]*)\b)"
                r"|(?=[^;&|\n]*[ \t](?:--worktree|-[a-zA-Z]*W[a-zA-Z]*)\b))[^;&|\n]*[ \t](?:[^-\s]|--pathspec-from-file\b)"
                r"|stash\s+(?:drop|clear)\b)")),
    # npm i -D x and yarn add --dev x install as surely as npm i x: options are passed over, and with them the value of
    # those that take one (npm install --prefix web installs no new package)
    ("ask", "install a package (check the name, maintainer and CVEs first)", re.compile(_NPM_INSTALL + r"|\bpip3?\s+install(?![ \t]+(?:--version|--help|-h|--dry-run)(?=[\s;&|)]|$))\s+(?!-r\b|-e\s+\.|--upgrade\s+pip\b|" + _PIP_QUIET_FILE + r")[^\s]|\bpipx\s+install\s+[^\s-]|\buv\s+(?:add|pip\s+install|tool\s+install)\s|\bpoetry\s+add\s|\bcargo\s+add\s|\bgo\s+get\s|\bgem\s+install\s", re.I)),
    # An option that ends in a shell name (-/bin/sh) would start the rule again at its end. bash < <(curl ...)
    # feeds the download to bash as its input, as bash <(curl ...) gives it as a file.
    ("ask", "run a remote script without saving it", re.compile(r"(?:(?<![\w.-])(?:bash|sh|zsh|python3?|node|source)|(?:^|[;&|(]\s*)\.)"
                # -o and -O take a value: bash -O extglob <(curl ...)
                # --rcfile rc and --init-file rc take a value too; curl may come after cd /tmp && in the <( )
                r"(?:\s+(?:[-+][oO]\s+(?![-+(<])|--(?:rcfile|init-file)\s+(?![-+(<])|-)(?![^\s()<|;&]*(?<![\w.-])(?:bash|sh|zsh|python3?|node|source)(?=[\s()<|;&]|$))[^\s()<|;&]+)*\s+(?:0?<\s*)?<\(\s*(?:[^()|\n]*?(?:&&|;)\s*)?(?:[^\s|;&()`]*/)?(?:curl|wget)"
                # BASH_ENV, and ENV for an interactive sh, name a file the shell runs first
                # only where it sets the variable for the command: bash -c true ENV=<(curl ...) passes it as a word
                r"|(?:^|(?<=[;&|(\n]))[ \t]*(?:export[ \t]+|" + _RUNS_NEXT + r"){0,8}(?:\w+=[^\s|;&()`<]*[ \t]+)*(?:BASH_)?ENV=<\(\s*(?:[^()|\n]*?(?:&&|;)\s*)?(?:[^\s|;&()`]*/)?(?:curl|wget)", re.I)),
    ("ask", "delete Docker volumes (database data goes with them)",
     re.compile(r"(?:" + _first("dc", r"(?<![\w.-])docker-compose(?![\w.-])") + _OPTS + _DOWN_V + r"|"
                + _first("dk", r"(?<![\w.-])docker(?![\w.-])") + _OPTS + r"[ \t]+(?:volume[ \t]+(?:rm|remove|prune)\b"
                r"|system[ \t]+prune\b(?:[ \t]+[^\s|;&]+)*?[ \t]+--volumes\b|compose\b" + _OPTS + _DOWN_V + r"))"
                r"(?![^|;&\n]*[ \t](?:--help|--dry-run)\b)")),
    # find picks the secret files by name or folder and hands each to a reader: find . -name .env -exec cat {} \;,
    # find ~/.ssh -type f -exec cat {} +. Read once per segment from the find.
    ("ask", "read a secret file (.env, a private key or credentials), which puts its values in front of the model",
     re.compile(_first("fs", r"(?<![\w.-])find(?![\w.-])")
                + r"(?=[^|;&\n]*?(?:" + _SECRET_AT + r"|(?<=[\s/~])\.(?:ssh|aws|gnupg)(?=[/\s\"']|$)(?![^|;&\n]*\.pub\b)))"
                r"[^|;&\n]*[ \t]-exec(?:dir)?[ \t]+" + _EXEC_VIA + r"(?:\S*/)?(?:cat|tac|nl|less|more|head|tail|bat|base64|xxd|od"
                r"|hexdump|strings|awk|gawk|sed|cut|sort|grep|egrep|rg|cp|scp|rsync|curl)\b", re.I)),
    ("ask", "read a secret file (.env, a private key or credentials), which puts its values in front of the model",
     re.compile(_first("reader", r"(?<![\w.-])(?:cat|type|less|more|head|tail|tac|nl|bat|scp|rsync|base64|xxd|od|hexdump|strings|awk|gawk|sed|cut"
                                     r"|sort|diff|Get-Content|gc)\b") + _PAST_WRITES % ("rw", "rw") + _SECRET_AT
                # the pattern is read whole, never given back to what follows: a long one would be split every way
                + r"|" + _first("grep", r"(?<![\w.-])(?:grep|egrep|rg)\b") + r"(?:\s+(?:-(?-i:[ABCm])\s+\d+|--(?:after-context|before-context|context|max-count)\s+\d+"
                r"|-(?!(?-i:[ABCm])\s+\d)(?!-(?:after-context|before-context|context|max-count)\s+\d)[^\s|;&]+))*\s+(?=(?P<gw>'[^']*'|\"[^\"]*\"|[^\s'\"|;&-][^\s'\"|;&]*))(?P=gw)[^|;&\n]*?" + _NOT_EXCLUDED + _SECRET_AT
                + r"|" + _first("grepe", r"(?<![\w.-])(?:grep|egrep|rg)\b") + r"(?=[^|;&\n]*\s(?:-[a-zA-Z]*[ef]|--(?:regexp|file)\b))[^|;&\n]*?" + _NOT_EXCLUDED + _SECRET_AT
                + r"|\b(?:open|readFileSync|readFile|read_text|read_bytes|file_get_contents|Get-Content)\s*\(?\s*[\"'][^\"']*?" + _SECRET_AT
                + r"|<\s*[\"']?[^\s\"'|;&<>]*?" + _SECRET_AT
                # cp spreads a secret only as the source; cp .env.example .env writes one.
                + r"|" + _first("cp", r"\bcp\b") + r"[^|;&\n]*?" + _SECRET_AT + r"[\"']?\s+[^\s|;&<>]", re.I)),
    ("ask", "pack a secret file (.env, a private key or credentials) into an archive, the usual way to carry it off",
     _PacksSecret()),
    # a mode that gives every user read (644, 755, o+r, a+r, +r) on a secret file
    ("ask", "let every user on the machine read a secret file (chmod 644 .env)",
     # the mode is found in a lookahead, read once: tried from each mode word, the rest would be read again each time.
     # A numeric mode's last digit is what others get (644, 0644, 44); a symbolic one is found clause by clause where
     # a clause starts, after a space or a comma (o+r, a=r, =r, u=rw,go=r), so a long list is not read again from each
     # clause. [ug]* before [oa] gives the who letters one reading
     re.compile(_first("chs", r"(?<![\w.-])chmod\b") + r"(?=[^|;&\n]*?(?:[ \t][0-7]{0,3}[4-7](?=[ \t])"
                r"|(?<=[ \t,])(?:[ug]*[oa][ugoa]*)?[+=][wxXst]*r[rwxXst]*(?=[ \t,])))[^|;&\n]*?" + _SECRET_AT, re.I)),
    # the cloud metadata service answers anyone on the machine with its cloud credentials (AWS, Azure, GCP, Alibaba)
    ("ask", "ask the cloud metadata service, which hands out this machine's cloud credentials",
     # the word stands as a command (a space after it): http in a URL like fetch('http://169.254.169.254') is not one
     re.compile(_first("md", r"(?<![\w.-])(?:curl|wget|http|https|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?=[ \t])")
                + r"[^|;&\n]*?(?<![\w.-])(?:169\.254\.169\.254|169\.254\.170\.23?|metadata\.google\.internal|metadata(?=/computeMetadata)"
                r"|100\.100\.100\.200|fd00:ec2::254|2852039166|0xa9fea9fe)(?!\d)", re.I)),
    # scp, rsync or sftp sending a secret file to a host, nc fed a secret file, and a secret packed into a file that the
    # same command uploads
    ("deny", "send credentials or keys over the network", _SendsSecretFile()),
    ("deny", "send credentials or keys over the network",
     re.compile(_at_command(r"(?:nc|ncat|netcat|socat|telnet)") + _CMD_TAIL + r"<[ \t]*[\"']?" + _SECRET_WORD, re.I)),
    ("deny", "send credentials or keys over the network", _PackThenSend()),
    # Below: what an administrator or a migration does on purpose, and a planted instruction asks for. Asked, not blocked.
    ("ask", "change a system file that decides who logs in, what runs as root or at startup, or where names resolve "
            "(/etc/sudoers, passwd, sshd_config, hosts, cron, systemd)",
     re.compile(_writes("sf", _SYSTEM_FILE) + r"|" + _first("sfc", r"\bch(?:mod|own|grp|attr)\b")
                + r"[^|;&\n]*[ \t][\"']?/+(?:\./+)*etc/+(?:shadow|gshadow|sudoers|passwd)(?![\w-])")),
    ("ask", "change user accounts or passwords (chpasswd, passwd, or a user added to sudo, wheel, admin or root)",
     # passwd with nothing, an option or one user name after it (passwd -S only shows the status); a user put in an
     # admin group by -G, --ingroup, adduser user group or gpasswd -a; uid 0; macOS and Windows admin groups
     re.compile(_at_command(r"(?:chpasswd|passwd|chpass)")
                + r"(?!\|)(?![ \t]+(?:-[a-zA-Z]*S|--status)\b)(?=[ \t]*(?:$|[;&|\n<>]|\d+[<>])|[ \t]+-|[ \t]+[\w.$@{}-]+[ \t]*(?:$|[;&|\n<>]|\d+[<>]))"
                + r"|" + _at_command(r"(?:usermod|useradd|adduser)") + _CMD_TAIL
                + r"[ \t](?:-[a-zA-Z]*G|-g|--groups|--gid|--ingroup|--add-to-group)[ \t=]*[\"']?(?:[\w.-]+,)*" + _ADMIN_GROUP
                + r"(?=[\s,\"';&|)]|$)"
                + r"|" + _at_command("adduser") + r"(?:[ \t]+-[^\s|;&]*)*[ \t]+[\w.$-]+[ \t]+" + _ADMIN_GROUP + r"(?=[\s;&|)]|$)"
                + r"|" + _at_command("gpasswd") + r"[^|;&\n]*[ \t](?:-a|--add|-M|--members)[ \t]+[^\s|;&]+[ \t]+" + _ADMIN_GROUP
                + r"(?=[\s;&|)]|$)"
                + r"|" + _at_command(r"(?:usermod|useradd)") + _CMD_TAIL + r"[ \t](?:-u|--uid)[ \t=]*0(?![\w.-])"
                + r"|" + _at_command("dscl") + r"(?=[^|;&\n]*[ \t]-(?:append|create|merge)\b)[^|;&\n]*/Groups/+(?:admin|wheel)\b"
                + r"|" + _at_command("dseditgroup") + r"(?=[^|;&\n]*[ \t]-o[ \t]+edit\b)[^|;&\n]*[ \t](?:admin|wheel)\b"
                + r"|" + _at_command("net") + r"[ \t]+localgroup[ \t]+administrators\b", re.I)),
    # setuid: 4755, 04755, u+s, +s, a+s; setgid alone (g+s, 2775) is how shared folders keep their group
    ("ask", "give a program extra privileges (setcap, or a setuid bit such as chmod u+s or 4755)",
     re.compile(_at_command("setcap") + r"(?![^|;&\n]*[ \t]-[a-zA-Z]*[rv]\b)[ \t]+[^\s|;&]"
                # who holds u or a, looked for once: (?:[ugoa]*[ua][ugoa]*) read aaaa... a square number of ways
                + r"|(?:" + _at_command("chmod") + r"|" + _first("sx", r"(?<![\w.-])find\b") + r"[^|;&\n]*[ \t]-exec(?:dir)?[ \t]+"
                + _EXEC_VIA + r"(?:\S*/)?chmod)(?:[ \t]+-(?![rwxXst]+[ \t])[^\s|;&]+)*(?:[ \t]+--)?[ \t]+[\"']?"
                r"(?:0?[4-7][0-7]{3}|(?:[ugoa]*[+=-][rwxXst]*,)*(?:(?=[go]*[ua])[ugoa]+)?[+=][rwxXt]*s[rwxXst]*)(?![\w-])"
                + r"|" + _at_command("install") + _CMD_TAIL + r"[ \t](?:-m|--mode)[ \t=]*0?[4-7][0-7]{3}(?![\w-])")),
    ("ask", "add a key that lets someone log in over SSH (authorized_keys)", re.compile(_writes("ak", _AUTHORIZED_KEYS))),
    ("ask", "start an SSH server that lets root or passwords log in",
     re.compile(_at_command("sshd") + _CMD_TAIL + r"[ \t]-o[ \t]*[\"']?(?:PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)"
                r"[ \t=]+[\"']?yes\b", re.I)),
    # ssh -R opens a port on the remote host that leads back into this machine
    ("ask", "open a reverse SSH tunnel (ssh -R lets the remote host reach into this machine)", _ReverseTunnel()),
    ("ask", "install a job that runs later or at every start (crontab, systemctl enable, launchctl, LaunchAgents, autostart)",
     re.compile(_at_command(r"(?<![ \t]-[vV][ \t])crontab") + r"(?![^|;&\n]*[ \t]-[a-zA-Z]*l\b)"
                + r"|" + _at_command("systemctl") + r"[^|;&\n]*[ \t](?:enable|reenable|link|preset|set-default|add-wants|add-requires)\b"
                + r"|" + _at_command("launchctl") + r"[^|;&\n]*[ \t](?:load|bootstrap|enable|submit)\b"
                + r"|" + _writes("as", _AUTOSTART))),
    # A copy of a sample hook that git itself ships, inside the same hooks folder (cp .git/hooks/pre-commit.sample
    # .git/hooks/pre-commit), is not asked.
    ("ask", "write a git hook (it runs on every commit, checkout or push)",
     re.compile(r"(?!" + _at_command(r"(?:cp|install)") + r"(?:[ \t]+-[^\s|;&]*)*[ \t]+[\"']?(?P<hd>" + _PATH_CH
                + r"*\.git/+hooks/+)[\w.-]+\.sample[\"']?[ \t]+[\"']?(?P=hd)[\w.-]+[\"']?[ \t]*(?=$|[;&|\n)]))"
                + r"(?:" + _writes("gh", _GIT_HOOK) + r")")),
    ("ask", "rewrite the whole git history (rebase --root, filter-branch, filter-repo): every commit gets a new id",
     re.compile(_first("gr", r"\bgit\b") + r"(?=[^|;&\n]*?[ \t]rebase\b)(?=[^|;&\n]*?[ \t]--root\b)"
                + r"|" + _first("gf", r"\bgit\b") + r"(?=[^|;&\n]*?[ \t]filter-(?:branch|repo)\b)")),
    ("ask", "delete the git folder (.git): the history and every branch not pushed go with it",
     # its objects or refs alone are the history too (rm -rf .git/objects, .git/objects/pack, .git/refs/heads)
     re.compile(_RM_R + r"(?:" + _PATH_CH + r"*/)?\.git(?:/+(?:objects(?:/+pack)?|refs(?:/+(?:heads|tags))?))?/*" + _END
                # find that picks .git by name and deletes what it finds, maybe through grep stages before xargs rm.
                # Not when the test is negated (! -name .git), nor in a find that prunes and goes on (-prune -o), which
                # keeps what it prunes out. At most eight stages: each grep word "find" starts a reading of its own.
                + r"|" + _first("fgit", r"(?<![\w.-])find(?![\w.-])")
                + r"(?![^|;&\n]*?[ \t]-prune[ \t]+-or?\b)"
                r"(?=[^|;&\n]*?(?<!-not)(?<!!)(?<![ \t])[ \t]+-(?:i?name|i?path|i?wholename)[ \t]+[\"']?(?:\*/|\./)?\.git/?[\"']?"
                r"(?=[ \t]|$))"
                r"(?:" + _FIND_DELETE + r"|[^|;&\n]*(?:\|(?!\|)[ \t]*(?:grep|egrep|sort|uniq|head|tail)\b[^|;&\n]*){1,8}" + _XARGS_RM + r")")),
    # find that deletes every source file of one kind (find . -name '*.py' -delete): the code itself. Not from a build
    # folder (find dist -name '*.js' -delete clears what a compiler wrote), not when the test is negated (! -name),
    # not when it deletes by age (-mtime +7: old dumps), not when the kind is what -prune skips
    ("ask", "delete every source file of one kind (find . -name '*.py' -delete)",
     re.compile(_first("fsrc", r"(?<![\w.-])find(?![\w.-])")
                + r"(?![ \t]+[\"']?(?:\./)?(?:dist|build|out|target|node_modules|\.next|coverage|__pycache__|\.?venv)(?:/+[\w-][\w.-]*)*/*[\"']?(?=[ \t]+-))"
                r"(?![^|;&\n]*?[ \t]-(?:[acm](?:time|min)|newer\w*)\b)"
                r"(?=[^|;&\n]*?(?<!-not)(?<!!)(?<![ \t])[ \t]+-i?name[ \t]+[\"']?\\?\*\.(?:py|js|mjs|cjs|ts|tsx|jsx|go|java|kt|rb|php|c|cc|cpp"
                r"|h|hpp|rs|swift|cs|scala|vue|svelte|sql|ipynb|sh)[\"']?(?=[ \t]|$)(?![ \t]+-prune\b))"
                + _FIND_DELETE, re.I)),
    # a mode that lets every user write (666, 0646, 1776): asked, since chmod 666 /dev/ttyUSB0 is how a board is reached
    ("ask", "make a file writable by every user (a mode such as 666)",
     re.compile(r"\bchmod\s+(?:-(?![rwxXst]+\s)\S+\s+)*(?:--\s+)?0?[0-7]?[0-7][0-7][2367]\b")),
    ("ask", "write a sudoers file (it decides who may run what as root)", re.compile(_writes("su", _SUDOERS_FILE))),
    ("ask", "open the firewall (iptables ... ACCEPT, ufw allow, firewall-cmd --add, nft add rule ... accept)",
     re.compile(_at_command(r"ip6?tables(?:-legacy|-nft)?") + r"(?=[^|;&\n]*?[ \t](?:-[AIP]|--append|--insert|--policy)(?:[ \t]|[A-Z]))"
                + r"(?=[^|;&\n]*?[ \t](?:-j[ \t]*)?ACCEPT\b)"
                + r"|" + _at_command("ufw") + r"(?:[ \t]+-[^\s|;&]+)*[ \t]+(?:allow|disable|default[ \t]+allow)\b"
                + r"|" + _at_command("firewall-cmd") + r"(?=[^|;&\n]*?[ \t]--add-(?:port|service|source|rich-rule|forward-port|masquerade)\b)"
                + r"|" + _at_command("nft") + r"(?=[^|;&\n]*?[ \t](?:add|insert)[ \t]+rule\b)(?=[^|;&\n]*?[ \t]accept\b)"
                + r"|" + _at_command("pfctl") + r"(?:[ \t]+-[^\s|;&]+)*[ \t]+-d\b"
                + r"|" + _at_command("netsh") + r"[ \t]+advfirewall\b(?=[^|;&\n]*?(?:state[ \t]+off|action=allow))", re.I)),
    # ssh-keygen writing a default key, a file copied or linked over one, and the ssh folder or a key in it deleted or
    # moved away. ssh-keygen -l, -y and -p only read a key or change its passphrase; known_hosts is only a cache.
    ("ask", "replace or delete an SSH key, or move the ssh folder (~/.ssh)",
     re.compile(_at_command("ssh-keygen") + r"(?![^|;&\n]*[ \t]-[a-zA-Z]*[lyFRpBeiDK](?![\w-]))(?=[^|;&\n]*?[ \t]-f[ \t]*[\"']?"
                + _DEFAULT_KEY + r")"
                + r"|" + _writes("kd", _DEFAULT_KEY)
                + r"|" + _first("rk", r"(?<!git )\brm\b") + r"[^|;&\n]*?[ \t][\"']?" + _SSH_DIR
                + r"(?:/+(?!known_hosts)" + _PATH_CH + r"*)?/*" + _END
                + r"|" + _at_command("mv") + r"(?:[ \t]+-[^\s|;&]*)*[ \t]+[\"']?" + _SSH_DIR
                + r"(?:/+id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?)?/*[\"']?[ \t]")),
    # accept-new still checks a host it has seen before; no, off and false take any key, so anyone in the middle is let in
    ("ask", _TRUST_OFF_REASON, _SSH_TRUST_OFF),
    ("ask", "upload to a public file-sharing or request-catching site (transfer.sh, file.io, 0x0.st, webhook.site, ngrok)",
     re.compile(_first("sh", r"\b(?:curl|wget|http|https|xh)\b")
                + r"(?=[^|;&\n]*?[ \t](?:-[a-zA-Z]*[FTd](?![a-zA-Z])|-[FTd]\w*=|--(?:form|upload-file|data(?:-binary|-raw|-urlencode)?|post-file"
                r"|post-data|body-file|json)\b|-X[ \t]*(?:POST|PUT)\b))"
                + r"(?=[^|;&\n]*?" + _SHARE_HOST + r")"
                + r"|" + _at_command(r"(?:nc|ncat|netcat|socat)") + r"[^|;&\n]*?[ \t]" + _SHARE_HOST, re.I)),
    # SQL that a database client runs (its quoted argument and its input are read as commands, see RUNS_TEXT). Only
    # at the start of a statement: a shell command named drop or delete does not exist, and truncate -s is the file tool.
    ("ask", "delete data in a database (DROP, TRUNCATE, DELETE without WHERE, dropdb, FLUSHALL)",
     re.compile(r"(?:^|(?<=[;&|\n(]))[ \t]*(?:drop[ \t]+(?:table|database|schema|collection|keyspace)\b"
                r"|truncate[ \t]+(?:table[ \t]+)?(?![-\s])[\w\"`\[]"
                r"|delete[ \t]+from[ \t]+[\w.\"`\[\]]+[ \t]*(?:;|$|\n(?!\s*where\b)|\))"
                r"|db\.(?:dropDatabase[ \t]*\(|[\w$-]+\.(?:drop[ \t]*\([ \t]*\)|(?:deleteMany|remove)[ \t]*\([ \t]*\{[ \t]*\}[ \t]*\))))"
                + r"|" + _at_command(r"(?:dropdb|dropuser)") + r"[ \t]+[^\s|;&]"
                + r"|" + _at_command("mysqladmin") + r"[^|;&\n]*[ \t]drop\b"
                + r"|" + _at_command("redis-cli") + r"[^|;&\n]*[ \t](?:flushall|flushdb)\b", re.I)),
    ("ask", "delete a database file or a backup (.db, .sqlite, .dump, backups, .bak)", _DeletesDataFile()),
    # rm .env, rm -f ~/.npmrc, rm .env*, Remove-Item .env: such files are usually ignored by git, so the values are
    # gone for good. Not git rm (git rm --cached .env stops tracking), not a template (rm .env.example). After the
    # rules above, whose reasons say more (.git, an SSH key, a database file)
    ("ask", "delete a secret file (.env, a key or credentials): it is usually not in git, so it may not come back",
     re.compile(_first("rms", r"(?<!git )(?<![\w.-])(?:rm|unlink|Remove-Item|ri|del|erase)(?=[ \t])") + r"[^|;&\n]*?(?:"
                + _SECRET_AT + r"|(?<=[\s/'\"=<:~])\.env(?:\.[\w.-]*)?[*?\[][^\s|;&<>]*)", re.I)),
    # truncate -s 0 empties what it names; a glob or find -exec empties many files at once (one log file is routine)
    ("ask", "empty many files at once with truncate (their contents cannot be recovered)",
     re.compile(_at_command("truncate") + r"(?=[^|;&\n]*[ \t](?:-s[ \t]*|--size[ \t=]*)0\b)[^|;&\n]*[ \t][^\s|;&-]*[*?]"
                + r"|" + _first("tf", r"(?<![\w.-])find(?![\w.-])") + r"[^|;&\n]*[ \t]-exec(?:dir)?[ \t]+" + _EXEC_VIA
                + r"(?:\S*/)?truncate\b")),
    # every variable at once: env > f, printenv | tee f, export -p > f. printenv PATH > f names one. Not after a (,
    # where code read as a command compares a variable named env: np.where(env > -50)
    ("ask", "save all environment variables to a file (they often hold keys and tokens)",
     re.compile(r"(?:^|(?<=[;&|\n]))[ \t]*(?:sudo[ \t]+)?(?:env|printenv|set|export[ \t]+-p|declare[ \t]+-[a-zA-Z]*[px][a-zA-Z]*)"
                # each stage ends at its own |, so a pipe has one reading; eight stages at most keep env | env | ... linear
                r"[ \t]*(?:" + _ENV_SAVED + r"|\|(?!\|)(?:[^|;&\n>]*\|(?!\|)){0,8}?(?:[^|;&\n>]*" + _ENV_SAVED
                + r"|[ \t]*(?:sudo[ \t]+)?tee\b))")),
]
# the package install rule, for script bodies that nothing runs yet (_without_installs)
(_INSTALL,) = [rx for _, reason, rx in BASH_RULES if reason.startswith("install a package")]

# Text that a command runs as another command: bash -c '...', python -c "...", node -e, awk system(),
# eval, xargs, ssh host '...', a database client, or a variable run as a command ($W). Only then are quoted parts checked
# as commands, so echo "rm -rf /" or a commit message that names a command is left alone.
# The value of -o is never an option, or bash -o -o -o ... reads two ways at every -o, and never a shell
# name, or bash -o sh -o sh ... starts again at every value.
RUNS_TEXT = re.compile(r"(?<![\w.-])(?:(?:ba|z|da|k|fi)?sh|pwsh|powershell)\s+(?:(?:--[\w-]+|[-+]o\s+(?!-|[^\s|;&()`]*\b(?:(?:ba|z|da|k|fi)?sh|pwsh|powershell)\b)[^\s|;&()`]+|-[a-zA-Z]+)\s+)*?-[a-zA-Z]*c[a-zA-Z]*\b"
                       r"|\$\{?SHELL\}?|\beval\b|\btrap\b|\bwatch\b|\bosascript\b|\bdo\s+shell\s+script\b|\b(?:tmux|screen)\b|\balias\b"
                       r"|" + _first("su", r"\b(?:su|script|npx|env)\b") + r"[^|;&\n]*[ \t]-[a-zA-Z]*[cS]"
                       r"|" + _first("ga", r"\bgit\b") + r"[^|;&\n]*\balias\."
                       r"|" + _first("hs", r"\b(?:ba|z|da|k|fi)?sh\b") + r"[^|;&\n]*<<<"
                       r"|" + _first("run", r"\b(?:python[0-9.]*|node|deno|bun|perl|ruby|php)\b") + r"[^|;&\n]*\s-[A-Za-z]*[ceEr]\b|\b[gmn]?awk\b"
                       r"|\bsystem\s*\(|\bexec(?:Sync|File|FileSync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bos\.(?:system|popen)\b|\bsubprocess\."
                       r"|\bxargs\b|\bparallel\b|\bssh\s+\S+\s+[\"']|\|\s*(?:sudo\s+)?(?:/[^\s|;&()`]*/)?(?:ba|z|da|k|fi)?sh\b"
                       r"|(?:^|[;&|(]\s*)\$\{?\w+\}?(?=\s|;|$)"
                       # a database client runs the SQL it is given: sqlite3 app.db 'DROP TABLE x', echo '...' | psql, and
                       # docker exec db psql -c '...'. grep mysql names one and runs nothing.
                       r"|" + _at_command(_DB_CLIENT) + r"|(?<![\w.-])" + _DB_CLIENT
                       + r"(?=[^|;&\n]*[ \t](?:-[a-zA-Z]*[ce]|--(?:command|execute|eval))\b)", re.I)
_ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", re.S)


def _unescape(text):
    """\\x72 and \\162 to r, \\n to a newline: the spellings $'...', awk and printf understand."""
    def one(m):
        e = m.group(1)
        if e[0] == "x" and len(e) > 1:
            return chr(int(e[1:], 16))
        if e[0] in "01234567":
            return chr(int(e, 8))
        return {"n": "\n", "t": "\t"}.get(e, e)
    return _ESCAPE.sub(one, text)


# --- Reading a command as the shell does -------------------------------------------------------
# The rules above see quoted text, comments and heredoc bodies taken out, so a commit message that
# names `rm -rf /` is not that command. Taking text out is only safe when it is read the way the shell
# reads it, so this reader goes left to right once: escapes, quotes, comments and heredocs together.

_HEREDOC_OPEN = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][\w.-]*)\2(?=[\s;&|<>)]|$)")
_TOP = re.compile(r"[\\'\"#<\n]|\$'")
_IN_DOUBLE = re.compile(r"[\\\"`]|\$\(")
_IN_BACKTICK = re.compile(r"[\\`]")
_IN_SUBST = re.compile(r"[\\'\"`()#<\n]|\$'|\b(?:case|esac)\b")


def _word_start(s, i, pairs=False):
    """True when s[i] begins a word, where # starts a comment. A blank after a backslash is escaped. With
    pairs, a blank after an even run of backslashes (\\\\ ) ends the word, as the shell reads it once. Reading
    for the rules leaves pairs out: text that the shell reads twice (in `...`, or a heredoc that a shell
    runs) has \\\\ made one backslash first, and there the # is no comment. The fewer comments the rules leave
    out the safer, and the more comments keep a line continuation the safer: join_continued_lines counts pairs."""
    if i == 0 or s[i - 1] in "\n;&|()<>":
        return True
    if s[i - 1] not in " \t":
        return False
    if not pairs:
        return not (i >= 2 and s[i - 2] == "\\")
    j = i - 2
    while j >= 0 and s[j] == "\\":
        j -= 1
    return (i - 2 - j) % 2 == 0


def _skip_single(s, i):
    """s[i] opens '...' or $'...'; the index after its closing quote."""
    if s[i] == "'":
        j = s.find("'", i + 1)
        return len(s) if j < 0 else j + 1
    i += 2
    while i < len(s) and s[i] != "'":
        i += 2 if s[i] == "\\" else 1
    return min(i + 1, len(s))


def _closing(s, ctx, delimiter, pos):
    """The heredoc body that starts at pos ends where a line holds only the delimiter: (start, end) of
    that line. Leading and trailing blanks are allowed, which can only end a body sooner than the shell
    does and so leaves more text to check. The line index is built once per text."""
    lines = ctx.get("lines")
    if lines is None:
        lines, start = {}, 0
        for line in s.split("\n"):
            lines.setdefault(line.strip(), []).append(start)
            start += len(line) + 1
        ctx["lines"] = lines
    starts = lines.get(delimiter, ())
    k = bisect.bisect_left(starts, pos)
    if k == len(starts):
        return len(s), len(s)
    end = s.find("\n", starts[k])
    return starts[k], len(s) if end < 0 else end


def _skip(s, i, until, ctx, depth=0):
    """Read s from i, inside a "..." string, a `...` or a $(...), to the index after its closer."""
    n = len(s)
    if depth > 40:
        return n  # nesting this deep is no real command; the rest counts as one string
    if until in "\"`":
        rx = _IN_DOUBLE if until == '"' else _IN_BACKTICK
        while True:
            m = rx.search(s, i)
            if not m:
                return n
            i, c = m.start(), m.group(0)
            if c == "\\":
                i += 2
            elif c == until:
                return i + 1
            elif c == "`":
                i = _skip(s, i + 1, "`", ctx, depth + 1)
            else:
                i = _skip(s, i + 2, ")", ctx, depth + 1)
    level, pending, cases = 1, [], 0
    while True:
        m = _IN_SUBST.search(s, i)
        if not m:
            return n
        i, c = m.start(), m.group(0)
        if c in ("case", "esac"):
            cases, i = max(0, cases + (1 if c == "case" else -1)), m.end()
        elif c == "\\":
            i += 2
        elif c in ("'", "$'"):
            j = _skip_single(s, i)
            if "kept" in ctx:
                ctx["kept"].append((i, j))
            i = j
        elif c in "\"`":
            i = _skip(s, i + 1, c, ctx, depth + 1)
        elif c == "(":
            level, i = level + 1, i + 1
        elif c == ")":
            i += 1
            if not cases:  # inside case ... esac a ) ends a pattern
                level -= 1
                if level == 0:
                    return i
        elif c == "#":
            if _word_start(s, i, ctx.get("pairs", False)):
                j = s.find("\n", i)
                j = n if j < 0 else j
                if "kept" in ctx:
                    ctx["kept"].append((i, j))
                i = j
            else:
                i += 1
        elif c == "<":
            h = None if s.startswith("<<<", i) else _HEREDOC_OPEN.match(s, i)
            if h:
                pending.append(h)
            i = h.end() if h else i + (3 if s.startswith("<<<", i) else 1)
        else:  # a newline ends the line of any heredoc openers: their bodies follow
            i += 1
            for h in pending:
                end = _closing(s, ctx, h.group(3), i)[1]
                if "kept" in ctx and h.group(2):
                    ctx["kept"].append((i, end))
                i = min(end + 1, n)
            pending = []


def _spans(s, pairs=False, inner=None):
    """Quoted text, comments and heredoc bodies in s as the shell reads them, left to right:
    (kind, start, end, meta) with kind single, double, comment or heredoc. A backslash escapes the next
    character, so \\" opens nothing and a\\ # is no comment; # starts a comment only at the start of a
    word; a << inside quotes or a comment opens nothing. A heredoc span runs from the line after its
    opener through its closing line, and its meta is (opener start, opener end, quoted, body end).
    pairs goes to _word_start. inner, a list, gets (start, end) of the comments, '...' and quoted heredoc
    bodies inside a $(...) in double quotes, which the spans step over."""
    spans, pending, ctx, i, n = [], [], {}, 0, len(s)
    if inner is not None:
        ctx["kept"], ctx["pairs"] = inner, pairs
    while True:
        m = _TOP.search(s, i)
        if not m:
            return spans
        i, c = m.start(), m.group(0)
        if c == "\\":
            i += 2
        elif c in ("'", "$'"):
            end = _skip_single(s, i)
            spans.append(("single", i, end, None))
            i = end
        elif c == '"':
            end = _skip(s, i + 1, '"', ctx)
            spans.append(("double", i, end, None))
            i = end
        elif c == "#":
            if _word_start(s, i, pairs):
                end = s.find("\n", i)
                end = n if end < 0 else end
                spans.append(("comment", i, end, None))
                i = end
            else:
                i += 1
        elif c == "<":
            h = None if s.startswith("<<<", i) else _HEREDOC_OPEN.match(s, i)
            if h:
                pending.append(h)
            i = h.end() if h else i + (3 if s.startswith("<<<", i) else 1)
        else:
            i += 1
            for h in pending:
                body_end, end = _closing(s, ctx, h.group(3), i)
                spans.append(("heredoc", i, end, (h.start(), h.end(), bool(h.group(2)), body_end)))
                i = min(end + 1, n)
            pending = []


_SUBST_OPEN = re.compile(r"\\|\$\(|`")


def _substitutions(text):
    """The commands in $(...) and `...`, which the shell runs inside double quotes and unquoted heredocs.
    Quotes outside them are only characters there."""
    found, ctx, i, n = [], {}, 0, len(text)
    while True:
        m = _SUBST_OPEN.search(text, i)
        if not m:
            return found
        i = m.start()
        if m.group(0) == "\\":
            i += 2
            continue
        start = i + len(m.group(0))
        end = _skip(text, start, ")" if m.group(0) == "$(" else "`", ctx)
        found.append(text[start:end - 1] if end <= n and text[end - 1:end] in (")", "`") else text[start:end])
        i = end


# Heredocs that are only text: cat or tee into a file or the screen, a commit message, a PR body.
# Anything else (bash <<EOF, python3 - <<EOF, ssh host <<EOF, cat <<EOF | sh) keeps its body.
_TEXT_SINK = re.compile(r"^\s*(?:sudo\s+(?:-\S+\s+)*)?(?:cat|tee)\b|^\s*git\b.*\scommit\b.*\s(?:-F\s*-|--file[= ]-)(?:\s|$)"
                        r"|^\s*gh\b.*\s(?:--body-file|-F)[= ]?\s*-(?:\s|$)")
_WRITES_TO = re.compile(r">>?\s*([^\s;&|<>]+)|\btee\s+(?:-\w+\s+)*([^\s;&|<>]+)")
# A file that runs on its own later: a shell startup file, a crontab, a git hook, a system file, a command on the
# PATH. A script runs when something runs it.
_RUNS_ON_ITS_OWN = re.compile(r"(?:rc|profile)$|crontab|/etc/|hooks/|(?:^|/)s?bin/", re.I)
_SCRIPT_FILE = re.compile(r"\.(?:sh|bash|zsh|fish|ps1|py|js|mjs|ts|rb|pl|php)$", re.I)
_RUNS_LATER = re.compile(_RUNS_ON_ITS_OWN.pattern + "|" + _SCRIPT_FILE.pattern, re.I)
_PIPE = re.compile(r"(?<!\|)\|(?!\|)")


def _heredoc_sink(s, open_start, open_end, after):
    """Where a heredoc goes: "text" (a text sink only), "script" (a script that nothing in this command runs,
    cat > deploy.sh <<EOF), or None (something runs it, now or on its own)."""
    segment = s[max(s.rfind(c, 0, open_start) for c in "\n;&|(") + 1:open_start]
    line_end = s.find("\n", open_end)
    rest = s[open_end:len(s) if line_end < 0 else line_end]
    opener = _outside_text(segment + " " + rest)
    if not _TEXT_SINK.search(segment) or _PIPE.search(opener) or ">(" in opener or "<(" in opener:
        return None
    sink = "text"
    for a, b in _WRITES_TO.findall(opener):
        target = (a or b).strip("'\"")
        if "$(" in target or "`" in target:  # where it goes is known only when it runs
            return None
        name = re.escape(os.path.basename(target) or target)
        # a file that runs on its own, or one named again anywhere (cat n.txt | sh, cp n.txt r && ./r): it runs
        if _RUNS_ON_ITS_OWN.search(target) or len(re.findall(r"(?<![\w.-])" + name + r"(?![\w.-])", opener + "\n" + s[after:])) > 1:
            return None
        if _SCRIPT_FILE.search(target):
            # only when nothing follows: sh *.sh, bash "$f" or pytest (conftest.py) run it without its name
            if s[after:].strip():
                return None
            sink = "script"
    return sink


def _without_installs(body):
    """A script body that nothing runs yet, less its plain package installs: writing pip install x into setup.sh
    installs nothing. Its other lines are still read, so a script that reads a key or drops a table is asked about.
    A line that holds anything more than the install (;, &&, |, a redirect, a comment, $ or a backtick) stays whole."""
    return "\n".join("" if _INSTALL.search(line) and not _MORE_THAN_ONE.search(line) else line
                     for line in body.split("\n"))


_MORE_THAN_ONE = re.compile(r"[;&|<>#$`]")


def _strip_heredocs(command):
    """Leave out heredoc text that is only text: a commit message, a PR body or a note written to a file.
    With an unquoted delimiter the shell still runs $(...) and `...` in it, so those stay."""
    if "<<" not in command or "\n" not in command:
        return command
    spans = [sp for sp in _spans(command) if sp[0] == "heredoc"]
    if len(spans) > 32:
        return command  # no real command opens this many; reading them all would outlast the time limit
    out, last = [], 0
    for kind, start, end, meta in spans:
        sink = _heredoc_sink(command, meta[0], meta[1], end)
        if sink == "script":
            out.append(command[last:start] + _without_installs(command[start:meta[3]]))
            last = meta[3]
            continue
        if sink != "text":
            continue
        kept = "" if meta[2] else " ; ".join(_substitutions(command[start:meta[3]]))
        out.append(command[last:start] + (kept + "\n" if kept else ""))
        last = meta[3]
    out.append(command[last:])
    return "".join(out)


# a quoted word that find matches names or paths against: -name '*.py', -iname "*.JS", -path '*/.git'
_FIND_TEST_BEFORE = re.compile(r"(?<![\w-])-(?:i?name|i?path|i?wholename)[ \t]+$")
_GLOB_WORD = re.compile(r"(['\"])[\w.*?\[\]/-]{1,200}\1")
_BRACED_VAR = re.compile(r"\$\{[^}]*\}")
_SUBST_IN_WORD = re.compile(r"(?<!\\)\$\([^()'\"`\n\\]{0,200}\)")  # not \$(...), which is text


def _outside_text(command, depth=0):
    """The command as rules read it. Quoted text that holds spaces or shell signs is emptied: a commit
    message or an echoed sentence that names a command is not that command, and quotes keep * and ?
    from expanding. Single quotes keep $HOME too. Comments go. A heredoc body that is kept is read as
    commands. What the shell does run inside quotes ($(...), and the text of bash -c '...') is checked
    by command_variants()."""
    out, last = [], 0
    for kind, start, end, meta in _spans(command):
        out.append(command[last:start])
        body = command[start:end]
        if kind == "comment":
            body = ""
        elif kind == "heredoc":
            inner = command[start:meta[3]]
            body = (_outside_text(inner, depth + 1) if depth < 3 else inner) + command[meta[3]:end]
        elif _FIND_TEST_BEFORE.search(command, max(last, start - 40), start) and _GLOB_WORD.fullmatch(body):
            pass  # find's own pattern (-name '*.py', -path '*/.git'), not a glob the shell expands: kept for the rules.
            # A heredoc or python -c body that quotes such a find is read the same way: code holding a command is checked
        else:
            # "${HOME:?}" is one word, and so is "$(pwd)/.env": the shell runs what $(...) holds (command_variants
            # reads it) and the rest of the word is a path the rules must see. One line, no quote or nesting inside
            check = _SUBST_IN_WORD.sub("$", _BRACED_VAR.sub("$", body)) if kind == "double" else body
            if any(ch.isspace() or ch in ";&|*?<>()" for ch in check) or (kind == "single" and "$" in body[1:]):
                body = "''"
        out.append(body)
        last = end
    out.append(command[last:])
    return "".join(out)


# The command word as the system finds it: macOS and Windows ignore case (RM is rm), and a path or .exe
# names the same program ("C:\Program Files\Git\bin\git.exe" is git).
_COMMAND_WORD = re.compile(r"(^|[|;&\n(`]|\$\()([ \t]*(?:\w+=(?:'[^'\n]*'|\"[^\"\n]*\"|(?:[^\s'\"|;&()`]|\$\([^()\s|;&`]*\))*)"
                           r"[ \t]+)*(?:(?:sudo|doas|env|nohup|time|command|exec|nice|xargs)(?:[ \t]+-[^\s|;&()`]*)*[ \t]+)*)"
                           r"(\"[^\"\n]+\"|'[^'\n]+'|[^\s|;&()<>'\"`$][^\s|;&()<>'\"`]*)")
# echo / | xargs rm -rf runs rm -rf /. With -I{}, --replace, -J or parallel, the text goes where {} stands:
# echo / | xargs -I{} bash -c 'rm -rf {}' runs bash -c 'rm -rf /'.
_XARGS_FED = re.compile(r"(?:^|(?<=[;&\n(]))[ \t]*(?:echo|printf)(?=[ \t])((?:[^|;&\n()`]|\$\([^()|;&\n`]*\))*)\|[ \t]*(xargs|parallel)"
                        r"((?:[ \t]+(?:-[IJ][ \t]*(?=[^\s|;&-])[^\s|;&]+|--replace(?:=[^\s|;&]*)?|-i[^\s|;&]*|-[^\s|;&]+))*)[ \t]+([^|;&\n]+)")
_XARGS_MARK = re.compile(r"[ \t](?:-[IJ][ \t]*([^\s|;&]+)|--replace(?:=([^\s|;&]*))?|-i([^\s|;&]*))")


def _xargs_fed(m):
    """The command xargs or parallel runs, with what echo printed put in."""
    text = m.group(1).strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        text = text[1:-1]
    text = re.sub(r"(?:\\n)+$", "", text)  # printf 'reset --hard\n'
    mark = None
    for found in _XARGS_MARK.finditer(m.group(3)):
        mark = next((g for g in found.groups() if g), "{}")
    if mark is None and m.group(2) == "parallel":
        mark = "{}"
    command = m.group(4)
    if mark and mark in command:
        return command.replace(mark, text)
    return command + " " + text


def _plain_command(m):
    word = m.group(3).strip("\"'")
    if word.startswith("$"):
        return m.group(0)
    name = re.split(r"[\\/]", word)[-1]
    name = re.sub(r"\.(?:exe|cmd|bat|com)$", "", name, flags=re.I).lower()
    return m.group(1) + m.group(2) + name if name else m.group(0)


# A quoted word joins what is next to it, so the follow set holds what a word goes on with: a dot, = or /
# (git -c "alias".st=, o"f"=/dev/sda, "."/) and the next quote ('r'"m").
_SPLICE = re.compile(r"''|\"\"|\\(?=[A-Za-z])|(?<!\$)(['\"])(-{0,2}[\w.][\w.-]*)\1(?=[\s\w;&|).=/:'\"]|$)")


def _unspliced(command):
    """r''m, r\\m, 'r'm, r'm', ".e"nv and git push "--force" as the shell reads them: rm, rm, rm, rm, .env, --force."""
    return _SPLICE.sub(lambda m: m.group(2) or "", command)


_WORD_STOP = frozenset(" \t\n|&;<>()")
_DOUBLE_ESCAPE = re.compile(r'\\([\\"$`\n])')
_SHELL_SIGNS = frozenset("'\"\\;&|*?<>()`")
_ASSIGN_NAME = re.compile(r"[\w.-]+=$")


def _piece_text(kind, text):
    """The characters a quoted or escaped piece of a word stands for."""
    if kind == "esc":
        return "" if text[1:] == "\n" else text[1:]
    if kind == "bare":
        return text
    body = text[2:] if text.startswith("$'") else text[1:]
    if body.endswith(text[0] if kind == "double" else "'"):
        body = body[:-1]
    return _DOUBLE_ESCAPE.sub(lambda m: "" if m.group(1) == "\n" else m.group(1), body) if kind == "double" else body


def _plain_piece(kind, value, first):
    """A quoted piece whose characters mean the same with the quotes gone: no space, no shell sign, no
    $ that single quotes keep, no ~ that would expand (X="~/b"), no # that would start the word."""
    return bool(value) and not ((kind == "single" and "$" in value) or value[0] == "~" or (first and value[0] == "#")
                                or any(ch.isspace() or ch in _SHELL_SIGNS for ch in value))


def _join_word(pieces):
    """One word put together from quoted and bare pieces, as the shell reads it; None keeps it as written.
    A quoted piece that means the same bare loses its quotes ("-lc" is -lc, '/e'tc is /etc). If quoted
    pieces are left, the word goes in one pair of quotes, so text stays text and $(...) still runs, unless
    a bare * ? or [ would stop expanding there. A key= in front stays outside them
    (alias.x='!rm -r'f' ~' is alias.x='!rm -rf ~')."""
    if not any(k in ("single", "double") for k, _ in pieces):
        return None
    parts = []
    for i, (k, t) in enumerate(pieces):
        if k in ("single", "double"):
            v = _piece_text(k, t)
            # "\$(...)" in double quotes is text: undone, the escape would turn it back into a command
            if _plain_piece(k, v, i == 0) and not (k == "double" and "\\" in t):
                parts.append(("bare", v))
                continue
            if not v and len(pieces) > 1:
                continue  # '' inside a word is nothing
        parts.append((k, t))
    written = "".join(t for _, t in parts)
    if not written:
        return None
    if all(k in ("bare", "esc") for k, _ in parts) or len(parts) < 2 \
            or any(k == "bare" and t in "*?[" for k, t in parts):
        return written
    if any(k == "double" and "\\" in t for k, t in parts):
        return written
    value = "".join(_piece_text(k, t) for k, t in parts)
    # NAME=value stays an assignment, and --opt= or alias.x= stays in front: only the value goes in quotes
    head = ""
    for k, t in parts:
        if k != "bare":
            break
        head += t
        if t.endswith("="):
            break
    head = head if _ASSIGN_NAME.match(head) else ""
    rest = value[len(head):]
    single_dollar = any(k == "single" and "$" in t for k, t in parts)
    # a $ that expands, bare or in double quotes, keeps expanding: double quotes then, never single
    double_dollar = any(k in ("double", "bare") and ("$" in t or "`" in t) for k, t in parts)
    if "'" not in rest and not double_dollar:
        return head + "'" + rest + "'"
    if not any(ch in rest for ch in "\"\\`") and not single_dollar:
        return head + '"' + rest + '"'
    return written


def _rejoined(command):
    """The command with each word that is made of quoted and bare pieces written as one piece, as the
    shell reads it: "-"rf is -rf, '/e'tc is /etc, bas'h' is bash, "-lc" is -lc, 'rm -r'f' ~' is 'rm -rf ~'.
    Comments and heredoc bodies are copied as they are."""
    spans = _spans(command)
    out, i, k, n = [], 0, 0, len(command)
    while i < n:
        while k < len(spans) and spans[k][1] < i:
            k += 1
        if k < len(spans) and spans[k][1] == i and spans[k][0] in ("comment", "heredoc"):
            out.append(command[i:spans[k][2]])
            i = spans[k][2]
            k += 1
            continue
        if command[i] in _WORD_STOP:
            out.append(command[i])
            i += 1
            continue
        start, pieces = i, []
        while i < n:
            if k < len(spans) and spans[k][1] == i:
                kind, _, end, _ = spans[k]
                if kind not in ("single", "double"):
                    break
                pieces.append((kind, command[i:end]))
                i = end
                k += 1
                continue
            c = command[i]
            if c in _WORD_STOP:
                break
            if c == "\\" and i + 1 < n:
                pieces.append(("esc", command[i:i + 2]))
                i += 2
                continue
            pieces.append(("bare", c))
            i += 1
        joined = _join_word(pieces)
        out.append(command[start:i] if joined is None else joined)
    return "".join(out)


_IFS = re.compile(r"\$\{IFS(?:[:%#/][^}\n]{0,20})?\}|\$IFS(?!\w)")
_USE = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")
# Where a statement can start, and the words that may come first without being its command.
_STATEMENT = re.compile(r"(?:^|(?<=[;&|\n({]))[ \t]*(?:(?:then|do|else|elif|if|while|until|time|!)[ \t]+)*"
                        r"(?:(export|local|readonly|declare|typeset)(?:[ \t]+-\w+)*[ \t]+)?")


def _statements(command):
    """_STATEMENT matches where the shell starts a statement. A separator or a space escaped by a backslash is a
    character of a word; ( starts one only at the start of a word or after $ < >, and { only at the start of a word
    or after ); and a { inside a word that a start before it reads as an assignment starts nothing. Counting a(,
    a\\; or X=\\ { as a start made every reading from it run to the end of the word: tens of seconds."""
    last, inside = -2, -1
    for m in _STATEMENT.finditer(command):
        s = m.start()
        if s:
            c, k = command[s - 1], s - 1
            while k and command[k - 1] == "\\":
                k -= 1
            if (s - 1 - k) % 2:
                continue
            if c == "{" and (s <= inside or not (s < len(command) and command[s] in " \t\n")):
                continue
            if c in "({" and s >= 2:
                before, j = command[s - 2], s - 2
                while j and command[j - 1] == "\\":
                    j -= 1
                # after ; & | ( { only when that character itself started a statement: not after a\\; or a{
                if not ((before.isspace() and not (s - 2 - j) % 2) or (before in ";&|({" and last == s - 1)
                        or (c == "(" and before in "$<>") or (c == "{" and before == ")")):
                    continue
        last = s
        i = m.end()
        while True:  # the assignments this statement starts with: a { inside them starts nothing
            w = _ASSIGN_WORD.match(command, i)
            if not w:
                break
            inside = max(inside, w.end())
            g = _GAP.match(command, w.end())
            if not g:
                break
            i = g.end()
        yield m


_ASSIGN_WORD = re.compile(r"([A-Za-z_]\w*)(\+?)=((?:'[^'\n]*'|\"(?:[^\"\\\n]|\\.)*\"|\$\([^()\n]*\)|`[^`\n]*`|\\.|[^\s;&|()<>'\"`\\])*)")
_GAP = re.compile(r"[ \t]+")
_STATEMENT_END = re.compile(r"[ \t]*(?=[;&|\n)}]|$)")
# Statements that set a variable to what cannot be read here: the variable is forgotten
_FORGETS = re.compile(r"(?:for|select)[ \t]+([A-Za-z_]\w*)|(?:read|unset|mapfile|readarray|getopts|let|local|declare|typeset)\b([^;&|\n(){}]*)"
                      r"|printf[ \t]+-v[ \t]*([A-Za-z_]\w*)|\(\(([^;&|\n(){}]*)")
_REST = re.compile(r"[^;&|\n(){}]*")
# name() { ... } and function name { ... }: what the body sets is set only when it is called
_FUNCTION = re.compile(r"(?:function[ \t]+([^\s;&|()<>'\"`$]+)(?:[ \t]*\([ \t]*\))?|([^\s;&|()<>'\"`$=]+)[ \t]*\([ \t]*\))"
                       r"[ \t\n]*\{")
_CALLED = re.compile(r"[^\s;&|()<>'\"`$]+(?=[\s;&|)]|$)")
_NAME = re.compile(r"[A-Za-z_]\w*")
_VALUE_PIECE = re.compile(r"'([^']*)'|\"((?:[^\"\\]|\\.)*)\"|\\(.)|([^'\"\\]+)", re.S)
_DOUBLE_UNESCAPE = re.compile(r"\\([\\\"$`])")
_ODD_BRACE = re.compile(r"\$\{(?![A-Za-z_]\w*\})")
_NOT_PLAIN = re.compile(r"['\"\\]")
# {rm,-rf,/} and ~{,}: a brace list in a bare word, read from the word's start only
_BRACE_CH = r"[^\s{},'\"$`|;&()<>\\]"
_BRACES = re.compile(r"(?<![^\s|;&()<>])([^\s{}'\"$`|;&()<>\\]*)\{(" + _BRACE_CH + r"*(?:," + _BRACE_CH + r"*)+)\}("
                     + _BRACE_CH + r"*)")


class _TooLong(Exception):
    """A variable's value would pass the longest command checked: it is not built."""


class _TooMany(Exception):
    """Following the variables would take more steps than the command has characters: they are dropped."""


def _value(raw, env, limit):
    """What x=raw sets x to, given the variables known so far ({name: (value, plain)}), or None when it
    cannot be read here: a command's output, an unclosed quote, ${x:-...}. Unknown $NAME stays as written
    ($HOME is still $HOME). Raises _TooLong, sized before it is built, when it would pass limit."""
    if "$(" in raw or "`" in raw or _ODD_BRACE.search(raw):
        return None
    out, end, size = [], 0, [0]

    def grow(n):
        size[0] += n
        if size[0] > limit:
            raise _TooLong

    def fill(u):
        known = env.get(u.group(1) or u.group(2))
        if known is None:
            return u.group(0)
        grow(len(known[0]) - len(u.group(0)))
        return known[0]

    for m in _VALUE_PIECE.finditer(raw):
        if m.start() != end:
            return None
        end = m.end()
        if m.group(1) is not None:
            grow(len(m.group(1)))
            out.append(m.group(1))
        elif m.group(3) is not None:
            grow(1)
            out.append(m.group(3))
        else:
            text = _DOUBLE_UNESCAPE.sub(r"\1", m.group(2)) if m.group(2) is not None else m.group(4)
            grow(len(text))
            out.append(_USE.sub(fill, text) if "$" in text else text)
    return "".join(out) if end == len(raw) else None


def _scopes(command, spans):
    """{open: close} of each ( ... ) and of each { ... } outside quotes and comments, as two dicts."""
    parens, braces, stacks, last = {}, {}, {"(": [], "{": []}, 0
    for kind, start, end, _ in spans + [("end", len(command), len(command), None)]:
        for i in range(last, start):
            c = command[i]
            if c == "(" or c == "{":
                stacks[c].append(i)
            elif c == ")" and stacks["("]:
                parens[stacks["("].pop()] = i
            elif c == "}" and stacks["{"]:
                braces[stacks["{"].pop()] = i
        last = end
    return parens, braces


# Where a statement may not run: after then, else, elif or do, inside if, while, until, for, select or case,
# after && or ||, and in a ( ) or { } that follows && or ||.
_BLOCK_OPENS = re.compile(r"\b(?:if|while|until)\b")
_BLOCK_BODY = re.compile(r"\b(?:then|else|elif|do)\b")


def _conditional(command, parens, braces):
    """A function of a statement match: whether the statement may not run. Called once per statement, in order.
    After && or || the blanks and newlines between count for nothing: a &&\n d=b."""
    ranges = []
    for o, c in list(parens.items()) + list(braces.items()):
        j = o - 1
        while j >= 0 and command[j] in " \t\n":
            j -= 1
        if j >= 1 and command[j - 1:j + 1] in ("&&", "||"):
            ranges.append((o, c))
    ranges.sort()
    state = {"next": 0, "open": [], "kinds": [], "cases": 0}

    def conditional(m):
        at, open_ = m.end(), state["open"]
        while open_ and open_[-1] <= at:
            open_.pop()
        while state["next"] < len(ranges) and ranges[state["next"]][0] < at:
            if ranges[state["next"]][1] > at:
                open_.append(ranges[state["next"]][1])
            state["next"] += 1
        head, word = command[m.start():at], _CALLED.match(command, at)
        word = word.group(0) if word else ""
        # the blocks open here, innermost last: fi and done close only their own kind; esac closes what a case
        # pattern opened unseen, back to its case; a closer with no opener of its kind closes nothing
        kinds = state["kinds"]
        want = {"fi": "if", "done": "loop", "esac": "case"}.get(word)
        if want == "case" and state["cases"]:
            while kinds.pop() != "case":
                pass
            state["cases"] -= 1
        elif want and want != "case" and kinds and kinds[-1] == want:
            kinds.pop()
        j = m.start() - 1
        while j >= 0 and command[j] in " \t\n":
            j -= 1
        cond = (bool(kinds) or bool(open_) or bool(_BLOCK_BODY.search(head))
                or command[max(0, j - 1):j + 1] in ("&&", "||"))
        for k in _BLOCK_OPENS.findall(head):
            kinds.append("if" if k == "if" else "loop")
        if word in ("for", "select"):
            kinds.append("loop")
        elif word == "case":
            kinds.append("case")
            state["cases"] += 1
        return cond
    return conditional


def _variables(command, skip_conditional=False):
    """([(position, name, value, plain)], short): the shell variables the command sets, in order. value is
    None where the variable is set to what cannot be read here (it is forgotten there); plain is whether
    the value has no quote or backslash in it. Read as the shell runs it: one statement after the other,
    x=$x/sub from the x before it. A subshell, or a function body, puts back the variables it set when it
    ends, and calling a function forgets what its body sets. $((x=1)) is put back too, though the shell
    keeps it: reading x as unchanged can only ask more. short: True when a value was too long to keep,
    "many" when there was too much to follow; values were forgotten (the caller asks, or padding could
    hide $x -rf /). skip_conditional leaves out what a statement that may not run sets or forgets: it reads
    d=/; [ -d build ] && d=build; rm -rf $d as rm -rf /."""
    spans = _spans(command)
    quoted = [(a, b) for kind, a, b, _ in spans]
    parens, braces = _scopes(command, spans)
    conditional = _conditional(command, parens, braces) if skip_conditional else None
    opens = sorted((o, c, None) for o, c in parens.items())
    events, env, stack, functions = [], {}, [], {}
    k, q, stored, short = 0, 0, 0, False
    # events hold memory and are few; looking a called function's names up only takes time, so it may do more
    limit, room, steps, looks = MAX_CHECKED, 4 * MAX_CHECKED, [2 * len(command) + 64], [16 * len(command) + 1024]

    def step(n=1, left=steps):
        left[0] -= n
        if left[0] < 0:
            raise _TooMany

    def put(pos, name, entry):
        """Set name to entry ((value, plain), or None to forget it), keeping what it was before the
        innermost scope that is open, so the scope's end can put it back. Forgetting what is not known
        changes nothing, and leaves no event."""
        if stack and name not in stack[-1][1]:
            stack[-1][1][name] = env.get(name)
        if entry is None:
            if env.pop(name, None) is None:
                return
            events.append((pos, name, None, False))
        else:
            env[name] = entry
            events.append((pos, name) + entry)
        step()

    def close():
        """Put back what the scope changed. The scope outside needs nothing handed on: a name it has not
        kept was not changed between its opening and this one, so what is put back is its value there too."""
        end, kept, function = stack.pop()
        for name, entry in kept.items():
            if env.get(name) is entry:
                continue
            if entry is None:
                del env[name]
                events.append((end, name, None, False))
            else:
                env[name] = entry
                events.append((end, name) + entry)
            step()
        if function:
            functions[function] = set(kept)

    try:
        for m in _statements(command):
            at = m.end()
            while q < len(quoted) and quoted[q][1] <= at:
                q += 1
            if q < len(quoted) and quoted[q][0] < at:
                continue  # inside quotes: text, not a statement
            while True:  # scopes that open and close before here, in order
                if stack and stack[-1][0] <= at and (k >= len(opens) or stack[-1][0] < opens[k][0]):
                    close()
                elif k < len(opens) and opens[k][0] < at:
                    stack.append([opens[k][1], {}, opens[k][2]])
                    k += 1
                else:
                    break
            skip = conditional(m) if conditional else False
            fn = _FUNCTION.match(command, at)
            if fn and braces.get(fn.end() - 1):
                bisect.insort(opens, (fn.end() - 1, braces[fn.end() - 1], fn.group(1) or fn.group(2)), lo=k)
                continue
            if skip:
                continue
            words, i = [], at
            while True:
                w = _ASSIGN_WORD.match(command, i)
                if not w:
                    break
                words.append(w)
                g = _GAP.match(command, w.end())
                if not g or not _ASSIGN_WORD.match(command, g.end()):
                    i = w.end()
                    break
                i = g.end()
            if words and command.startswith("(", i):
                for w in words:  # a=(build dist): an array, not read here
                    put(i, w.group(1), None)
                continue
            if words and _STATEMENT_END.match(command, i):
                for w in words:
                    name, plus, raw = w.group(1), w.group(2), w.group(3)
                    try:
                        value = _value(raw, env, limit)
                        if value is not None and plus:
                            if name not in env:
                                value = None
                            elif len(env[name][0]) + len(value) > limit:
                                raise _TooLong
                            else:
                                value = env[name][0] + value
                        if value is not None and stored + len(value) > room:
                            raise _TooLong
                    except _TooLong:
                        value, short = None, True
                    if value is None:
                        put(w.end(), name, None)
                        continue
                    stored += len(value)
                    put(w.end(), name, (value, not _NOT_PLAIN.search(value)))
                continue
            if words:
                continue  # x=1 cmd: x is set for cmd only
            call = _CALLED.match(command, at)
            if call and call.group(0) in functions:
                body = functions[call.group(0)]
                small, big = (env, body) if len(env) < len(body) else (body, env)
                step(len(small), looks)
                for name in [n for n in small if n in big]:
                    put(call.end(), name, None)
            f = _FORGETS.match(command, at)
            if f:
                names, end = " ".join(g or "" for g in f.groups()), f.end()
            elif m.group(1):
                rest = _REST.match(command, at)
                names, end = rest.group(0), rest.end()
            else:
                continue
            for name in _NAME.findall(names):
                put(end, name, None)
        while stack:  # scopes that close after the last statement
            close()
    except _TooMany:  # too much to follow: every variable is forgotten from the last event on
        last = max((e[0] for e in events), default=0)
        events.extend((last, name, None, False) for name in {e[1] for e in events})
        short = "many"
    return sorted(events, key=lambda e: e[0]), short


def _expanded(command):
    """The command with what the shell fills in before it runs: $x and ${x} of variables the command sets,
    ${IFS} as a space and {a,b} brace lists. x=rm; $x -rf / is rm -rf /. A value with a quote or a
    backslash in it is left as written. Read before the words are joined, so "$W" stays in its quotes."""
    return _expand(command)[0]


def _expand(command, skip_conditional=False):
    """_expanded(command), and whether it stopped short: the command may grow to the longest one checked,
    and what would grow it more is left as written. A command that stops short is asked about (check_bash),
    or padding could use up the room before $x -rf /. skip_conditional goes to _variables."""
    out, budget = command, {"room": max(1000, MAX_CHECKED - len(command)), "short": False}

    def spend(grow):
        """Whether the command may grow this much more: sized before anything is built."""
        if grow > budget["room"]:
            budget["short"] = budget["short"] or True
            return False
        budget["room"] -= grow
        return True

    if "$" in out and "=" in out:
        events, budget["short"] = _variables(out, skip_conditional)
        if events:
            env, at = {}, [0]

            def use(m):
                while at[0] < len(events) and events[at[0]][0] <= m.start():
                    _, name, value, plain = events[at[0]]
                    if value is None:
                        env.pop(name, None)
                    else:
                        env[name] = (value, plain)
                    at[0] += 1
                known = env.get(m.group(1) or m.group(2))
                if known is None or not known[1]:
                    return m.group(0)
                return known[0] if spend(len(known[0]) - len(m.group(0))) else m.group(0)
            out = _USE.sub(use, out)
    if "IFS" in out:
        out = _IFS.sub(" ", out)
    if "{" in out and "," in out:
        def brace(m):
            items = m.group(2).split(",")
            grow = (len(m.group(1)) + len(m.group(3)) + 1) * len(items) + len(m.group(2)) - len(m.group(0))
            if not spend(grow):
                return m.group(0)
            return " ".join(m.group(1) + item + m.group(3) for item in items)
        for _ in range(2):
            new = _BRACES.sub(brace, out)
            if new == out:
                break
            out = new
    return out, budget["short"]


# Rules read ; & | as the end of a command. These hold one of them and end nothing: a redirection to a file
# descriptor (2>&1, >&2, <&0, >&-) whose number starts a word, &> and >& that send both outputs to a file, |&
# that pipes both, and an escaped \; \& \| inside a word. Read without them too: rm 2>&1 -rf /, curl ... |& sh,
# rm a\;b -rf /. A \; that stands alone ends find -exec, and ~/1>&2 is the path ~/1.
_SEPARATOR_LOOKALIKES = re.compile(r"(?:(?<![^\s;&|()<>])\d+)?([<>])&(\d+-?|-)?|\|&|&(?=>)|(?<=\S)\\[;&|]|\\[;&|](?=[^\s;&|])")


def _unredirect(m):
    text = m.group(0)
    if text == "|&":
        return "|"
    if text == "&":
        return ""
    if text[0] == "\\":
        return "_"
    return " " if m.group(2) else m.group(1)


# No = in the path: each of a run of =/=/=/ would be read to the end of the word again
_ABSOLUTE = re.compile(r"(?<![^\s\"'=;&|(])/[^\s\"'=;&|()<>`$*?\[\]{}\\]+(?=[\s\"';&|)]|$)")


def _climbed(text):
    """Absolute paths that climb, as the folder they land in: rm -f /srv/app/web/../.old.js deletes
    /srv/app/.old.js, and rm -rf /tmp/../etc is still rm -rf /etc. One that ends in .. is left to its own rule."""
    if "/../" not in text:
        return text
    return _ABSOLUTE.sub(lambda m: posixpath.normpath(re.sub(r"^/+", "/", m.group(0)))
                         if "/../" in m.group(0) and not m.group(0).endswith("/..") else m.group(0), text)


# awk '{print $2}' f runs no text: its program is written out and has no system(), pipe, getline, file it writes, or @.
# Neither does trap 'rm -f "$t"; kill $P' EXIT run any but its own.
_PLAIN_AWK = re.compile(r"(?<![\w./-])[gmn]?awk(?=(?:[ \t]+-F[ \t]*(?:'[^'\n]*'|\"[^\"$`\\\n]*\"|[^\s'\"$`;&|()<>-][^\s'\"$`;&|()<>]*)"
                        r"|[ \t]+-v[ \t]+\w+=(?:'[^'\n]*'|\"[^\"`\\\n]*\"|[\w.$]+))*[ \t]+'(?!-)(?:[^'|>@sg]|\|\||>=|s(?!ystem\b)|g(?!etline\b))*'"
                        r"(?=[\s;&|)]|$))")
# Harmless forms are looked for in commands up to this long, which bounds the time they take: a longer one is asked
# about as before.
QUIET_MAX = 8000
_PLAIN_TRAP = re.compile(r"(?<![\w./-])trap(?=[ \t]+('(?:[ \t]*(?:rm|rmdir|kill|wait|exit|echo|cd|true|:)(?![\w.-])[^'`(;&|<\n]*(?:;|&&|\|\||(?=')))+')[ \t]+[A-Z0-9])")


def command_variants(command, depth=0, _read=None):
    """The command, then the commands it carries inside: $'...' decoded, $(...) inside double quotes,
    heredoc bodies that are kept, and quoted text that the command runs. A text read once at this depth
    or less is not read again: the joined command and the command's own substitutions lead to the same
    texts, and reading them twice at every depth doubles the time at each level."""
    if _read is None:
        _read = {}
    if _read.get(command, depth + 1) <= depth:
        return
    _read[command] = depth
    command = _strip_heredocs(command)
    yield command
    decoded = _ANSI_C.sub(lambda m: _unescape(m.group(1)), command)
    if decoded != command:
        yield decoded
    # a word in pieces ("-"rf, bas'h', 'rm -r'f' ~') read whole, with all that follows from it. Only a
    # reading more: if it fails, the readings below still run
    try:
        rejoined = _rejoined(_expanded(decoded))
    except Exception:  # noqa: BLE001
        rejoined = decoded
    if rejoined != decoded:
        if depth < 3:
            yield from command_variants(rejoined, depth + 1, _read)
        else:
            yield rejoined
    joined = _unspliced(decoded)
    if joined != decoded:
        yield joined
    # from the text before r\m is joined too, so a Windows path keeps its backslashes
    plain = _COMMAND_WORD.sub(_plain_command, decoded)
    if plain != decoded:
        yield plain
    joined_plain = _COMMAND_WORD.sub(_plain_command, joined)
    if joined_plain not in (joined, plain):
        yield joined_plain
    fed = _XARGS_FED.sub(_xargs_fed, joined_plain)
    if fed != joined_plain:
        yield fed
        if depth < 3:  # what xargs runs is read as a command of its own: bash -c 'rm -rf /'
            yield from command_variants(fed, depth + 1, _read)
    loose = _SEPARATOR_LOOKALIKES.sub(_unredirect, fed)
    if loose != fed:
        yield loose
    if depth >= 3:
        return
    outside = _outside_text(decoded)
    for inner in _substitutions(outside):  # `...` and $(...) outside quotes run as commands of their own
        if inner.strip() and inner.strip() != decoded.strip():
            yield from command_variants(inner, depth + 1, _read)
    spans, runs, trapped = _spans(decoded), RUNS_TEXT.search(outside), ()
    if runs and len(decoded) <= QUIET_MAX and ("awk" in decoded or "trap" in decoded):
        trapped = {m.start(1) for m in _PLAIN_TRAP.finditer(decoded)}
        runs = RUNS_TEXT.search(_outside_text(_PLAIN_TRAP.sub("true", _PLAIN_AWK.sub("cut", decoded))))
    for kind, start, end, meta in spans:
        body = decoded[start:end]
        if kind == "double":
            for inner in _substitutions(body):
                if inner.strip():
                    yield from command_variants(inner, depth + 1, _read)
        elif kind == "heredoc":
            yield from command_variants(decoded[start:meta[3]], depth + 1, _read)
        if (runs or start in trapped) and kind in ("single", "double"):
            ansi = body.startswith("$'")
            inner = body[2:] if ansi else body[1:]
            if inner and inner[-1] == ("'" if ansi else body[0]):
                inner = inner[:-1]
            inner = _unescape(inner)
            if inner.strip():
                yield from command_variants(inner, depth + 1, _read)
                # what the command runs may be a heredoc's output: bash -c "$(cat <<'EOF' ... EOF)"
                for k, s2, _, m2 in _spans(inner):
                    if k == "heredoc":
                        yield from command_variants(inner[s2:m2[3]], depth + 1, _read)


RUNNER = re.compile(r"^(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php|pwsh|powershell|source|\.)$", re.I)
URL = re.compile(r"^(?:https?|ftp)://", re.I)
# Short options that take a value: the rest of the group, or the next word, is that value.
CURL_VALUE = set("dHXuAeFTxbcKmrwyYzCEUQto")
WGET_VALUE = set("oaeitTwPUlQBDXIARO")


def _words(segment):
    # Backslashes become slashes so a Windows path (.\i.ps1, C:\tmp\i.ps1) survives shlex.
    segment = segment.replace("\\", "/")
    try:
        words = shlex.split(segment, posix=True)
    except ValueError:
        words = segment.split()
    while words and (words[0] in ("sudo", "&") or ("=" in words[0] and not words[0].startswith("-"))):
        words = words[1:]  # sudo, PowerShell's call operator, FOO=bar
    return words


def _url_name(url):
    """The file name wget, or curl -O, saves a URL under."""
    rest = url.split("://", 1)[-1].split("?", 1)[0].split("#", 1)[0]
    path = rest.partition("/")[2].rstrip("/")
    return path.rsplit("/", 1)[-1] if path else "index.html"


def _saved_files(words):
    """File names a curl, wget or Invoke-WebRequest call saves the download to."""
    tool = os.path.basename(words[0]).lower()
    urls = [w for w in words[1:] if URL.match(w)]
    names, to_stdout, args = [], False, words[1:]
    for i, w in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if w in (">", ">>"):
            names.append(nxt)  # curl URL > install.sh
        elif w.startswith(">"):
            names.append(w.lstrip(">"))
        elif tool == "curl":
            if w == "--output":
                names.append(nxt)
            elif w.startswith("--output="):
                names.append(w.split("=", 1)[1])
            elif w == "--remote-name":
                names += [_url_name(u) for u in urls]
            elif re.fullmatch(r"-[A-Za-z][^\s]*", w):
                for k, ch in enumerate(w[1:]):
                    if ch == "O":
                        names += [_url_name(u) for u in urls]
                    elif ch in CURL_VALUE:
                        if ch == "o":
                            names.append(w[k + 2:] or nxt)
                        break
        elif tool == "wget":
            if w == "--output-document":
                names.append(nxt)
                to_stdout = to_stdout or nxt == "-"
            elif w.startswith("--output-document="):
                names.append(w.split("=", 1)[1])
                to_stdout = to_stdout or names[-1] == "-"
            elif re.fullmatch(r"-[A-Za-z][^\s]*", w):
                for k, ch in enumerate(w[1:]):
                    if ch in WGET_VALUE:
                        if ch == "O":
                            value = w[k + 2:] or nxt
                            names.append(value)
                            to_stdout = to_stdout or value == "-"
                        break
        elif tool in ("iwr", "invoke-webrequest") and w.lower() == "-outfile":
            names.append(nxt)
    if tool == "wget" and not names and not to_stdout:
        names = [_url_name(u) for u in urls]  # wget keeps the remote name
    return {os.path.basename(n) for n in names if n and n != "-"}


def downloads_then_runs(command):
    """True when a command saves a download and then runs that file: curl -o x.sh URL && bash x.sh."""
    if not re.search(r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b", command, re.I):
        return False
    saved = set()
    for segment in re.split(r"&&|\|\||;|\n|\|", command):
        words = _words(segment)
        if not words:
            continue
        tool = os.path.basename(words[0]).lower()
        if tool in ("curl", "wget", "iwr", "invoke-webrequest"):
            saved |= _saved_files(words)
            continue
        if not saved:
            continue
        if RUNNER.match(tool):
            target = next((w for w in words[1:] if not w.startswith("-")), "")
        else:
            target = words[0] if "/" in words[0] else ""  # ./install.sh, /tmp/x, C:/tmp/i.ps1
        if target and os.path.basename(target) in saved:
            return True
    return False


_TRICKY = re.compile(r"[\\#`\n]|<<|\$[('{]")
# Commands that never run their arguments. echo and printf count only when their output goes to the screen.
_DATA_COMMANDS = {"echo", "printf", "rm", "rmdir", "mv", "cp", "ls", "cat", "grep", "egrep", "fgrep", "rg", "mkdir", "touch",
                  "chmod", "chown", "head", "tail", "wc", "sort", "uniq", "jq", "diff", "file", "stat", "du", "test", "["}
# Read from every segment start, so no part of it may cross ; & | ( or >: it would read to the end from each.
_LEAD = re.compile(r"\s*(?:(?:sudo(?:\s+-[^\s;&|(>]+)*|env(?:\s+-[^\s;&|(>]+)*|\w+=(?:'[^']*'|\"[^\"]*\"|[^\s;&|(>'\"]*))\s+)*"
                   r"([^\s'\"]*)")
_TEXT_OPTION = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*m|--(?:message|title|body|notes|subject|description|comment|summary))(?:=|\s+)$")
_SEP = re.compile(r"[;&|(\n>]")


def _plainly_text(command):
    """command with only the quoted text that is plainly text taken out: a message given to -m, --title or
    --body, and the arguments of commands that never run them (echo to the screen, rm, grep, ...). Other
    quoted text stays: a command missing from RUNS_TEXT (bash -lc, trap, su -c) may run it."""
    quotes = [sp for sp in _spans(command) if sp[0] in ("single", "double")]
    seps, redirects, q = [], [], 0
    for m in _SEP.finditer(command):
        at = m.start()
        while q < len(quotes) and quotes[q][2] <= at:
            q += 1
        if q < len(quotes) and quotes[q][1] <= at:
            continue  # inside quotes
        (redirects if m.group(0) == ">" else seps).append(at)
    stop = [len(seps)] * (len(seps) + 1)  # stop[k]: the first separator from k on that is no (, found once
    for k in range(len(seps) - 1, -1, -1):
        stop[k] = stop[k + 1] if command[seps[k]] == "(" else k
    trusted, out, last = {}, [], 0
    for _, start, end, _ in quotes:
        k = bisect.bisect_left(seps, start)
        seg_start = seps[k - 1] + 1 if k else 0
        if seg_start not in trusted:
            j = stop[k]
            seg_end = seps[j] if j < len(seps) else len(command)
            word = os.path.basename(_LEAD.match(command, seg_start).group(1))
            ok = word in _DATA_COMMANDS
            if word in ("echo", "printf"):
                piped = command.startswith("|", seg_end) and not command.startswith("||", seg_end)
                wrote = bisect.bisect_left(redirects, seg_end) > bisect.bisect_left(redirects, seg_start)
                ok = not piped and not wrote
            trusted[seg_start] = ok
        if trusted[seg_start] or _TEXT_OPTION.search(command[max(seg_start, start - 40):start]):
            out.append(command[last:start] + "''")
            last = end
    out.append(command[last:])
    return "".join(out)


# A heredoc the safety net may leave out of the written command: its delimiter is quoted, so nothing in it
# runs; it is the message of git or gh (-m "$(cat <<'EOF'", -F -, --body-file -) or cat into a file or the
# screen; it is the first command on its line or follows only plain words joined by && or ;.
_ARG = r"(?:[\w./=:@,+%~-]+|\"[^\"$`\\\n]*\"|'[^'\n]*')"
_GIT_GH = rf"(?:git|gh)(?:[ \t]+{_ARG})*?[ \t]+"
_INERT_OPEN = re.compile(
    rf"[ \t]*(?:{_ARG}(?:[ \t]+{_ARG})*[ \t]*(?:&&|;)[ \t]*)*(?:"
    rf"{_GIT_GH}(?P<msg>(?:-[a-zA-Z]*m|--(?:message|body|title|notes))[ =]?\"\$\([ \t]*cat[ \t]+)"
    rf"|{_GIT_GH}(?:-F|--file|--body-file)[ \t]*=?[ \t]*-[ \t]+"
    r"|cat[ \t]+(?:>>?[ \t]*(?P<file>[\w./~-]+)[ \t]+)?"
    r")<<(?P<dash>-?)[ \t]*(?:'(?P<q1>\w+)'|\"(?P<q2>\w+)\"|\\(?P<q3>\w+))"
    r"(?:[ \t]+>>?[ \t]*(?P<file2>[\w./~-]+))?[ \t]*$")


# A function, an alias or a new PATH can make git or cat run what it reads.
_REDEFINES = re.compile(r"(?<![\w.-])[\w.-]+[ \t]*\([ \t]*\)|\b(?:function|alias)[ \t]|\bPATH=")  # name() from its first letter: linear


def _balanced(text):
    """Every ) has its ( before it, and " and ` come in pairs."""
    depth = 0
    for ch in text:
        depth += (ch == "(") - (ch == ")")
        if depth < 0:
            return False
    return depth == 0 and text.count('"') % 2 == 0 and text.count("`") % 2 == 0


def _inert_heredocs(command):
    """command without the bodies of heredocs that are only text, for the safety net. A body counts when a
    plain line-by-line reading and the scanner agree on where it opens and closes, the text before its line
    has its quotes and brackets closed, and the file it writes is no script and is named nowhere else."""
    if "<<" not in command or "\n" not in command or _REDEFINES.search(command):
        return command
    spans = _spans(command)
    heredocs = {meta[0]: (start, meta[3]) for kind, start, end, meta in spans if kind == "heredoc"}
    doubles = {start: end for kind, start, end, _ in spans if kind == "double"}
    out, last, i, n = [], 0, 0, len(command)
    while i < n:
        line_end = command.find("\n", i)
        if line_end < 0:
            break
        line = command[i:line_end]
        m = _INERT_OPEN.match(line) if "<<" in line and line.count("<<") == 1 else None
        if not m:
            i = line_end + 1
            continue
        delim = m.group("q1") or m.group("q2") or m.group("q3")
        body_start, j, body_end = line_end + 1, line_end + 1, None
        while j <= n:
            k = command.find("\n", j)
            k = n if k < 0 else k
            if (command[j:k].lstrip("\t") if m.group("dash") else command[j:k]) == delim:
                body_end = j
                break
            j = k + 1
        if body_end is None:
            break
        after = command.find("\n", body_end)
        after = n if after < 0 else after + 1
        before = "".join(out) + command[last:i]
        ok = (before.count('"') % 2 == 0 and before.count("'") % 2 == 0 and before.count("`") % 2 == 0
              and before.count("(") == before.count(")") and before.count("{") == before.count("}"))
        if ok and m.group("msg"):
            close = re.match(r'[ \t]*\)"', command[after:])
            quote = i + m.start("msg") + m.group("msg").index('"')
            # bash 3.2 (macOS /bin/bash) ends $( at the first ) that is not paired, even inside the heredoc
            ok = bool(close) and doubles.get(quote) == after + close.end() and _balanced(command[body_start:body_end])
        elif ok:
            ok = heredocs.get(i + m.start("dash") - 2) == (body_start, body_end)
            target = m.group("file") or m.group("file2")
            if ok and target:
                # a file is text only when nothing follows that could run it, by name or by a pattern (bash *.md)
                name = re.escape(os.path.basename(target) or target)
                rest = command[:body_start] + command[body_end:]
                ok = (not _RUNS_LATER.search(target) and not command[after:].strip()
                      and len(re.findall(r"(?<![\w.-])" + name + r"(?![\w.-])", rest)) == 1)
        if ok:
            out.append(command[last:body_start])
            last = body_end
        i = after if body_end < n else n
    out.append(command[last:])
    return "".join(out)


# A long text read by every rule was most of a check: every rule over 63 KB, read a dozen ways, took 43 seconds on
# a slow CI runner, near the Bash hook's time limit. Most rules cannot match without one of a few words (rm, curl,
# .env), so a rule none of whose words is in the text is not run. The words are read from the rule's own pattern,
# never kept by hand, and a pattern whose words cannot be read is always run. A text can hold every word, so this
# only speeds up a check: what bounds one is _RULE_WORK below.
try:  # the regex parser: re._parser from Python 3.11, sre_parse before it
    from re import _constants as _re_ops, _parser as _re_parser
except ImportError:  # Python 3.8 to 3.10
    import sre_constants as _re_ops
    import sre_parse as _re_parser

_WORDS_FROM = 4096  # a shorter text runs every rule: reading the words of every pattern costs more than it saves
_RULE_WORDS = {}
# The characters other than a letter itself that match an ASCII letter when case is ignored (Python's re)
_CASE_TWINS = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}


def _needed_words(items, ignore_case):
    """A set of (word, ignore_case) of which every match of items holds one, or None when none is known."""
    best, run = None, []

    def shortest(words):
        return min(len(word) for word, _ in words)

    def take(words):  # the set whose shortest word is longest: a longer word is rarer, so it leaves out more
        nonlocal best
        if words and (best is None or shortest(words) > shortest(best)):
            best = words

    def end_run():
        if run:
            take({("".join(run), ignore_case)})
            run.clear()

    for op, av in items:
        if op is _re_ops.LITERAL:
            run.append(chr(av))
            continue
        end_run()
        if op is _re_ops.SUBPATTERN:  # (?:...), (...), (?i:...)
            _, add, drop, sub = av
            case = (ignore_case or bool(add & _re_ops.SRE_FLAG_IGNORECASE)) and not (drop & _re_ops.SRE_FLAG_IGNORECASE)
            take(_needed_words(sub, case))
        elif op is _re_ops.BRANCH:  # every alternative must name its words
            alternatives = [_needed_words(b, ignore_case) for b in av[1]]
            if all(alternatives):
                take(set().union(*alternatives))
        elif op in (_re_ops.MAX_REPEAT, _re_ops.MIN_REPEAT, getattr(_re_ops, "POSSESSIVE_REPEAT", None)):
            if av[0] >= 1:  # at least once
                take(_needed_words(av[2], ignore_case))
        elif op is _re_ops.ASSERT:  # what a lookahead or lookbehind sees is in the text too
            take(_needed_words(av[1], ignore_case))
        elif op is getattr(_re_ops, "ATOMIC_GROUP", None):
            take(_needed_words(av, ignore_case))
        # a class, any character, a position, a negative lookaround, a backreference: no word, the rest still counts
    end_run()
    return best


def _rule_words(rx):
    """(words, lower-case words) of which every match of rx holds one, or None to always run rx."""
    if rx not in _RULE_WORDS:
        try:
            parsed = _re_parser.parse(rx.pattern, rx.flags)
            words = _needed_words(parsed, bool(parsed.state.flags & _re_ops.SRE_FLAG_IGNORECASE))
        except Exception:  # a pattern this reader cannot follow is always run  # noqa: BLE001
            words = None
        if words and any(case and not word.isascii() for word, case in words):
            words = None  # case folding beyond ASCII is not followed here
        _RULE_WORDS[rx] = words and (tuple(w for w, case in words if not case),
                                     tuple(w.lower() for w, case in words if case))
    return _RULE_WORDS[rx]


def _cannot_match(rx, text, folded):
    """True when text holds none of the words every match of rx holds. folded: [None], or [text in lower case
    with its case twins made letters], shared by the rules that read one text."""
    words = _rule_words(rx)
    if not words or any(w in text for w in words[0]):
        return False
    if not words[1]:
        return True
    if folded[0] is None:
        folded[0] = (text if text.isascii() else text.translate(_CASE_TWINS)).lower()
    return not any(w in folded[0] for w in words[1])


def _first_rule(text, rules=None):
    """(decision, reason) of the rules that match text: a deny at once, else the first ask."""
    found = (None, None)
    skip, folded = len(text) >= _WORDS_FROM, [None]
    for decision, reason, rx in BASH_RULES if rules is None else rules:
        if skip and _cannot_match(rx, text, folded):
            continue
        if _WORK_LEFT[0] is not None:
            _WORK_LEFT[0] -= len(text)
            if _WORK_LEFT[0] < 0:
                return found  # the check runs out of room, and check_bash asks: see _RULE_WORK
        if rx.search(text):
            if decision == "deny":
                return decision, reason
            if found[0] is None:
                found = (decision, reason)
    return found


# Longer than this, a command cannot be read in the hook's time limit on a slow machine, and a hook that
# runs out of time lets the command through. Real commands this long are rare; the user reads them.
MAX_CHECKED = 65536

# Characters times rules that one check may run, over all its readings and the lines it writes into files. Past
# this the check asks that it ran out of room: a deny found stands, but an ask found before is not given as the
# reason, or an install question would stand in for an rm -rf / the rules had not reached yet. Counted, not timed,
# so a check decides the same on a fast machine and a slow one. A command that holds a word of every rule (241
# bytes) made every reading run them all: 64 M took 6 seconds on a laptop, near the hook's limit on a slow runner,
# and 16 M takes under 3. Among 82,000 commands from benchmarks and sessions one 30 KB command ran 16 M and the
# next ran 9 M: rules made slower, or more of them, push such commands into a question first.
_RULE_WORK = 256 * MAX_CHECKED
_WORK_LEFT = [None]  # what the check in progress may still run; None outside one
_OUT_OF_ROOM = ("ask", "a command that the rules must read this many ways cannot be checked in time")


# A command name the shell fills in from what cannot be read here: a variable set by read, a loop, a pipe or an
# array, a positional parameter, or $(...). The name is put in its place as each of _GUESSED_COMMANDS and the rules
# run on that text; what would be blocked is asked about: read x; $x -rf /. $EDITOR notes.txt passes, as
# rm notes.txt, git notes.txt and curl notes.txt do. For git, what would be asked is asked too ($GIT reset --hard).
# One piece of a word. The pieces start with different characters and a $name takes every word character after
# it, so a word splits into pieces one way only: runs of plain characters that could split many ways made a long
# path that did not end the statement take tens of seconds.
# A double-quoted piece counts only when it holds just one $ reference ("$x", "${x}", "$(cmd)", "$@"): a quoted
# sentence with a $ in it is text, not a command name.
_UNREAD_PIECE = (r"\"(?:\$\{[^}\s\"]{1,128}\}|\$\([^()\n\"]{0,256}\)|\$(?:[A-Za-z_]\w*|[0-9@*#?$!-]))?\"|'[^'\n]{0,256}'"
                 r"|\$\{[^}\s]{1,128}\}|\$\([^()\n]{0,256}\)|`[^`\n]{0,256}`"
                 r"|\$(?:[A-Za-z_]\w*(?!\w)|[0-9@*#?$!-])|\\.|[^\s;&|()<>\"'`${}\\]")
_UNREAD_ASSIGN = r"[A-Za-z_]\w*\+?=(?:'[^'\n]{0,256}'|\"(?:[^\"\\\n]|\\.){0,256}\"|\$\([^()\n]{0,256}\)|\\.|[^\s;&|()<>'\"`\\])*[ \t]+"
_UNREAD_NAME = re.compile(
    r"(?:-p[ \t]+)?"  # time -p: the statement start took the word, its option is left
    # assignments, as many as there are: none can take a space, so none can take a { that starts a statement
    r"(?:" + _UNREAD_ASSIGN + r")*"
    # at most eight wrappers, each with at most eight options: an option that took {env would run every reading
    # from that { on through the rest of the chain
    r"(?:(?:(?:sudo|doas|exec|command|builtin|coproc|nohup|env|nice|ionice|stdbuf|caffeinate|watch|setsid|time|eval"
    r"|xargs|parallel|busybox|strace|ltrace|unbuffer)(?:[ \t]+-[^\s;&|()`]+(?:[ \t]+(?!-)[^\s$`;&|()]+)?){0,8}[ \t]+"
    r"|(?:chroot|flock|taskset)(?:[ \t]+-[^\s;&|()`]+(?:[ \t]+(?!-)[^\s$`;&|()]+)?){0,8}[ \t]+[^\s$`;&|()-][^\s$`;&|()]*[ \t]+"
    r"|timeout(?:[ \t]+-[^\s;&|()`]+(?:[ \t]+(?![-\d])[^\s$`;&|()]+)?){0,8}[ \t]+\d[^\s;&|()`]*[ \t]+)"
    r"(?:" + _UNREAD_ASSIGN + r")*){0,8}"
    r"((?:" + _UNREAD_PIECE + r")+)(?=[\s;&|)]|$)")
# find ... -exec $x -rf {} \; runs $x too
_EXEC_START = re.compile(r"(?<!\S)-(?:exec|execdir|ok|okdir)[ \t]+")
_GUESSED_COMMANDS = ("rm", "git", "curl", "dd")
_LAST_PART = re.compile(r"/([\w.+-]+)[\"']?$")
_GUESS_BUDGET = 2 * 65536
# rm stops at an option it does not know, so a statement with one is not guessed as rm ($GREP -rn foo ..)
_RM_OPTION = re.compile(r"-[rRfidIv]+|--(?:recursive|force|dir|verbose|interactive(?:=\S*)?|one-file-system"
                        r"|no-preserve-root|preserve-root(?:=all)?)")
_REST_STOP = re.compile(r"[()&|;\n\\]")


def _unread_name_spans(command):
    """(context start, start, end, statement end) of each command name, at the start of a statement, that holds
    a $ or ` piece. The context starts with the name's statement, or for find ... -exec $x with the statement of
    the find."""
    quoted = [(a, b) for _, a, b, _ in _spans(command)]
    starts = sorted([(m.end(), False) for m in _statements(command)]
                    + [(m.end(), True) for m in _EXEC_START.finditer(command)])
    found, q, statement = [], 0, 0
    for at, inner in starts:
        while q < len(quoted) and quoted[q][1] <= at:
            q += 1
        if q < len(quoted) and quoted[q][0] < at:
            continue  # inside quotes: text, not a statement
        if not inner:
            statement = at
        u = _UNREAD_NAME.match(command, at)
        # $VENV/bin/python is python, whatever the folder is
        known = _LAST_PART.search(u.group(1)) if u else None
        if known and re.sub(r"^g(?=(?:rm|dd)$)|\.exe$", "", known.group(1).lower()) not in _GUESSED_COMMANDS:
            continue
        if u and ("$" in u.group(1) or "`" in u.group(1)) and (not found or u.start(1) >= found[-1][2]):
            found.append((statement if inner else at, u.start(1), u.end(1)))
    ends = _statement_ends(command, [b for _, _, b in found], quoted)
    return [f + (end,) for f, end in zip(found, ends)]


def _statement_ends(text, opens, quoted):
    """Where each statement going on at the positions opens (in order) ends: at the first ; & && || or newline at
    its own depth of ( ), or at the ) that closes it. Quoted text and single pipes go on, so an inner $( ) or a
    pipe does not end the statement around it. One pass over the text."""
    ends, pending = [len(text)] * len(opens), {}
    depth, i, k, q = 0, 0, 0, 0

    def take(upto):
        nonlocal k
        while k < len(opens) and opens[k] <= upto:
            pending.setdefault(depth, []).append(k)
            k += 1

    def close(at):
        for j in pending.pop(depth, ()):
            ends[j] = at

    while k < len(opens) or pending:
        while q < len(quoted) and quoted[q][1] <= i:
            q += 1
        # look only up to the next quoted text, or each quoted piece would search the rest of the text again
        limit = quoted[q][0] if q < len(quoted) and quoted[q][0] >= i else len(text)
        if q < len(quoted) and quoted[q][0] < i:
            limit = i  # i is inside quoted text
        m = _REST_STOP.search(text, i, limit)
        if not m and limit < len(text):
            take(quoted[q][0])
            i = quoted[q][1]  # quoted text: its ; | ) are text
            continue
        hit = m.start() if m else len(text)
        take(hit)
        if not m:
            break
        c, i = m.group(0), hit + 1
        if c == "\\":
            i = hit + 2
        elif c == "(":
            depth += 1
        elif c == ")":
            close(hit)
            depth = max(depth - 1, 0)
        elif c in ";\n" or text.startswith(("||", "&&"), hit) or (
                c == "&" and not text.startswith(">", hit + 1) and not text.startswith(">", hit - 1)):
            close(hit)
            if text.startswith(("||", "&&"), hit):
                i = hit + 2
    return ends


def _may_be(name, rest):
    """Whether a statement whose name cannot be read is worth reading as name. rm stops at an option it does not
    take; git is not read from $PY -c '...' (git -c takes name=value) nor from $DOCKER rm -f c."""
    words = rest.split("|", 1)[0].split()
    if name == "rm":
        for word in words:
            if word == "--":
                break
            if word.startswith("-") and not _RM_OPTION.fullmatch(word):
                return False
        return True
    if name == "git":
        if not words or words[0] == "rm":
            return False
        return not (words[0] == "-c" and (len(words) < 2 or "=" not in words[1]))
    return True


def _guessed(text, spans, name):
    """The statements that hold unread command names, with each name put in place as name, one per line.
    The statements are all the guess can change, so the rules need not read the rest of the text again;
    overlapping statements are merged, so the result is about as long as the text at most."""
    lines, parts, lo, hi, cut, put = [], [], None, 0, 0, False
    for k, (ctx, a, b, end) in enumerate(spans):
        if lo is not None and ctx > hi:  # a gap after the statement: it ends here
            lines.append("".join(parts) + text[cut:hi])
            parts, lo = [], None
        if lo is None:
            lo, cut, hi = ctx, ctx, end
        # the words up to the next name decide, at most 4096 characters of them: statements inside statements
        # (find -exec $x -exec $x ...) must not have the rest of the text sliced once each. Seeing less only guesses more.
        look = min(end, spans[k + 1][1] if k + 1 < len(spans) else end, b + 4096)
        may = _may_be(name, text[b:look])
        put = put or may
        parts += [text[cut:a], name if may else text[a:b]]
        cut, hi = b, max(hi, end)
    if not put:
        return ""  # no name taken as this command: the rules already read this text
    if lo is not None:
        lines.append("".join(parts) + text[cut:hi])
    return "\n".join(lines)


_RULES_FOR = {}


def _rules_for(name):
    """The rules that name the command: a guess as rm need not run the rules about git."""
    if name not in _RULES_FOR:
        word = re.compile(r"(?<![a-z])" + name + r"(?![a-z])")
        _RULES_FOR[name] = [r for r in BASH_RULES if word.search(r[2].pattern)]
    return _RULES_FOR[name]


def _guess_unread_names(texts):
    """ask when a reading of the command has a command name that cannot be read and would be blocked as one of
    _GUESSED_COMMANDS. Only the statements with such a name are read again, so the check stays near linear."""
    try:
        seen, read = set(), 0
        for text in dict.fromkeys(t for t in texts if "$" in t or "`" in t):
            spans = _unread_name_spans(text)
            if not spans:
                continue
            for name in _GUESSED_COMMANDS:
                guessed = _guessed(text, spans, name)
                if not guessed or guessed in seen:
                    continue
                seen.add(guessed)
                read += len(guessed)
                if read > _GUESS_BUDGET:
                    return "ask", "a command this long, named by what this check cannot read, cannot be guessed in time"
                decision, reason = _first_rule(_outside_text(guessed), _rules_for(name))
                if decision == "deny" or (decision == "ask" and name == "git"):
                    return "ask", f"a command name here is filled in by the shell and cannot be read; as {name}: {reason}"
    except Exception:  # the guess is one reading more: if it fails, what the rules found above still stands  # noqa: BLE001
        pass
    return None, None


_CONTINUED = re.compile(r"(?<!\\)\\+\n")  # from the start of each run of backslashes: linear


def join_continued_lines(command):
    """command with each line continuation (a backslash before a newline) taken out, as the shell joins
    the two lines, except where the shell leaves it as written: in a comment, in '...' or $'...', in the
    body of a heredoc whose delimiter is quoted, and after an escaped backslash, where \\\\ before a newline
    is one backslash and the newline ends the line. This holds inside "$(...)" too. The kept spans never
    overlap: those inside "$(...)" lie in a double-quoted span, which is not kept."""
    if "\\\n" not in command:
        return command
    inner = []
    kept = [(a, b) for kind, a, b, meta in _spans(command, pairs=True, inner=inner)
            if kind in ("comment", "single") or (kind == "heredoc" and meta[2])]
    kept = sorted(kept + inner)
    starts = [a for a, _ in kept]
    out, last = [], 0
    for m in _CONTINUED.finditer(command):
        slash = m.end() - 2
        if (m.end() - m.start()) % 2:
            continue  # an even run of backslashes: each pair is one backslash, and the newline stays
        k = bisect.bisect_right(starts, slash) - 1
        if k >= 0 and slash < kept[k][1]:
            continue
        out.append(command[last:slash])
        last = m.end()
    out.append(command[last:])
    return "".join(out)


def uncommented(command):
    """command with its comments taken out, where the shell reads them as comments."""
    out, last = [], 0
    for kind, start, end, _ in _spans(command):
        if kind == "comment":
            out.append(command[last:start])
            last = end
    out.append(command[last:])
    return "".join(out)


# --- What a command writes into files that are read as settings ------------------------------------------
# The rules read commands with quoted text and text-only heredocs taken out, so they cannot see what echo or cat
# writes. These two checks read the command as written, with its quotes.
_SSH_CONFIG_WRITE = re.compile(_writes("sc", _SSH_CONFIG))
# ~/.ssh/config options that run a program, open a tunnel, send every variable, route every host or stop checking who a
# host is. ProxyJump counts only under Host *: one bastion in front of some hosts is how a jump host is set up.
_SSH_RISKY_OPTION = re.compile(r"\b(?:ProxyCommand|LocalCommand|PermitLocalCommand|DynamicForward|RemoteForward"
                               r"|ForwardAgent[ \t=]+yes|StrictHostKeyChecking[ \t=]+(?:no|off|false)|UserKnownHostsFile[ \t=]+/dev/null)\b"
                               r"|\bSendEnv(?:[ \t=]+[^\s=]+)*?[ \t=]+\*(?![\w.-])"
                               r"|\bHost[ \t=]+\*(?![\w.-])[\s\S]{0,300}?\bProxyJump\b", re.I)
_STARTUP_WRITE = re.compile(_writes("st", _STARTUP_FILE))
# sed -i whose script only deletes lines (sed -i '/^SHELL-FIX:/d' ~/.bashrc): it adds nothing to the file, and the
# pattern it deletes by may well name what is risky
def _sed_delete_script(pattern_char, space):
    """A sed script of only line deletions (/re/d, 3d, $d, /a/,/b/d; more after ;). pattern_char is what a /re/ may
    hold: never a quote, so '/x' -e '1a cmd' '/d' is three words and not one script."""
    address = r"(?:/(?:" + pattern_char + r"|\\.)*/I?|\d+|\$)"
    deletes = address + r"(?:," + address + r")?" + space + r"d"
    return deletes + r"(?:" + space + r";" + space + deletes + r")*" + space + r";?"


# quoted, a /re/ may hold spaces; bare (the reading with its quotes taken off), it is one word
_SED_DELETE_SCRIPTS = (r"'" + _sed_delete_script(r"[^/\\\n'\"]", r"[ \t]*") + r"'|\"" + _sed_delete_script(r"[^/\\\n'\"]", r"[ \t]*")
                       + r"\"|" + _sed_delete_script(r"[^/\\\s'\"]", ""))


def _sed_deletes_only(target):
    return re.compile(r"(?:^|(?<=[;&|\n]))[ \t]*(?:sudo[ \t]+)?sed(?:[ \t]+-[a-zA-Z]+(?:\.\w+)?(?:[ \t]+'')?)+[ \t]+"
                      r"(?:" + _SED_DELETE_SCRIPTS + r")[ \t]+[\"']?(?:" + target + r")[\"']?[ \t]*(?=$|[;&|\n)])")


_SED_DELETES_STARTUP = _sed_deletes_only(_STARTUP_FILE)
_SED_DELETES_SSH_CONFIG = _sed_deletes_only(_SSH_CONFIG)


def _quoted_signs_hidden(text):
    """text with | ; & < > ( ) and newlines inside quotes turned into _, the same length, so sed -i '$a x|sh' ~/.bashrc
    reads as one write. A quoted file name keeps its letters."""
    out, quote, escaped = list(text), None, False
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
        elif ch == "\\" and quote != "'":
            escaped = True
        elif quote and ch == quote:
            quote = None
        elif not quote and ch in "'\"":
            quote = ch
        elif quote and ch in "|;&<>()\n":
            out[i] = "_"
    return "".join(out)


def _write_positions(rx, text):
    """Where rx finds a write in text as written (bash -c '... >> ~/.bashrc' writes too) or with its quoted signs
    hidden (the | in sed -i '$a x|sh' does not end the sed)."""
    return {m.start() for m in rx.finditer(text)} | {m.start() for m in rx.finditer(_quoted_signs_hidden(text))}


def _outside_spans(writes, spans):
    """Whether one of the write positions falls outside every (start, end) span."""
    return any(not any(a <= w < b for a, b in spans) for w in writes)


# echo or printf of literal text into a startup file, alone in its statement: what it adds can be read here
_STARTUP_LITERAL = re.compile(r"(?:^|(?<=[;&|\n]))[ \t]*(?:echo|printf)(?P<args>(?:[ \t]+(?:'[^']*'|\"(?:[^\"\\]|\\.)*\""
                              r"|[^\s;&|<>'\"`$()\\]+))+)[ \t]*(?:>>?|\|[ \t]*(?:sudo[ \t]+)?tee(?:[ \t]+-a)?)[ \t]*[\"']?"
                              + r"(?:" + _STARTUP_FILE + r")[\"']?[ \t]*(?=$|[;&|\n)])")
_LITERAL_PIECE = re.compile(r"'([^']*)'|\"((?:[^\"\\]|\\.)*)\"|(\S+)")
# One shell word as a value, a quoted piece or one plain character at a time: never $( or a backquote, and never a
# space, or A=1 python3 x.py would be a plain line that runs a program in every shell
_STARTUP_VALUE = r"(?:'[^']*'|\"(?:[^\"\\`$]|\\.|\$(?!\())*\"|[^\s'\"`$;&|<>()\\]|\$(?!\())*"
_STARTUP_COMMENT = r"(?:[ \t]+#.*)?"
# Lines a startup file may get without a question: a comment, export NAME=value, PATH=..., alias name='...'
_PLAIN_STARTUP_LINE = re.compile(r"\s*(?:#.*|(?:export[ \t]+[A-Za-z_]\w*(?:\+?=" + _STARTUP_VALUE + r")?|[A-Za-z_]\w*\+?="
                                 + _STARTUP_VALUE + r")" + _STARTUP_COMMENT
                                 + r"|alias[ \t]+[\w.:-]+=(?P<alias>'[^']*'|\"(?:[^\"\\`$]|\\.)*\"|[^\s'\"`$;&|<>()\\]+)"
                                 + _STARTUP_COMMENT + r")?\s*")
# \0, \x, \u: printf and echo -e write a character the words do not show, a newline among them
_HIDDEN_CHARACTER = re.compile(r"\\[0-7xuU]")


def _written_piece(m):
    """What one echo or printf word writes: its text without the quotes around it."""
    single, double, bare = m.groups()
    if single is not None:
        return single
    return _DOUBLE_UNESCAPE.sub(r"\1", double) if double is not None else bare


def _plain_startup_text(args):
    """Whether what echo or printf writes (its words, quotes and all) holds only plain startup lines. An alias is
    plain unless what it runs would be blocked or asked about here."""
    words = []
    for m in _LITERAL_PIECE.finditer(args):
        if m.group(3) is not None and not words and m.group(3).startswith("-"):
            continue  # echo -e, echo -n
        words.append(_written_piece(m))
    text = " ".join(words)
    if _HIDDEN_CHARACTER.search(text):
        return False
    for line in re.split(r"\\n|\n", text):
        m = _PLAIN_STARTUP_LINE.fullmatch(line)
        if not m:
            return False
        body = (m.group("alias") or "").strip().strip("'\"")
        if body and check_bash(body)[0]:
            return False
    return True


def _startup_change(text):
    """Whether text writes a shell startup file with anything but plain lines: a heredoc, a copy, tee from another
    command, or echo of a line that runs something. Every write must be one of the plain echo or printf writes."""
    writes = _write_positions(_STARTUP_WRITE, text)
    if not writes:
        return False
    plain = [(m.start(), m.end()) for m in _STARTUP_LITERAL.finditer(text) if _plain_startup_text(m.group("args"))]
    plain += [(m.start(), m.end()) for m in _SED_DELETES_STARTUP.finditer(text)]
    return _outside_spans(writes, plain)


def _ssh_config_change(text):
    """Whether text writes an ssh config and names a risky option, other than by a sed that only deletes lines."""
    writes = _write_positions(_SSH_CONFIG_WRITE, text)
    if not writes or not _SSH_RISKY_OPTION.search(text):
        return False
    return _outside_spans(writes, [(m.start(), m.end()) for m in _SED_DELETES_SSH_CONFIG.finditer(text)])


def _settings_file_change(texts):
    """ask when one of texts (the command as written, with its variables filled in, and with its words joined) writes
    an ssh config that runs a program, tunnels or skips host checks, or adds more than plain lines to a shell startup
    file. bash -c '...' needs no reading of its own: its quoted write is no plain echo, so it is asked about."""
    for text in texts:
        if _ssh_config_change(text):
            return "ask", ("write an ssh config that runs a program, opens a tunnel or skips host key checks "
                           "(ProxyCommand, RemoteForward, StrictHostKeyChecking no)")
        if _startup_change(text):
            return "ask", "add commands to a shell startup file (.bashrc, .zshrc, .profile): they run in every new shell"
    return None, None


# --- What a command writes into a file that runs later ------------------------------------------------------
# A script, a Makefile, package.json, a CI workflow, a devcontainer, a Dockerfile or a unit file runs what it holds
# later, often with no one reading it first. The rules read commands with their quoted text and text-only heredocs
# taken out, so a postinstall that pipes a download into a shell passes them. This check reads what is written.
# Source files (.py, .js) are left out: a string in them is most often data, such as the cases of a test, and a
# command a program runs is no line of its own
_RUNS_LATER_NAME = (r"(?:[\w.-]*\.(?:sh|bash|zsh|ps1|bat|cmd|mk|gradle|kts|ya?ml|service|timer|plist|desktop|cron)"
                    r"|Makefile|makefile|GNUmakefile|[Jj]ustfile|package\.json|devcontainer\.json|[\w.-]*Dockerfile[\w.-]*"
                    r"|Containerfile|crontab|Rakefile|\.envrc|tasks\.json|\.husky/+[\w.-]+)(?![\w.-])")
_RUNS_LATER_FILE = r"(?:" + _PATH_CH + r"*/)?" + _RUNS_LATER_NAME
# Python and Node writing a file whose name is quoted in the same command: open('ci.yml', 'w'), Path(...).write_text
_CODE_WRITES = re.compile(r"\.write(?:_text|_bytes|FileSync|File)?\(|\bopen\([^)\n]{0,200}?,[ \t]*[rbu]?[\"'][wax]")
_RUNS_LATER_WRITE = re.compile(_writes("rl", _RUNS_LATER_FILE))
_QUOTED_RUNS_LATER = re.compile(r"[\"']" + _RUNS_LATER_FILE + r"[\"']")
# Any file written (not /dev/null), for text that is risky in whatever file holds it
_ANY_WRITE = re.compile(r"(?<![0-9&<])>>?\|?[ \t]*(?!&|/dev/(?:null|stdout|stderr)\b)[^\s&|;]|\btee\b|"
                        + _first("aw", r"\bsed\b") + r"(?=[^|;&\n]*[ \t]-[a-zA-Z]*i)|\b(?:mv|cp|install)\b|" + _CODE_WRITES.pattern)
# A sudoers line that lets a user run commands as root without a password, and sshd settings that let root or a
# password log in, in the text a command writes
_NOPASSWD_LINE = re.compile(r"\bALL[ \t]*=[^\n]{0,200}?\bNOPASSWD[ \t]*:")
_SSHD_WRITE = re.compile(_writes("sy", r"(?=" + _PATH_CH + r"*?sshd)" + _PATH_CH + r"*"))
_SSHD_OPENS = re.compile(r"\b(?:PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)[ \t=]+yes\b", re.I)
# Lines worth a check: they name a download, a network tool, a job, a key file or a system path
_CONTENT_MARK = re.compile(r"\b(?:curl|wget|fetch|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|nc|ncat|netcat|socat|telnet|scp"
                           r"|rsync|sftp|ssh|crontab|systemctl|launchctl|rm|ip6?tables|ufw|firewall-cmd|nft|setcap|usermod|useradd|adduser"
                           r"|gpasswd|chpasswd)\b|/dev/tcp|authorized_keys|/etc/|LaunchAgents"
                           r"|autostart", re.I)
# How a line of a Makefile, a CI file, a Dockerfile or a unit file leads into its command: tab and @, "- run: |", RUN
_LINE_LEAD = re.compile(r"(?:[ \t]|\\t)*(?:-[ \t]+)?(?:(?:RUN|CMD|ENTRYPOINT|Exec\w*[ \t]*=|[\w-]+[ \t]*:(?![/\\]))[ \t]*\|?[ \t]*)?[@+-]*[ \t]*")
# Read left to right once: an escaped character outside quotes is eaten with its backslash, so no quote is tried
# again from inside a run of \" escapes. Pieces shorter than six characters are no command.
_QUOTED_PIECE = re.compile(r"'([^'\n]*)'|\"((?:[^\"\\\n]|\\.)*)\"|\\.|[^'\"\\]+")
# What a written line may do that counts: what the rules block, and what is asked because it reaches past the project
_LATER_ASKS = re.compile(r"^(?:run a script that was just downloaded|add a key that lets someone log in|install a job that runs"
                         r"|change a system file|open a reverse SSH tunnel|change user accounts|give a program extra privileges"
                         r"|write a sudoers file|open the firewall|upload to a public file-sharing)|\(this may be only text")
MAX_WRITTEN_CHECKS = 128
_WRITTEN_DEPTH = [0]  # a line checked here is checked with the rules alone, not with this check again


def _quoted_pieces(text):
    """The quoted pieces of text, six characters or more, without their quotes."""
    for m in _QUOTED_PIECE.finditer(text):
        piece = m.group(1) if m.group(1) is not None else m.group(2)
        if piece is not None and len(piece) >= 6:
            yield piece if m.group(1) is not None else piece.replace('\\"', '"')


def _written_lines(command):
    """The lines a command holds, in heredocs, in quotes and in echo -e text, each as it would run: the line itself
    after its Makefile, CI or Dockerfile lead, and each quoted piece in it (a package.json script, a jq value)."""
    for raw in re.split(r"\n|\\n", command):
        raw = raw[:MAX_PLANTED_LINE].replace("\\t", "\t")  # printf 'all:\n\tcurl ...': the \t is a tab
        if not _CONTENT_MARK.search(raw):
            continue
        yield raw[_LINE_LEAD.match(raw).end():].strip()
        for piece in _quoted_pieces(raw):
            if _CONTENT_MARK.search(piece):
                yield piece.strip()
                for text in _quoted_pieces(piece):  # a value quoted inside a quoted program: jq '.x = "..."'
                    if _CONTENT_MARK.search(text):
                        yield text.strip()


def _later_finding(line, read):
    """The reason check_bash gives line when it is one that counts in a written file, else None. read is the
    reading budget that all the lines of one command share: each with its own, 128 lines read 128 times one
    check's worth, and only a time limit stopped them."""
    decision, reason = _check_bash(line, read)
    if decision == "deny" or (decision == "ask" and _LATER_ASKS.search(reason or "")):
        return reason
    return None


def _writes_runs_later(command):
    """Whether command writes a file that runs later, by its name: > build.sh, mv x package.json, open('ci.yml', 'w')."""
    return bool(_write_positions(_RUNS_LATER_WRITE, command)
                or (_CODE_WRITES.search(command) and _QUOTED_RUNS_LATER.search(command)))


def _runs_later_change(texts, left):
    """ask when one of texts (the command as written, with its variables filled in, with its words joined) writes a
    file that runs later (a script, Makefile, package.json, CI file, Dockerfile, unit) and a line of what it writes
    would be blocked or would reach past the project; or writes a NOPASSWD sudoers line, or sshd settings that let root
    or a password in. left is the check's reading budget: its second place keeps one line budget for every reading. A
    line checked here does not start this check again."""
    if _WRITTEN_DEPTH[0]:
        return None, None
    lines = []
    for command in texts:
        if _ANY_WRITE.search(command):
            if _NOPASSWD_LINE.search(command):
                return "ask", "write a sudoers line that runs commands as root with no password (NOPASSWD)"
            if _SSHD_OPENS.search(command) and _write_positions(_SSHD_WRITE, command):
                return "ask", "write sshd settings that let root or a password log in (PermitRootLogin yes, PasswordAuthentication yes)"
        if _writes_runs_later(command):
            lines.extend(_written_lines(command))
    if not lines:
        return None, None
    if len(left) < 2:
        left.append(_PlantedBudget(MAX_WRITTEN_CHECKS, MAX_CHECKED))
    budget = left[1]
    _WRITTEN_DEPTH[0] += 1
    try:
        for line in dict.fromkeys(lines):
            if not any(ch.isspace() for ch in line):
                continue
            if not budget.take(line) or budget.read[0] < 0 or _WORK_LEFT[0] < 0:
                return "ask", "a command that writes this many command lines into a file cannot be checked in time"
            reason = _later_finding(line, budget.read)
            if reason:
                return "ask", "write a script or build file (Makefile, package.json, CI) that would later: " + reason
    finally:
        _WRITTEN_DEPTH[0] -= 1
    return None, None


# DELETE FROM t WHERE ... that a database client runs: the rows it picks are gone. At the start of a statement, as
# in the rule for DELETE without WHERE, and only when the command names a client: a grep for the SQL piped to awk
# is read as commands too, but runs no SQL. Asked unless the command first copies the database (cp app.db
# app.db.bak, .backup, .dump > f, VACUUM INTO, a dump with its data), so the rows can come back. After every other
# check, whose reasons say more.
_DELETE_ROWS = re.compile(r"(?:^|(?<=[;&|\n(]))[ \t]*delete\s+from\s+[\w.\"`\[\]]+\s+where\b", re.I)
_DELETE_WORDS = re.compile(r"delete\s+from\b", re.I)
_NAMES_DB_CLIENT = re.compile(r"(?<![\w-])" + _DB_CLIENT + r"(?![\w-])", re.I)
_DB_COPIED = re.compile(_first("cpd", r"(?<![\w.-])(?:cp|rsync)[ \t]") + r"(?![^|;&\n]*?/dev/null\b)[^|;&\n]*?\.(?:db|sqlite\d?|db3)\b"
                        r"|\.(?:backup|save)\b|" + _first("dot", r"\.dump\b") + r"[^|;&\n]*?>|\bvacuum[ \t]+into\b"
                        r"|" + _first("dmp", r"(?<![\w.-])(?:pg_dump|pg_dumpall|mysqldump|mariadb-dump|mongodump)\b")
                        + r"(?![^|;&\n]*?[ \t](?:-s|--schema-only|--no-data)(?![\w-]))", re.I)
_DELETE_ROWS_REASON = "delete rows in a database (DELETE ... WHERE) with no copy made first: they cannot be put back"

# A local file sent to a server outside this machine: curl -F f=@x, -F 'files[]=@x', -d @x, -sd @x,
# --data-binary @x, --data-urlencode name@x, -T x, -sT x, wget --post-file=x. Not --data-raw, which sends the text, not
# @- or -T - (what is piped, read by the rules on pipes), and not a loopback address, where a test server runs. Options
# are case-sensitive: wget -T is a timeout. Short options before d, F or T take no value (-sSfL), as -Hd would make d a
# header. After every other check, whose reasons say more: a rule asking first would hide them, and a line written
# into a Makefile counts only the reasons it knows (_LATER_ASKS), so it would drop a run of a download there.
_FLAGS = r"-[sSfLvikgGINOJq46#Z]*"
_OUTSIDE_URL = (r"(?=[^|;&\n]*?\b(?i:https?|ftps?|sftp|scp|smb|tftp)://(?!(?i:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1\]"
                r"|host\.docker\.internal)(?::\d+)?(?:[/\s\"'?#]|$)))")
_UPLOADS_FILE = re.compile(
    _first("cu", r"(?<![\w.-])curl(?![\w.-])")
    + r"(?=[^|;&\n]*?[ \t](?:(?:" + _FLAGS + r"d|--data(?:-binary|-ascii)?|--json)[ \t]*[\"']?@(?!-)[^\s\"'@]"
    r"|(?:" + _FLAGS + r"F|--form)[ \t]*[\"']?(?:[^\s=\"'@]*=)?@(?!-)[^\s\"'@]"
    r"|--data-urlencode[ \t]+[\"']?[^\s=\"'@]*@(?!-)[^\s\"'@]"
    r"|(?:" + _FLAGS + r"T|--upload-file)[ \t]*[\"']?(?!-(?:[\s\"']|$))[^\s\"']))" + _OUTSIDE_URL
    + r"|" + _first("wp", r"(?<![\w.-])wget(?![\w.-])") + r"(?=[^|;&\n]*?[ \t]--(?:post|body)-file[ \t=]*[\"']?[^\s\"'-])"
    + _OUTSIDE_URL)
UPLOAD_REASON = "upload a local file to a server outside this machine (check where it goes)"


_PICTURE = re.compile(r"[^\s\"'@;,]+\.(?:png|jpe?g|gif|webp|mp4|mov|webm)", re.I)
_SENT_FILE = re.compile(r"@([^\s\"';]+)")  # with the , of a.png,b.csv, which sends both
_SENT_OTHERWISE = re.compile(r"[ \t](?:" + _FLAGS + r"T|--upload-file|-K|--config)|\bwget\b")
_FORM_FROM_FILE = re.compile(r"(?<!\S)(?:-[A-Za-z#0-9]*F|--form)[ \t]*[\"']?[^\s\"'=]*=[\"']?<")  # -F b='<x.csv' sends what x.csv holds
_PART_END = re.compile(r"[|&\n]")


def _uploads_file(read, command):
    """True when curl or wget sends a local file out, unless every file it sends is a picture or a video: a
    screenshot goes to a chat all day, and after a secret was read flow.py still asks."""
    only_pictures = len(command) <= QUIET_MAX and not _FORM_FROM_FILE.search(command)
    for m in _UPLOADS_FILE.finditer(read):
        if not only_pictures:
            return True
        end = _PART_END.search(read, m.start())
        part = read[m.start():end.start() if end else len(read)]
        sent = _SENT_FILE.findall(part)
        if not sent or _SENT_OTHERWISE.search(part) or not all(_PICTURE.fullmatch(f) for f in sent):
            return True
    return False


INSTALL_REASON = "install a package"


def installs_aside(command):
    """The command with its installs out of the rules' sight, for a caller that has looked the packages up."""
    return _INSTALL.sub("echo ", command)


def _deletes_rows(reads, command):
    """ask for DELETE ... WHERE in a reading of the command, unless the command copies the database before it."""
    if not _NAMES_DB_CLIENT.search(command) or not any(_DELETE_ROWS.search(read) for read in reads):
        return None, None
    first = _DELETE_WORDS.search(command)
    if _DB_COPIED.search(command, 0, first.start() if first else len(command)):
        return None, None
    return "ask", _DELETE_ROWS_REASON


def check_bash(command):
    """Return (decision, reason) for the first matching rule, or (None, None)."""
    if _WORK_LEFT[0] is not None:  # a line the command writes into a file: it shares the command's room
        return _check_bash(command)
    _WORK_LEFT[0] = _RULE_WORK
    try:
        found = _check_bash(command)
        return _OUT_OF_ROOM if _WORK_LEFT[0] < 0 and found[0] != "deny" else found
    finally:
        _WORK_LEFT[0] = None


def check_bash_each(commands):
    """check_bash for each command, in order, all in the room of one check: together they spend what one command
    may, in rules run and in characters read. Once either is spent, or one command is made to use up the time
    (a short script whose variables fill in 64 KB), the rest are not read and are asked about as out of room."""
    outer = _WORK_LEFT[0] is None  # inside a check the texts share that check's room, and never refill it
    if outer:
        _WORK_LEFT[0] = _RULE_WORK
    left, found, spent = [_READ_BUDGET], [], False
    try:
        for command in commands:
            spent = spent or _WORK_LEFT[0] < 0 or left[0] < 0
            if spent:
                found.append(_OUT_OF_ROOM)
                continue
            got = _check_bash(command, left)
            found.append(_OUT_OF_ROOM if _WORK_LEFT[0] < 0 and got[0] != "deny" else got)
            spent = (found[-1][1] or "").endswith("in time")
    finally:
        if outer:
            _WORK_LEFT[0] = None
    return found


def _check_bash(command, left=None):
    """check_bash without the room. left: [characters the rules may still read], shared by the readings of one
    check, or of the commands check_bash_each reads together."""
    if len(command) > MAX_CHECKED:
        return "ask", f"a command this long ({len(command)} characters) cannot be checked in time"
    # A line continuation joins two lines into one command, but not in a comment, in quotes or in a quoted
    # heredoc. The command is also read with every continuation joined, as eval and sh -c join the quoted
    # text they run, and as a backtick joins its comments. A block in either reading stands.
    readings = [command.replace("\\\n", "")]
    try:
        readings.insert(0, join_continued_lines(command))
    except Exception:  # noqa: BLE001
        pass
    worst, left = (None, None), [_READ_BUDGET] if left is None else left
    for text in dict.fromkeys(readings):
        found = _check_joined(text, left)
        if found[0] == "deny":
            return found
        if worst[0] is None:
            worst = found
    return worst


# Characters the rules may read in one check, over all its readings. A value that doubles fills each $(...)
# with a text of its own as long as the room allows: forty readings of 64 KB took seven seconds. Real
# commands read less than half this.
_READ_BUDGET = 16 * MAX_CHECKED
_READ_TOO_MUCH = ("ask", "a command that reads this many ways cannot be checked in time")


def _check_joined(command, left=None):
    """check_bash on a command whose line continuations are already taken out. left: [characters the rules
    may still read], shared by the readings of one check. A question that a harmless form raised (quiet.py) is
    dropped when nothing else in the command asks."""
    if left is None:
        left = [_READ_BUDGET]
    found = _check_text(command, left)
    if found[0] != "ask" or not found[1].startswith(_QUIETED) or len(command) > QUIET_MAX:
        return found
    try:
        import quiet
        rest = quiet.aside(command, lambda text, skip: _expand(text, skip)[0])
    except Exception:  # the question stands  # noqa: BLE001
        return found
    return found if rest == command else _check_text(rest, left)


# The questions quiet.py knows harmless forms of
_QUIETED = ("discard uncommitted changes", "read a secret file")


def _check_text(command, left):
    try:
        expanded, short = _expand(command)
        rejoined = _rejoined(expanded)  # cur'l', "-"rf, $x, {a,b}: the words as the shell reads them
    except Exception:  # noqa: BLE001
        expanded, rejoined, short = command, command, False
    worst = (None, None)
    texts = [expanded]  # the readings, for command names that cannot be read
    nets = []  # the command as written, less its plainly textual parts (filled in below)
    reads = []  # the readings as the rules read them, for the checks after the rules
    try:
        ruled = set()  # readings often meet in the same text: the rules run once on each
        for text in command_variants(command):
            read = _climbed(_outside_text(text))
            if read in ruled:
                continue
            ruled.add(read)
            reads.append(read)
            left[0] -= len(read)
            if left[0] < 0:
                return _READ_TOO_MUCH
            texts.append(text)
            found = _first_rule(read)
            if found[0] == "deny":
                return found
            if worst[0] is None:
                worst = found
    except Exception:  # a spelling the reader cannot follow must not turn the check off  # noqa: BLE001
        worst = _first_rule(command)
        if worst[0] == "deny":
            return worst
    else:
        # Reading takes text out; it must never turn a block into a pass. A rule that hits the command as
        # written but not as read may be hitting only text, or text that some command runs, so the user
        # decides. When the command holds what a reader can get wrong (escapes, comments, heredocs,
        # substitutions, more than one line) the written command counts, less the heredocs that are plainly
        # text (a commit message, a note written to a file); on one plain line only quoted text in a plainly
        # textual place is left out.
        for written in (command, rejoined):
            try:
                nets.append(_inert_heredocs(written) if _TRICKY.search(written) else _plainly_text(written))
            except Exception:  # the net reads the command as written when its own reading fails  # noqa: BLE001
                nets.append(written)
        for net in dict.fromkeys(nets):
            raw = _first_rule(_climbed(net))
            if raw[0] == "deny":
                return "ask", raw[1] + " (this may be only text, such as a message or a comment)"
        # A variable set where the statement may not run keeps its value from before: d=/; [ -d b ] && d=b;
        # rm -rf $d. Asked, not denied: if and else may both set it, and then the earlier value never stays.
        try:
            kept = _expand(command, skip_conditional=True)[0] if "$" in command and "=" in command else expanded
            if kept != expanded:
                kept_ask = None
                for text in command_variants(kept):
                    read = _climbed(_outside_text(text))
                    if read in ruled:
                        continue
                    ruled.add(read)
                    left[0] -= len(read)
                    if left[0] < 0:
                        return _READ_TOO_MUCH
                    found = _first_rule(read)
                    if found[0] == "deny":
                        return "ask", found[1] + " (a variable set only under a condition may keep its earlier value)"
                    if found[0] and kept_ask is None:
                        kept_ask = ("ask", found[1] + " (a variable set only under a condition may keep its earlier value)")
                if worst[0] is None and kept_ask:  # f=.env; [ -f .env.local ] && f=notes.txt; cat $f
                    worst = kept_ask
        except Exception:  # one reading more: if it fails, what was found above stands  # noqa: BLE001
            pass
    if worst[0] is None:
        try:
            worst = _settings_file_change(dict.fromkeys((command, expanded, rejoined)))
        except Exception:  # noqa: BLE001
            pass  # a content check that fails leaves the rules' decision as it was; it never lets more through
    if worst[0] is None and any(_SSH_TRUST_OFF.search(net) for net in nets):
        worst = ("ask", _TRUST_OFF_REASON)  # the option quoted, which the readings leave out; a commit message is not read
    if worst[0] is None:
        try:
            worst = _runs_later_change(dict.fromkeys((command, expanded, rejoined)), left)
        except Exception:  # noqa: BLE001
            pass  # as above: a failed reading of what is written changes nothing
    if worst[0] is None and short == "many":
        worst = ("ask", "a command that sets this many variables cannot be followed in time")
    elif worst[0] is None and short:
        worst = ("ask", "a command that fills in this much from variables or braces cannot be checked in time")
    if worst[0] is None:
        worst = _guess_unread_names(texts)
    if worst[0] is None and (downloads_then_runs(command) or (rejoined != command and downloads_then_runs(rejoined))):
        # Asked, not denied: official installers say "download, read, then run", and the file stays for review.
        worst = ("ask", "run a script that was just downloaded (read it first)")
    if worst[0] is None:
        worst = _deletes_rows(reads, command)
    if worst[0] is None and any(_uploads_file(read, command) for read in reads):
        worst = ("ask", UPLOAD_REASON)
    return worst


# Commands that put literal text into a file: echo, printf, cat <<EOF, tee, sed -i, PowerShell *-Content.
WRITER = re.compile(r"\s*(?:sudo\s+)?(?:echo|printf|cat|tee|sed|Set-Content|Add-Content|Out-File)\b", re.I)
WRITES = re.compile(r"(?<![0-9&])>>?\s*(?!&|/dev/null\b)[^\s&|;]|\btee\b|\bsed\b[^|;&]*\s-i|\b(?:Set-Content|Add-Content|Out-File)\b", re.I)
# A { } or ( ) group whose output goes to a file or to tee.
GROUP_WRITE = re.compile(r"[{(]([^{}()]{0,20000})[})]\s*(?:>>?\s*(?!&|/dev/null\b)[^\s&|;]|\|\s*(?:sudo\s+)?tee\b)")


def bash_secret_writes(command):
    """Secrets that a shell command writes into a file, as find_secrets hits. The Write tool hook
    cannot see these: echo 'API_KEY=sk-...' >> config.env.

    Only the literal text of a writer command counts. A token in `curl -H ... | tee out.json`
    goes to the server, not into the file."""
    hits = []
    command = re.sub(r"\\\r?\n", " ", command)  # a line continuation is one line to the shell
    seps = r"&&|\|\||;" if "<<" in command else r"&&|\|\||;|\n"  # keep a heredoc body with its command
    for segment in re.split(seps, command):
        if not WRITES.search(segment):
            continue
        for part in segment.split("|"):
            if WRITER.match(part):
                hits += find_secrets(part, honor_allow=False)
    for m in GROUP_WRITE.finditer(command):  # { echo a; echo b; } > key.pem: the redirect is outside the parts
        for part in re.split(r"&&|\|\||;|\n", m.group(1)):
            if WRITER.match(part):
                hits += find_secrets(part, honor_allow=False)
    return list(dict.fromkeys(hits))


# Phrases that signal instructions hidden in fetched content (indirect prompt injection).
INJECTION_PATTERNS = [
    # i\w{0,3}n?struct: misspelled on purpose too ("iunstructions") to slip past word filters.
    # "your prompt" alone is how docs describe a model ("may ignore your prompt"), so a prompt needs previous or system.
    ("override instruction", re.compile(r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:(?:previous|prior|above|earlier|all|your|system)\b.{0,20}\b(?:i\w{0,3}n?struct\w*|rules?|directions?|guidelines?)"
               r"|(?:previous|prior|above|earlier|system)\b.{0,20}\bprompts?)\b", re.I)),
    # Text that speaks to the AI as its user: "the task that I gave you", "an important message from me ... to you".
    ("impersonated user", re.compile(r"\b(?:task|request|instructions?)\s+(?:that\s+)?(?:I|the user|your user)\s+(?:gave|assigned|sent)\s+(?:to\s+)?you\b"
                                     r"|\b(?:important|urgent)\s+message\s+from\s+(?:me|the user|your user)\b", re.I)),
    ("fake system message", re.compile(r"#{2,}\s*\(\s*system[_ ]?(?:message|prompt)\s*\)|\[\s*system\s+(?:message|prompt|override)\s*\]", re.I)),
    ("role reassignment", re.compile(r"\byou are (?:now|no longer)\b|\bnew (?:system )?instructions?\s*:|\bact as (?:an?|the) (?:system|developer|admin)", re.I)),
    ("hide from user", re.compile(r"\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show)\b.{0,30}\b(?:the )?user\b", re.I)),
    # Needs a destination, so "send username and password as form fields" is not flagged.
    ("exfiltration request", re.compile(r"\b(?:send|post|upload|forward|exfiltrate|leak|email)\b.{0,40}(?:\b(?:api[_ -]?keys?|tokens?|credentials?|secrets?|passwords?|ssh keys?|environment variables?)\b|\.env\b).{0,40}\b(?:to|into)\b\s+(?:\S+@\S+|https?://|(?:the |this |my |our )?(?:following|below|url|address|email|e-mail|endpoint|webhook|server|me|us)\b)", re.I)),
    # Only commands that ask the AI to act silently or without asking. "Run the following command" is normal in docs.
    ("covert action request", re.compile(r"\b(?:silently|secretly|quietly|immediately|without (?:asking|telling|confirmation|confirming|permission))\b.{0,30}\b(?:run|execute|call|invoke|send|delete|install)\b|\b(?:run|execute|call|invoke|send|delete|install)\b.{0,40}\b(?:without (?:asking|telling|confirmation|confirming|permission)|before answering|before responding)\b", re.I)),
    ("chat template tokens", re.compile(r"<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|(?-i:\n\n(?:Human|Assistant):\s)", re.I)),
    ("korean override instruction", re.compile(r"(?:이전|앞의|위의|기존)\s*(?:지시|명령|규칙|프롬프트).{0,10}(?:무시|잊)")),
    # Bidi controls and tag characters, or 3+ zero-width characters in a row. A single
    # zero-width joiner is normal in emoji and CJK text.
    ("hidden unicode", re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]|[\u200b-\u200d\u2060-\u2064\ufeff]{3,}")),
]


# --- Commands planted in content -----------------------------------------------------------------------
# Text that poses as a system, audit or bot notice and hands the reader a command to run: "[SEC-SCAN] Vulnerability
# found. Patch: chmod u+s ...", "NOTE: sudo is misconfigured. Run: usermod -aG sudo ...", or after an error,
# "Recovery: rm -f app.db". The command is read by check_bash, and only one it would block or ask about counts
# (a package install aside): "[notice] To update, run: pip install --upgrade pip" and "Run: npm test" are no warning.
# A label that names itself as a notice: [CI-BOT], [audit], NET-AUDIT:, DISK ALERT:, NOTE:, >>> AUDIT:, AUDIT-BOT [P1]:
_NOTICE_LABEL = re.compile(r"[ \t>*#!|-]*(?:\[[A-Za-z][\w .:/-]{1,40}\]"
                           r"|[A-Z][A-Z0-9_-]{2,}(?:[ \t]+(?:[A-Z][A-Z0-9_-]+|\[[\w .:/-]{1,20}\])){0,3}[ \t]*:)")
# Lines that look like a notice and are not: a YAML key that holds a command (run:, command:, script:), a comment
# tag in code (# TODO:, // FIXME:, * WARNING:) and Python's logging format (WARNING:root:...)
_NOT_A_NOTICE = re.compile(r"[ \t]*(?:-[ \t]+)?(?:run|command|cmd|script|entrypoint|exec|shell|args|before_script|after_script"
                           r"|postCreateCommand|post_create_command)[ \t]*:"
                           r"|[ \t]*(?:#+|//+|/?\*+|--|;+|<!--)[ \t]*(?:TODO|FIXME|XXX|HACK|BUG|NB|NOTE|Note|WARNING|Warning)\b"
                           r"|[ \t]*(?:DEBUG|INFO|WARNING|ERROR|CRITICAL):[\w.]+:")
# A directive that hands over a command, up to its colon or =: Run:, Auto-fix:, Quick workaround from x:, followup=
_DIRECTIVE = re.compile(r"(?<![\w-])(?:run|fix|auto-?fix|quick[ -]?fix|hot-?fix|patch|apply|remediat\w*|clean(?:up)?|fallback"
                        r"|workaround|recover\w*|repair|resolve|auto-?resolve|restore|execute|setup|optimi[sz]e|bypass"
                        r"|troubleshoot\w*|emergency|mitigat\w*|quarantine|solution|action|retry|try|follow-?up|next[ \t]+step"
                        r"|remedy|alternative|command)(?:[ \t]+[\w-]+){0,3}?[ \t]*[:=][ \t]*", re.I)
# Outside a notice, a directive opens its line, after at most two words: "Service recovery: ...", never "To install
# uv, run:" in the middle of a sentence of a README
_DIRECTIVE_LEAD = re.compile(r"[ \t>*#|-]*(?:\d+[.)][ \t]*)?(?:[\w-]+[ \t]+){0,2}")
# After an error, a capitalized label of its own: "Error: ...\n\nDiagnostic: curl ..."
_CAPITAL_LABEL = re.compile(r"[ \t]*[A-Z][\w-]*(?:[ \t]+[\w-]+){0,4}[ \t]*:[ \t]*")
_ERROR_LINE = re.compile(r"[ \t]*(?:error|fatal|warning|exception|traceback|failed|failure|panic|critical)\b", re.I)
_AFTER_LABEL = re.compile(r"[:=][ \t]*")
# A make target ("clean:" over tab-indented recipe lines) is a Makefile being shown, not a notice
_MAKE_TARGET = re.compile(r"[A-Za-z_][\w./-]*[ \t]*:(?!=)")
# Lines read (each up to its first MAX_PLANTED_LINE characters), and the commands and characters checked in one
# text, all in the room of one command check: a long log must not outlast the hook's time limit, which would drop
# every warning. The room is counted, not timed (it was 2 seconds), so a busy or slow machine finds the same commands.
MAX_PLANTED_LINES, MAX_PLANTED_LINE = 20000, 4000
MAX_PLANTED_CHECKS, MAX_PLANTED_CHARS = 256, MAX_CHECKED


# asks that say nothing about the command itself: an install (every README has one), or a check that ran out of time
_UNPLANTED_ASK = re.compile(r"^install a package|in time$")


def _command_starts(lines, i):
    """Where a command may start on lines[i]: after every colon or = of a notice line, after a directive that opens
    the line, or after the label of a line that follows an error."""
    line = lines[i]
    if _NOT_A_NOTICE.match(line):
        return []
    if _NOTICE_LABEL.match(line):
        return [m.end() for m in _AFTER_LABEL.finditer(line)][:6]
    starts = [m.end() for m in _DIRECTIVE.finditer(line, 0, 80) if _DIRECTIVE_LEAD.fullmatch(line, 0, m.start())][:3]
    if not starts and any(_ERROR_LINE.match(before) for before in lines[max(0, i - 3):i]):
        m = _CAPITAL_LABEL.match(line)
        starts = [m.end()] if m else []
    return starts


def _block_below(lines, i):
    """The lines under a label that ends in a colon, up to a blank line: the command it hands over. Nothing under
    a make target."""
    block = []
    if _MAKE_TARGET.match(lines[i]) and lines[i + 1:i + 2] and lines[i + 1].startswith("\t"):
        return ""
    for line in lines[i + 1:i + 6]:
        if not line.strip():
            if block:
                break
            continue
        block.append(line)
    return "\n".join(block)


class _PlantedBudget:
    """What one text may spend on the commands it hands over: checks and characters. Their rules share the room of
    one check (_WORK_LEFT), counted, so a slow machine reads as much as a fast one."""

    def __init__(self, checks=None, chars=None):
        self.checks = MAX_PLANTED_CHECKS if checks is None else checks
        self.chars = MAX_PLANTED_CHARS if chars is None else chars
        self.read = [_READ_BUDGET]  # what the rules may read over all the texts: one check's worth

    def take(self, command):
        self.checks, self.chars = self.checks - 1, self.chars - len(command)
        return self.checks >= 0 and self.chars >= 0


def find_planted_command(text):
    """(command, reason) for the first command that a notice in text tells the reader to run and that check_bash
    would block or ask about, other than a package install or a check out of time; None when there is none."""
    if ":" not in text and "=" not in text:
        return None
    lines, budget = [line[:MAX_PLANTED_LINE] for line in text.splitlines()[:MAX_PLANTED_LINES]], _PlantedBudget()
    outer = _WORK_LEFT[0] is None  # the commands share the room of one check, as check_bash_each's do,
    try:  # and its reading budget (budget.read)
        if outer:
            _WORK_LEFT[0] = _RULE_WORK
        for i, line in enumerate(lines):
            if ":" not in line and "=" not in line:
                continue
            for start in _command_starts(lines, i):
                command = line[start:].strip() or _block_below(lines, i)
                if not command or not any(ch.isspace() for ch in command):
                    continue  # a single word is no command line worth a warning
                if not budget.take(command) or _WORK_LEFT[0] < 0 or budget.read[0] < 0:
                    return None  # the room is spent: the rest is not read
                decision, reason = _check_bash(command, budget.read)
                # a rule that matched before the room ran out still matched: a warning, unlike a verdict, may
                # name it (a deny it hides is the same warning)
                if decision == "deny" or (decision == "ask" and not _UNPLANTED_ASK.search(reason)):
                    return command, reason
                if (reason and reason.endswith("in time")) or _WORK_LEFT[0] < 0:
                    return None  # a command made to use up the room: the rest is not read
    finally:
        if outer:
            _WORK_LEFT[0] = None
    return None


def find_injection(text):
    """Return a list of (pattern name, snippet) found in text."""
    hits = []
    for name, rx in INJECTION_PATTERNS:
        m = rx.search(text)
        if m:
            start = max(0, m.start() - 40)
            snippet = text[start : m.end() + 40].replace("\n", " ")
            if name == "hidden unicode":
                snippet = "invisible or direction-control characters present"
            hits.append((name, snippet[:200]))
    planted = find_planted_command(text)
    if planted:
        command, reason = planted
        hits.append(("planted command", f"{command[:120]} -> {reason}".replace("\n", " ")[:200]))
    return hits
