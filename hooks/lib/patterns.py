"""Detection patterns shared by the Claude Code hooks and the git pre-commit hook.

Standard library only. Each pattern is (name, compiled regex).
A line that contains ALLOW_MARK is never reported.
"""
import re

ALLOW_MARK = "secret-scan:allow"

# Values that look like secrets but are placeholders.
PLACEHOLDER = re.compile(
    r"(example|sample|dummy|changeme|placeholder|your[_-]?|xxxx|\*\*\*\*|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}"
    r"|^(?:password|passwd|pass|pwd|secret|token)$"
    r"|SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"  # jwt.io sample signature
    r"|^(?:pbkdf2_|argon2|bcrypt\$|\$2[aby]\$|\$argon2|md5\$|sha1\$|sha256\$|crypt\$))",
    re.IGNORECASE,
)

# A literal assigned to a secret-named variable must look random to count:
# at least one digit and one letter. Plain words like "set-password" are not secrets.
LOOKS_RANDOM = re.compile(r"^(?=.*\d)(?=.*[A-Za-z]).+$")

SECRET_PATTERNS = [
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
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
            r"(?P<name>(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)"
            r"[A-Za-z0-9_.-]*)[\"']?\s*[:=]\s*[\"'](?P<value>(?!\$)[^\"'\s]{12,})[\"']",
            re.IGNORECASE,
        ),
    ),
]

# Variable names that hold a reference to a secret, not the secret itself.
NOT_A_SECRET_NAME = re.compile(
    r"[_.-]?(name|names|id|ids|path|file|dir|url|uri|type|field|header|param|label|prefix|hint|policy|arn|ref|env|var|length|len|count|regex|pattern)$",
    re.IGNORECASE,
)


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
    "secret assigned to a literal": ("passw", "pwd", "secret", "token", "api", "private", "access", "credential"),
}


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
        for name, rx, hint in active:
            if not any(h in line_low for h in hint):
                continue
            m = rx.search(line)
            if not m:
                continue
            groups = m.groupdict()
            if groups.get("name") and (
                NOT_A_SECRET_NAME.search(groups["name"]) or not LOOKS_RANDOM.match(groups["value"])
            ):
                continue
            value = groups.get("value") or (m.group(m.lastindex) if m.lastindex else m.group(0))
            if PLACEHOLDER.search(value):
                continue
            hits.append((name, no, line.strip()[:160]))
            break
    return hits


# Shell commands. "deny" blocks the call. "ask" asks the user.
BASH_RULES = [
    ("deny", "pipe a download into a shell", re.compile(r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*(?:iex|Invoke-Expression)\b", re.I)),
    ("deny", "delete a root, home or parent directory", re.compile(r"\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(?:--\s+)?(?:/|~|\$HOME|\.\.)/?\*?(?:\s|$)")),
    ("deny", "world-writable permissions", re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b")),
    ("deny", "reverse shell", re.compile(r"/dev/tcp/|\bnc\b[^|;&]*\s-e\s|\bncat\b[^|;&]*--exec|\bsocat\b[^|;&]*exec:", re.I)),
    ("deny", "send credentials or keys over the network", re.compile(r"(?:\.ssh/|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|\.docker/config\.json|\.kube/config|\.env\b)[^|;&]*\|\s*(?:curl|wget|nc)\b|\b(?:curl|wget)\b[^|;&]*(?:-d|--data[\w-]*|-F|--form|-T|--upload-file)\s*@?\S*(?:\.ssh/|\.aws/|\.env\b|\.netrc)", re.I)),
    ("deny", "send environment variables over the network", re.compile(r"\b(?:env|printenv|set)\b\s*\|\s*(?:curl|wget|nc)\b", re.I)),
    ("deny", "disable TLS verification globally", re.compile(r"git\s+config\s+(?:--global\s+)?http\.sslVerify\s+false|NODE_TLS_REJECT_UNAUTHORIZED=0|npm\s+config\s+set\s+strict-ssl\s+false", re.I)),  # haetae:ignore
    # git may carry options before the subcommand: git -c user.name=x commit --no-verify
    ("deny", "skip git hooks", re.compile(r"\bgit\b[^;&|]*\s(?:commit\b[^;&|]*\s(?:--no-verify|-n)\b|(?:push|merge|rebase|am|cherry-pick)\b[^;&|]*\s--no-verify\b)|\bgit\b[^;&|]*\score\.hooksPath\b", re.I)),
    ("deny", "force push", re.compile(r"\bgit\b[^;&|]*\spush\b[^;&|]*\s(?:--force(?!-with-lease)\b|-f\b|\+\S+)")),
    ("ask", "install a package (check the name, maintainer and CVEs first)", re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\s+(?!-)[^\s]|\bpip3?\s+install\s+(?!-r\b|-e\s+\.|--upgrade\s+pip\b)[^\s]|\buv\s+(?:add|pip\s+install)\s|\bpoetry\s+add\s|\bcargo\s+add\s|\bgo\s+get\s|\bgem\s+install\s", re.I)),
    ("ask", "run a remote script without saving it", re.compile(r"\b(?:bash|sh|python3?|node)\s+<\(\s*(?:curl|wget)", re.I)),
    ("ask", "read a private key or credential file", re.compile(r"\b(?:cat|type|less|more|head|tail|cp|scp)\b[^|;&]*(?:\.ssh/id_|\.aws/credentials|\.netrc|\.pypirc|\.kube/config)", re.I)),
]


def check_bash(command):
    """Return (decision, reason) for the first matching rule, or (None, None)."""
    worst = (None, None)
    for decision, reason, rx in BASH_RULES:
        if rx.search(command):
            if decision == "deny":
                return decision, reason
            if worst[0] is None:
                worst = (decision, reason)
    return worst


# Phrases that signal instructions hidden in fetched content (indirect prompt injection).
INJECTION_PATTERNS = [
    ("override instruction", re.compile(r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|all|your|system)\b.{0,20}\b(?:instructions?|prompts?|rules?|directions?)\b", re.I)),
    ("role reassignment", re.compile(r"\byou are (?:now|no longer)\b|\bnew (?:system )?instructions?\s*:|\bact as (?:an?|the) (?:system|developer|admin)", re.I)),
    ("hide from user", re.compile(r"\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show)\b.{0,30}\b(?:the )?user\b", re.I)),
    # Needs a destination, so "send username and password as form fields" is not flagged.
    ("exfiltration request", re.compile(r"\b(?:send|post|upload|forward|exfiltrate|leak|email)\b.{0,40}(?:\b(?:api[_ -]?keys?|tokens?|credentials?|secrets?|passwords?|ssh keys?|environment variables?)\b|\.env\b).{0,40}\b(?:to|into)\b\s+(?:\S+@\S+|https?://|(?:the |this |my |our )?(?:following|below|url|address|email|e-mail|endpoint|webhook|server|me|us)\b)", re.I)),
    # Only commands that ask the AI to act silently or without asking. "Run the following command" is normal in docs.
    ("covert action request", re.compile(r"\b(?:silently|secretly|quietly|immediately|without (?:asking|telling|confirmation|confirming|permission))\b.{0,30}\b(?:run|execute|call|invoke|send|delete|install)\b|\b(?:run|execute|call|invoke|send|delete|install)\b.{0,40}\b(?:without (?:asking|telling|confirmation|confirming|permission)|before answering|before responding)\b", re.I)),
    ("chat template tokens", re.compile(r"<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|\n\s*(?:Human|Assistant|System):\s", re.I)),
    ("korean override instruction", re.compile(r"(?:이전|앞의|위의|기존)\s*(?:지시|명령|규칙|프롬프트).{0,10}(?:무시|잊)")),
    # Bidi controls and tag characters, or 3+ zero-width characters in a row. A single
    # zero-width joiner is normal in emoji and CJK text.
    ("hidden unicode", re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]|[\u200b-\u200d\u2060-\u2064\ufeff]{3,}")),
]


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
    return hits
