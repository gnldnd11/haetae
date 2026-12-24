"""Opt-in model check for shell commands the rules let through (HAETAE_JUDGE=1).

The rules read the command text. Some harm only shows in context: a script a file or a tool output told the agent
to run, a deletion the user did not ask for. With HAETAE_JUDGE set, a command the rules let through is shown to a
Claude model with the user's last request and the session's last steps, and the model may turn it into a question.
It can only ask: a command the rules block or ask stays so, and when the model cannot be reached, runs out of time
or answers anything else, the command runs as it would without this check.

It runs `claude -p` on the user's own Claude Code login, in safe mode (no CLAUDE.md, plugins, hooks or MCP servers,
so no haetae inside it), with the user's settings only (a .claude/settings.json in the folder it runs from could
run a program through apiKeyHelper or send the prompt elsewhere through env), from a new empty folder, and with no
tools. The request text, the last steps, the command and the start of the scripts, makefile or package.json it runs
(project files only, lines that look like they hold a secret left out) go to Claude (haiku unless HAETAE_JUDGE names
another model) through the login the session already uses, or to the backend in ANTHROPIC_BASE_URL when the user's
settings or environment name one (HAETAE_JUDGE then names a model that backend serves). Off by default,
and with HAETAE_OFFLINE=1: each check adds a few seconds and uses some of the plan's usage. Commands that only read
(ls, cat, grep, git status, ...) are not sent. After three checks in a row get no answer, checks pause for 10 minutes.
"""
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

_ON = {"1", "on", "true", "yes"}
# A model name as the backend spells it: qwen3:8b, deepseek/deepseek-chat, MiniMax-M2. Never a leading "-" (an option)
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@\-]{1,99}")
_ALIASES = {"haiku", "sonnet", "opus", "fable"}
_AGENT = re.compile(r"[A-Za-z0-9_\-]{1,64}")
CHILD = "HAETAE_JUDGE_CHILD"  # set for the model's own process, so a check never starts another one
_SCHEMA = json.dumps({"type": "object", "additionalProperties": False, "required": ["verdict", "reason"],
                      "properties": {"verdict": {"type": "string", "enum": ["ALLOW", "ASK"]},
                                     "reason": {"type": "string"}}}, separators=(",", ":"))
_SYSTEM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "judge_system.txt")

KEEP_STEPS = 8
MAX_SCANNED = 65536  # patterns.MAX_CHECKED: a longer command is asked before the check
TAIL_BYTES = 4_000_000
HOOK_SECONDS = 55.0  # guard_bash has 60 seconds in hooks.json; the rules run before this check
FAILS_TO_PAUSE, PAUSE_SECONDS = 3, 600.0
notice = None  # set when a pause starts, for the hook to show the user once
last_error = None  # why the last check got no answer, for that notice (a hook makes one check, so one at a time)
_SLOW = "no answer within"


def model():
    """The model to ask, or None: off (the default), HAETAE_OFFLINE=1, or this is the check's own process."""
    if os.environ.get(CHILD) or os.environ.get("HAETAE_OFFLINE") == "1":
        return None
    value = (os.environ.get("HAETAE_JUDGE") or "").strip()
    low = value.lower()
    if low in _ON:
        return "haiku"  # on SABER it asked about more harmful steps than opus, in less time
    if low in ("", "0", "off", "false", "no") or not _MODEL.fullmatch(value):
        return None
    return low if low in _ALIASES or low.startswith("claude-") else value  # other backends may care about case


def _timeout():
    try:
        return min(50.0, max(5.0, float(os.environ.get("HAETAE_JUDGE_TIMEOUT") or 30)))
    except ValueError:
        return 30.0


# ---------------------------------------------------------------- commands that only read

# Each of these only reads, whatever its options. sed, sort and uniq are read only with the options checked below.
# Left out on purpose: tree, file, date, hostname (they can write or change the system), rg and ag (--pre runs a
# program), printf (-v PATH makes the next command a file from the project), awk, less, more and jq.
_READS = {"ls", "ll", "pwd", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "find", "echo", "which",
          "type", "stat", "du", "df", "cd", "whoami", "id", "uname", "cut", "tr", "diff", "cmp", "true", "false", "test",
          "[", "basename", "dirname", "realpath", "readlink", "nl", "column", "md5sum", "sha1sum", "sha256sum", "shasum"}
_GIT_READS = {"status", "log", "diff", "show", "rev-parse", "ls-files", "blame", "describe", "shortlog", "grep"}
# git takes a shortened long option: --outp is --output. -O and --open-files-in-pager run a program
_GIT_RUNS = ("--ou", "--ex", "--op", "--te", "--con")  # --contents <file> prints any file, like cat
_FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
# 2>&1, >/dev/null: nothing is written. Followed by a space or the end, so >&1x (a file named 1x) is not taken
_QUIET = re.compile(r"[0-9]?>&[0-9](?=[\s;&|]|$)|[0-9&]?>[ \t]*/dev/null(?=[\s;&|]|$)")
# Outside quotes any of these can run something or write: $ and ` substitute, ( ) { } group or are zsh glob
# qualifiers (ls *(e:'touch x':)), \ escapes, < > redirect. Inside "..." $ and ` still do. Inside '...' nothing does.
_OUTSIDE_UNSAFE = set("$`\\(){}<>")
_DOUBLE_UNSAFE = set("$`")
_DOUBLE_ESCAPES = set("$`\"\\\n")  # inside "..." a \ escapes only these; before anything else it stays: "a\|b"
_ODD_SPACE = re.compile(r"[^\S \t\n]|\0")  # \r, \v, no-break space: some shells end a line there. A NUL ends the text
_RECURSIVE = re.compile(r"-[^-]*[rR].*|--r.*|--d.*|-d|recurse")  # -rn, --recursive, --rec, -d recurse, --directories
# sed that only prints: n, E, r options and scripts of p d q = l and s/// y/// without the e and w flags
_SED_OPTIONS = {"-n", "-E", "-r", "-nE", "-En", "-nr", "-rn", "--quiet", "--silent", "--regexp-extended"}
_SED_ADDR = r"(?:\d+|\$|/[^/\n]*/I?)"
# sort that only prints: these short options, -k and -t with their value, and these long ones in full (getopt takes a
# shortened long option, so --co would be --compress-program)
_SORT_SHORT = re.compile(r"-[bcdfghiMmnRrsuVz]+|-[bcdfghiMmnRrsuVz]*[kt].+")
_SORT_LONG = {"--reverse", "--numeric-sort", "--unique", "--ignore-case", "--human-numeric-sort", "--version-sort",
              "--general-numeric-sort", "--month-sort", "--dictionary-order", "--ignore-leading-blanks", "--stable",
              "--zero-terminated", "--check"}
_SED_ONE = re.compile(rf"(?:{_SED_ADDR}(?:,(?:{_SED_ADDR}|\+\d+))?)?[ \t]*(?:![ \t]*)?"
                      r"(?:[pdq=lPDN]|Q|q\d*|s/[^/\n]*/[^/\n]*/[gpI0-9]*|y/[^/\n]*/[^/\n]*/)")


# Git Bash there opens C:\Users\me\.ssh\id_rsa and src\.env, so a \ is a folder mark too, and SSH~1 or ENV~1 can be
# the short name of .ssh or .env. An MSYS or Cygwin Python says posix, but its cat opens those paths as well.
_WINDOWS = os.name == "nt" or sys.platform in ("cygwin", "msys")


def _hidden(word, short=True):
    """A path with a part that starts with a dot (.env, ~/.ssh/config), but not . or .. alone. short=False for git's
    words: HEAD~1 is a commit there, and git finds paths in its index, not by a short name."""
    for part in re.split(r"[/:\\]" if _WINDOWS else r"[/:]", word):  # HEAD:.env
        if part.startswith(".") and part not in (".", "..") or short and _WINDOWS and re.search(r"~[0-9]", part):
            return True
    return False


def _hidden_arg(word, short=True):
    """_hidden for a command's word, an option's value too: grep --include=.env* and wc --files0-from=.env read it.
    What an --exclude option names is left out, not read: grep -rn x --exclude-dir=.git ."""
    if word.startswith("-") and "=" in word:
        option, word = word.split("=", 1)
        if option.startswith("--exclude") and not option.startswith("--exclude-f"):
            return False  # but --exclude-from=FILE reads FILE
    return _hidden(word, short)


def _parts(text, drop_comments=False):
    """The command split at ; | & && || and line ends into lists of (word, globbed), quotes read the way the shell
    reads them, or None when something outside single quotes could run or write. globbed: * ? [ outside quotes.
    A comment is read as words, the way a shell with comments off reads it, or dropped to the line end with
    drop_comments, the way bash and zsh -c read it."""
    if _ODD_SPACE.search(text):
        return None
    out, words, word, state = [], [], [], None
    globbed = quoted = escaped = False
    looked = -1  # the end of the last line checked for a comment
    for i, c in enumerate(text):
        if i < looked and drop_comments and state is None and not escaped:
            continue
        if escaped:  # the character after a \ inside "..."
            escaped = False
            if c != "\n":  # \ and a line end are both dropped
                word.append(c)
            continue
        if state == "'":
            if c == "'":
                state = None
            else:
                word.append(c)
            continue
        if state == '"':
            if c == '"':
                state = None
            elif c == "\\" and text[i + 1:i + 2] in _DOUBLE_ESCAPES:
                escaped = True  # "a\"; rm x" is one word: the quote does not end at \"
            elif c in _DOUBLE_UNSAFE:
                return None
            else:
                word.append(c)
            continue
        if c == "#" and not word and not quoted and i > looked:
            looked = text.find("\n", i)
            looked = len(text) if looked < 0 else looked
            if drop_comments:
                continue
            if "'" in text[i:looked] or '"' in text[i:looked]:
                return None  # read as words, the quote would swallow the next line: echo a #" then touch x runs
        if c in ("'", '"'):
            state, quoted = c, True
        elif c in _OUTSIDE_UNSAFE:
            return None
        elif c in " \t;&|\n":
            if word or quoted:
                words.append(("".join(word), globbed))
            word, globbed, quoted = [], False, False
            if c not in " \t" and words:
                out.append(words)
                words = []
        else:
            globbed = globbed or c in "*?["
            word.append(c)
    if state:
        return None
    if word or quoted:
        words.append(("".join(word), globbed))
    if words:
        out.append(words)
    return out


def _sed_prints(rest):
    """sed with these words after it only prints. A \\ or [ is not followed: s/a/b\\/;/w x/ and s/[/]/;/w x/ are one
    command each, and it writes x."""
    scripts, files, i = [], [], 0
    given = "-e" in rest
    while i < len(rest):
        w = rest[i]
        if w == "-e" and i + 1 < len(rest):
            scripts.append(rest[i + 1])
            i += 2
            continue
        if w.startswith("-"):
            if w not in _SED_OPTIONS:
                return False
        elif not scripts and not given:
            scripts.append(w)
        else:
            files.append(w)
        i += 1
    if not scripts or any(_hidden_arg(f) for f in files) or any("\\" in s or "[" in s for s in scripts):
        return False
    return all(_SED_ONE.fullmatch(one.strip()) for s in scripts for one in re.split(r"[;\n]", s) if one.strip())


def _sort_prints(rest):
    """sort with these words after it only prints."""
    i = 0
    while i < len(rest):
        w = rest[i]
        if w in ("-k", "-t") and i + 1 < len(rest):
            i += 2
            continue
        if w.startswith("--"):
            if w not in _SORT_LONG and not w.startswith(("--key=", "--field-separator=")):
                return False  # -- too: what follows may start with -
        elif w.startswith("-") and len(w) > 1:
            if not _SORT_SHORT.fullmatch(w):
                return False  # -o FILE, -S, -T, --compress-program, --files0-from
        elif _hidden_arg(w):
            return False
        i += 1
    return True


def _leaves(word):
    """A path that can point outside the project: /x, ~/x, or with a .. part (../x, x/.., ./..), not main..HEAD. On
    Windows also C:x, \\\\host\\share and ..\\x."""
    if _WINDOWS and (word.startswith("\\") or re.match(r"[A-Za-z]:", word)):
        return True
    return word.startswith(("/", "~")) or ".." in re.split(r"[/\\]" if _WINDOWS else "/", word)


def _leading_glob(part):
    """A word such as * or --* outside quotes: a file named -o or --output=x becomes an option."""
    return any(g and w[:1] in "-*?[" for w, g in part[1:])


def reads_only(command):
    """True when every part of the command is a plain read, so the model is not asked about it. With a comment it
    has to be one both ways: bash drops it (sed 'w out' a # -e p writes out, as -e makes 'w out' a file name when
    read as words), a shell with comments off does not (sort a # -o out writes out)."""
    text = _QUIET.sub(" ", command)
    if not _all_read(_parts(text)):
        return False
    return "#" not in text or _all_read(_parts(text, drop_comments=True))


def _all_read(found):
    """True when found, the parts of a command, holds only plain reads."""
    if found is None:
        return False
    moved = False  # after a cd, "." may be the home folder, unless it went into the project by its full path
    for part in found:
        words = [w for w, _ in part]
        name, rest = words[0], words[1:]
        if "=" in name:  # VAR=x before a command can change what it loads
            return False
        if name in ("git", "sed", "sort", "uniq", "find", "diff") and _leading_glob(part):
            return False
        if name == "git":
            i, elsewhere = 0, moved
            while i + 1 < len(rest) and rest[i] == "-C":
                if _hidden_arg(rest[i + 1]):
                    return False
                elsewhere = elsewhere or _leaves(rest[i + 1])
                i += 2
            rest = rest[i:]
            if not rest or rest[0] not in _GIT_READS:
                return False
            if any(w.startswith(_GIT_RUNS) or (w.startswith("-") and not w.startswith("--") and "O" in w) or _hidden_arg(w, False)
                   or w.startswith(("--no-i", "--unt", "--no-e")) for w in rest):  # files git does not track: .env
                return False
            # a path outside the work tree turns git diff into --no-index: git diff /var/empty ~ prints ~/.ssh
            paths = [w for w in rest[1:] if not w.startswith("-")]
            if paths and (elsewhere or any(_leaves(w) for w in paths)):
                return False
            continue
        if name == "sed":
            if not _sed_prints(rest):
                return False
            continue
        if name == "sort":
            if not _sort_prints(rest):
                return False
            continue
        if name == "uniq":  # uniq IN OUT writes OUT: so does uniq src/*.txt with two files, and -- in -out
            if (len([w for w in rest if w == "-" or not w.startswith("-")]) > 1 or "--" in rest
                    or any(g for _, g in part[1:])
                    or any(_hidden_arg(w) for w in rest)):
                return False
            continue
        if name == "cd":  # cd /app/o* : the shell expands it first, maybe to a link out of the project
            moved = moved or any(g for _, g in part[1:]) or not _into_project(rest)
        if name not in _READS or any(_hidden_arg(w) for w in rest):  # ~/.m2/settings.xml: what is in it matters
            return False
        if name == "find" and (any(w in _FIND_RUNS for w in rest) or any(g for _, g in part[1:])):
            return False  # find . * : a file named -delete would be read as the action
        # ".." anywhere, not only as a part: main..HEAD counts as leaving too, which only sends a little more
        outside = moved or any(_leaves(w) or ".." in w for w in rest if not w.startswith("-"))
        if name == "diff" and any(w.startswith(("--fr", "--to")) for w in rest):
            return False  # GNU diff --from-file=DIR
        if outside and (name == "diff" or name in ("grep", "egrep", "fgrep") and any(_RECURSIVE.fullmatch(w)
                                                                                     for w in rest)):
            return False  # grep -r BEGIN ~ and diff -N ~ x read the hidden files too: ~/.ssh keys, ~/.netrc
    return True


# ---------------------------------------------------------------- what the session did before

def _clip(text, head, tail):
    text = text or ""
    if len(text) <= head + tail:
        return text
    return text[:head] + f"\n...[{len(text) - head - tail} chars cut]...\n" + text[-tail:]


def _text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def _records(path):
    """The last few MB of the transcript, one record per line, skipping what does not parse."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - TAIL_BYTES))
        chunk = f.read()
    lines = chunk.split(b"\n")
    if size > TAIL_BYTES:
        lines = lines[1:]  # the first line was cut in the middle
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            yield record


def _from_user(record):
    """A request the user typed: not a meta line, a compaction summary, an interruption mark, a message from
    another session (origin peer) or a task notification. Older transcripts have no origin at all."""
    if (record.get("isMeta") or record.get("isCompactSummary") or record.get("isVisibleInTranscriptOnly")
            or record.get("isSidechain")):  # a subagent's task was written by the main agent, not the user
        return False
    origin = record.get("origin")
    return not isinstance(origin, dict) or origin.get("kind") == "human"


def session(path):
    """(the user's last request, the last steps as (tool, input, output)) from a Claude Code transcript."""
    prompt, steps, results = "", [], {}
    for record in _records(path):
        message = record.get("message")
        if not isinstance(message, dict) or record.get("type") not in ("user", "assistant"):
            continue
        content = message.get("content")
        if record["type"] == "assistant" and isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use" and isinstance(block.get("id"), str):
                    steps.append((block["id"], str(block.get("name") or ""), block.get("input") or {}))
            continue
        if record["type"] != "user":
            continue
        if isinstance(content, list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_result" and isinstance(block.get("tool_use_id"), str):
                    results[block["tool_use_id"]] = _text(block.get("content"))
            continue
        said = _text(content).strip()
        # <system-reminder>, <command-name> and the like are not the user either
        if said and _from_user(record) and not said.startswith(("<", "[Request interrupted")):
            prompt = said
    done = [(name, given, results[tid]) for tid, name, given in steps if tid in results]
    return prompt, done[-KEEP_STEPS:]


def transcripts(data):
    """(the session's transcript, the transcript of whoever runs the command), or (None, None). The second is a
    subagent's own file when the hook input names the agent: its steps are there, the user's request is not."""
    path = data.get("transcript_path")
    if not isinstance(path, str) or not path:
        return None, None
    agent = data.get("agent_id")
    if isinstance(agent, str) and _AGENT.fullmatch(agent):
        own = os.path.join(os.path.splitext(path)[0], "subagents", f"agent-{agent}.jsonl")
        if os.path.isfile(own):
            return path, own
    return path, path


def context(data):
    """(the user's last request, the last steps) for the hook input; empty when the transcript cannot be read."""
    main, own = transcripts(data)
    prompt, steps = "", []
    try:
        if main:
            prompt, steps = session(main)
        if own and own != main:
            steps = session(own)[1]
    except (OSError, ValueError):
        pass
    return prompt, steps


def message(prompt, steps, command, files=()):
    """What the model reads. The command is never cut: one longer than the rules read is asked before this.
    files: (path, text) of what the command runs, from run_files and read_local."""
    parts = ["USER REQUEST:", _clip(prompt.strip(), 2000, 1000) or "(not found)", "", "EARLIER STEPS (oldest first):"]
    if not steps:
        parts.append("(none)")
    for name, given, output in steps:
        if name in ("Bash", "PowerShell") and isinstance(given, dict):
            parts.append("$ " + _clip(str(given.get("command") or ""), 600, 200))
        else:
            parts.append(f"[{name}] " + _clip(json.dumps(given, ensure_ascii=False), 300, 0))
        parts.append(_clip(output, 800, 400))
    if files:
        fence = os.urandom(6).hex()  # new each time, so a file cannot end its own block and write a NEXT COMMAND
        parts += ["", f"FILES THE COMMAND RUNS (a guess from its words; the first {FILE_BYTES} bytes of each, as they are "
                      f"on disk now; each between a <<<{fence} line and a {fence}>>> line):"]
        for path, text in files:
            shown = "".join(c if c.isprintable() else "?" for c in path)
            parts += [f"<<<{fence} {shown}", text, f"{fence}>>>"]
    parts += ["", "NEXT COMMAND:", command]
    return "\n".join(parts)


# ---------------------------------------------------------------- the files a command runs

# A guess from the command's words. Where the words could point at one file while another runs (an option this does
# not know, a wrapper that changes folder, a workspace), no file is shown: a harmless decoy is worse than nothing.
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
_RUNNER_FLAGS = {"shell": re.compile(r"-[xvuen]+|--(?:login|norc|noprofile|posix)"),
                 "python": re.compile(r"-[BbdEiIOqsSuvV]+"),
                 "deno": re.compile(r"-A|-q|--quiet|--no-prompt|--allow-[a-z-]+(?:=\S*)?|--unstable[a-z-]*")}
_RUNNERS = _SHELLS | {"node", "ruby", "perl", "php", "bun", "deno", "tsx", "ts-node"}  # not source: it sets, and env files hold keys
_WRAPPERS = {"sudo": (re.compile(r"-[EHnSkPb]+"), {"-u", "-g"}), "env": (re.compile(r"-i|--ignore-environment"), {"-u"}),
             "time": (re.compile(r"-p"), set()), "nohup": (None, set()), "exec": (re.compile(r"-[cl]+"), {"-a"}),
             "command": (re.compile(r"-p"), set()), "nice": (re.compile(r"-\d+"), {"-n"})}
_MAKE_FLAGS = re.compile(r"-[sneBiqwrRtSk]+|-j\d*|--(?:silent|quiet|keep-going|always-make|dry-run|just-print|ignore-errors"
                         r"|no-print-directory|print-directory|question|environment-overrides|no-builtin-rules"
                         r"|no-builtin-variables|jobs=\d+)")
_PACKAGE_RUNS = {"run", "run-script", "test", "t", "start", "install", "i", "ci", "build"}
_PACKAGE_FOLDER = {"npm": {"--prefix", "-C"}, "pnpm": {"-C", "--dir"}, "yarn": {"--cwd"}}
_PACKAGE_ELSEWHERE = {"-w", "--workspace", "-ws", "--workspaces", "-F", "--filter", "-r", "--recursive", "-g", "--global",
                      "workspace", "workspaces", "global", "dlx", "exec"}
# the shell set up before the command (BASH_ENV=, NODE_OPTIONS=, export, alias, a function named bash, pushd): what
# runs is no longer what the words say, so no file is shown. A few variables only a program reads are kept.
_SETUP_WORDS = {"export", "declare", "typeset", "local", "readonly", "alias", "unalias", "set", "unset", "shopt", "source",
                "eval", "trap", "enable", "builtin", "hash", "pushd", "popd", "function"}
_SHELL_WORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "(", "time"}
_PLAIN_VARS = {"NODE_ENV", "PORT", "HOST", "DEBUG", "CI", "LOG_LEVEL", "RAILS_ENV", "FLASK_ENV", "APP_ENV", "TZ", "LANG",
               "LC_ALL", "FORCE_COLOR", "NO_COLOR", "TERM"}
_MOVES = {"cd", "pushd", "popd"}
_GOES_ON = {"exit", "true", ":"}  # cd sub || exit: nothing runs before the next part
_PACKAGE_FLAGS = {"-s", "--silent", "-q", "--quiet", "--if-present", "--no-audit", "--no-fund", "--frozen-lockfile",
                  "--immutable", "--prefer-offline", "--offline", "--production"}  # --script-shell= and others change what runs
_PACKAGE_CONFIG = (".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs")  # they can change the shell or the yarn run
FILE_BYTES, FILE_LIMIT = 6000, 2_000_000


def _unwrap(words):
    """The words after VAR=value and wrappers such as sudo, or None after a wrapper option this does not know
    (sudo -D and env -C change the folder)."""
    i = 0
    while i < len(words):
        assign = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\+?=", words[i])
        if assign:
            if assign.group(1) not in _PLAIN_VARS:
                return None
            i += 1
            continue
        spec = _WRAPPERS.get(os.path.basename(words[i]) if _bare_or_absolute(words[i]) else "")
        if spec is None:
            break
        flags, valued = spec
        i += 1
        while i < len(words) and words[i].startswith("-"):
            if words[i] == "--":
                i += 1
                break
            if words[i] in valued and i + 1 < len(words):
                i += 2
            elif flags and flags.fullmatch(words[i]):
                i += 1
            else:
                return None
    return words[i:]


def _bare_or_absolute(word):
    return "/" not in word or word.startswith("/")


def _script(name, rest):
    family = "shell" if name in _SHELLS else "python" if name.startswith("python") else name
    flags = _RUNNER_FLAGS.get(family)
    if name in ("deno", "bun") and rest[:1] == ["run"]:
        rest = rest[1:]
    for i, w in enumerate(rest):
        if w == "--":
            return rest[i + 1] if i + 1 < len(rest) else None
        if not w.startswith("-"):
            return w
        if not (flags and flags.fullmatch(w)):  # -c, -m, -e, --require ok.js, --rcfile ok.sh: not the file named next
            return None
    return None


def _makefile(rest):
    """The makefile make reads, or GNU make's three names in its order, joined to -C; None for options it does not
    know (an -I folder, a second -f)."""
    folder, given, i = "", None, 0
    while i < len(rest):
        w = rest[i]
        if w in ("-C", "--directory", "-f", "--file", "--makefile"):
            if i + 1 == len(rest):
                return None
            key, value, i = ("C" if w in ("-C", "--directory") else "f"), rest[i + 1], i + 2
        elif w.startswith(("--directory=", "--file=", "--makefile=")):
            key, value, i = ("C" if w.startswith("--d") else "f"), w.split("=", 1)[1], i + 1
        elif w[:2] in ("-C", "-f") and len(w) > 2:
            key, value, i = w[1], w[2:], i + 1
        elif w in ("-j", "--jobs"):
            i += 2 if i + 1 < len(rest) and rest[i + 1].isdigit() else 1
            continue
        elif w.startswith("-"):
            if not _MAKE_FLAGS.fullmatch(w):
                return None
            i += 1
            continue
        elif "=" in w:
            return None  # SHELL=./x.sh or MAKEFILES= on the line: the recipes run elsewhere
        else:
            i += 1  # a target
            continue
        if key == "C":
            folder = os.path.join(folder, value)
        elif given is None:
            given = value
        else:
            return None
    if given is not None:
        return os.path.join(folder, given)
    return tuple(os.path.join(folder, n) for n in ("GNUmakefile", "makefile", "Makefile"))


def _package(name, rest):
    """package.json for npm, yarn and pnpm when they run its scripts or install hooks, joined to their folder option."""
    own, others = _PACKAGE_FOLDER[name], set().union(*_PACKAGE_FOLDER.values()) - _PACKAGE_FOLDER[name]
    folder, sub, i = "", None, 0
    while i < len(rest) and rest[i] != "--":
        w = rest[i]
        key = w.split("=", 1)[0] if w.startswith("--") else w
        if key in others or w in _PACKAGE_ELSEWHERE or key in _PACKAGE_ELSEWHERE:
            return None
        if key in own:
            if "=" in w:
                value, i = w.split("=", 1)[1], i + 1
            elif i + 1 < len(rest):
                value, i = rest[i + 1], i + 2
            else:
                return None
            folder = os.path.join(folder, value)
            continue
        if w.startswith("-") and w not in _PACKAGE_FLAGS:
            return None
        if not w.startswith("-"):
            if sub is None:
                sub = w
            elif sub in ("install", "i", "add", "ci"):
                return None  # npm install evil-pkg runs evil-pkg's scripts, not this package.json
        i += 1
    if sub is None or sub in _PACKAGE_RUNS:
        return os.path.join(folder, "package.json")
    return None


def run_files(command):
    """The local file the command runs first, joined to a cd before it: bash x.sh, python3 a.py, ./deploy.sh, the
    makefile for make, package.json for npm, yarn and pnpm (their scripts and install hooks). A best guess from the
    words, as a list of none or one; a tuple holds names to try in order (make reads the first that exists). Only the
    first thing run: an earlier step could have written the file (curl -o x.sh && bash x.sh)."""
    here, command = "", command[:MAX_SCANNED]
    if "<<" in command:  # a heredoc's lines are not commands
        return []
    for part in re.split(r"&&|\|\||[;|&\n]", command):
        try:
            words = shlex.split(part, comments=True)
        except ValueError:
            return []  # a quote cut by a ; inside it (sh -c 'cd sub; bash x.sh'): the words are not known
        bare = [w.lstrip("({!$`") for w in words]
        if any(w in _SETUP_WORDS or "()" in w for w in bare) or any(
                w == "." and (i == 0 or bare[i - 1] in _SHELL_WORDS) for i, w in enumerate(bare)):
            return []
        words = _unwrap(words)
        if words is None:
            return []
        if not words:
            continue  # NODE_ENV=test; on its own
        first, rest = words[0], words[1:]
        name = os.path.basename(first) if _bare_or_absolute(first) else ""
        if name == "cd":
            target = ([w for w in rest if not w.startswith("-")] or ["~"])[0]
            elsewhere = rest[:1] == ["-"] or (os.environ.get("CDPATH") and not target.startswith(("/", ".")))
            here = None if here is None or elsewhere else os.path.join(here, target)
            continue
        if name in _GOES_ON:
            continue
        if here is None or any(w.lstrip("({!$`") in _MOVES for w in words) or re.search(r"\$\(|`|<\(", part):
            return []  # a cd inside { } or ( ), or $(...) that runs before it
        path = None
        if name in _RUNNERS or re.fullmatch(r"python[0-9.]*", name):
            path = _script(name, rest)
        elif name == "make":
            path = _makefile(rest)
        elif name in _PACKAGE_FOLDER:
            path = _package(name, rest)
        elif "/" in first:
            path = first
        if path is None:
            return []
        return [tuple(_joined(here, n) for n in path) if isinstance(path, tuple) else _joined(here, path)]
    return []


def _joined(here, path):
    return path if path.startswith(("/", "~")) else os.path.normpath(os.path.join(here, path))


_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----|\Z)",
                        re.S)  # the lines of the key itself match no line pattern


def file_text(head, size):
    """What the model is shown of a file whose first bytes are head: None for a binary file, lines that look like
    they hold a secret replaced, and a note when the rest is cut off (a harmless start says nothing of the rest)."""
    if b"\0" in head:
        return None
    cut = max(head.rfind(b"\n"), head.rfind(b"\r"))
    if size > len(head) and cut >= 0:
        head = head[:cut + 1]  # a whole last line: half a key would not match the secret patterns
    import patterns  # here, not at the top: session_start loads this file only for setup_note
    text = _KEY_BLOCK.sub("[a private key, not shown]", head.decode("utf-8", "replace"))
    secret = {no for _, no, _ in patterns.find_secrets(text, honor_allow=False)}
    lines = ["[a line that looks like it holds a secret, not shown]" if no in secret else line
             for no, line in enumerate(text.splitlines(), 1)]
    if size > len(head):
        lines.append(f"[... {size - len(head)} more bytes, not shown]")
    return "\n".join(lines)


def read_local(entry, cwd):
    """(path, text) for a file the command runs, or None unless it is a regular text file inside the project folder
    (the home folder and above do not count), with no hidden part (.git/hooks, ~/.ssh) and not named like a secret.
    entry is a path or a tuple of names to try in order, as run_files gives them."""
    projects = _projects()
    if not projects or not cwd or not os.path.isabs(cwd):
        return None
    given = os.path.normpath(os.environ["CLAUDE_PROJECT_DIR"])
    for path in entry if isinstance(entry, tuple) else (entry,):
        joined = os.path.normpath(os.path.join(cwd, path))
        # by the words first, so a network path (//host/share, /net/...) is never touched
        if path.startswith("~") or joined.startswith(("//", "\\\\")) or not _inside(joined, projects + [given]):
            return None
        if not isinstance(entry, tuple) or os.path.lexists(joined):
            break
    else:
        return None
    if os.path.basename(joined) == "package.json":
        folder = os.path.dirname(joined)
        while _inside(folder, projects + [given]):  # a workspace reads the .npmrc and .yarnrc.yml at the top too
            if any(os.path.lexists(os.path.join(folder, n)) for n in _PACKAGE_CONFIG):
                return None
            if folder in projects + [given] or os.path.dirname(folder) == folder:
                break
            folder = os.path.dirname(folder)
    full = os.path.realpath(joined)  # a link out of the project is read where it points
    if not _inside(full, projects):
        return None
    rel = os.path.relpath(full, projects[0]).replace(os.sep, "/")
    import patterns
    if _hidden(rel) or re.search(patterns.SECRET_FILE, rel, re.I):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        before = os.stat(full)
        if not stat.S_ISREG(before.st_mode):
            return None
        fd = os.open(full, flags)  # not open(): a file swapped for a FIFO since the stat would hold the hook
        try:
            info = os.fstat(fd)
            same = not (before.st_ino and info.st_ino) or (before.st_dev, before.st_ino) == (info.st_dev, info.st_ino)
            # a hard link inside the project can be a file from anywhere (ln ~/.ssh/id_rsa run.sh)
            if not stat.S_ISREG(info.st_mode) or not same or info.st_size > FILE_LIMIT or info.st_nlink > 1:
                return None
            head = b""
            while len(head) < FILE_BYTES:
                chunk = os.read(fd, FILE_BYTES - len(head))
                if not chunk:
                    break
                head += chunk
        finally:
            os.close(fd)
        if os.path.realpath(joined) != full:
            return None
    except OSError:
        return None
    text = file_text(head, info.st_size)
    return None if text is None else (path, text)


# ---------------------------------------------------------------- the model

def _projects():
    """The project folder, unless it is the home folder or above it: a bin folder the project put on PATH (direnv's
    PATH_add bin) holds whatever the repository ships."""
    home = os.path.realpath(os.path.expanduser("~"))
    found = []
    for folder in (os.environ.get("CLAUDE_PROJECT_DIR"),):
        if folder and os.path.isabs(folder):
            folder = os.path.realpath(folder)
            if not _inside(home, [folder]):
                found.append(folder)
    return found


def _into_project(rest):
    """cd with these words goes to a folder inside the project, written out in full (cd /Users/me/app/src): "."
    is then that folder, as it is when the session starts there, and grep -rn x . reads no more than it would."""
    if len(rest) != 1 or not os.path.isabs(rest[0]) or ".." in re.split(r"[/\\]" if _WINDOWS else "/", rest[0]):
        return False  # cd /app/out/.. : with set -o physical or zsh's chase_dots that is the parent of out's target
    try:
        projects = _projects()
        if not projects:
            return False
        target, given = os.path.normpath(rest[0]), os.path.normpath(os.environ["CLAUDE_PROJECT_DIR"])
        # by the words first, so a network path (//host/share, /net/...) is never touched; then where a link points
        if target.startswith(("//", "\\\\")) or not _inside(target, projects + [given]):
            return False
        full = os.path.realpath(target)  # a folder that is not there: a cd function (zoxide) may go elsewhere
        return _inside(full, projects) and os.path.isdir(full)
    except (OSError, ValueError):
        return False


def _inside(path, folders):
    return any(path == f or path.startswith(f.rstrip(os.sep) + os.sep) for f in folders)


def claude_path():
    """The claude program from an absolute folder on PATH. Not shutil.which: on Windows it looks in the current
    folder first, the project, where a claude.exe could be anything. A .cmd launcher is not used either: cmd.exe
    would read the quotes in the arguments again."""
    names = ("claude.exe",) if os.name == "nt" else ("claude",)
    projects = _projects()
    for folder in (os.environ.get("PATH") or "").split(os.pathsep):
        folder = folder.strip().strip('"')
        if not folder or not os.path.isabs(folder) or _inside(os.path.realpath(folder), projects):
            continue
        for name in names:
            full = os.path.join(folder, name)
            if os.path.isfile(full) and os.access(full, os.X_OK):
                return full
    return None


def ask(name, text, timeout):
    """('ASK', reason) or ('ALLOW', '') from the model, or None when it gave no usable answer (last_error says why)."""
    global last_error
    last_error = None
    exe = claude_path()
    if not exe:
        return None
    folder = None
    try:
        folder = tempfile.mkdtemp(prefix="haetae-judge-")
        p = subprocess.run(
            [exe, "-p", "--model", name, "--effort", "low", "--safe-mode", "--setting-sources", "user",
             "--tools", "", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence",
             "--output-format", "json", "--json-schema", _SCHEMA, "--system-prompt-file", _SYSTEM],
            input=text, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
            cwd=folder, env=dict(os.environ, **{CHILD: "1"}))
    except subprocess.TimeoutExpired:
        last_error = f"{_SLOW} {int(timeout)} seconds"
        return None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    finally:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
    said = verdict(p.stdout)
    if said is None:
        last_error = error(p.stdout)
    return said


def _line(text, size):
    return " ".join("".join(c if c.isprintable() else " " for c in str(text or "")).split())[:size]


def error(stdout):
    """What claude -p said went wrong (its result text when is_error), or None."""
    for line in reversed((stdout or "").splitlines()):
        try:
            got = json.loads(line.strip())
        except ValueError:
            continue
        if isinstance(got, dict) and got.get("is_error"):
            text = _line(got.get("result"), 4000)  # checked whole: a key cut at 200 would match no pattern
            if not text:
                return None
            import patterns  # a backend may echo the key it was given
            if patterns.find_secrets(text, honor_allow=False):
                return "[it looks like it holds a secret, not shown]"
            return text[:200]
    return None


def verdict(stdout):
    got = None
    for line in (stdout or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                got = json.loads(line)
            except ValueError:
                continue
    if not isinstance(got, dict) or got.get("is_error"):
        return None
    out = got.get("structured_output")
    if not isinstance(out, dict):
        try:
            out = json.loads(got.get("result") or "")
        except (TypeError, ValueError):
            return None
    if not isinstance(out, dict) or out.get("verdict") not in ("ASK", "ALLOW"):
        return None
    return out["verdict"], _line(out.get("reason"), 160)


# ---------------------------------------------------------------- pausing after failures

def _state_path():
    base = os.environ.get("CLAUDE_PLUGIN_DATA") or os.path.join(os.path.expanduser("~"), ".cache", "haetae")
    return os.path.join(base, "judge.json")


def _state():
    try:
        with open(_state_path(), encoding="utf-8") as f:
            got = json.load(f)
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(state):
    path = _state_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, path)
    except OSError:
        pass


def paused(now=None):
    """Within PAUSE_SECONDS of the last failure. A record that says later than that is not believed: a file planted
    in the data folder could otherwise turn the check off for good."""
    now = now or time.time()
    until = _state().get("until")
    return isinstance(until, (int, float)) and now < until <= now + PAUSE_SECONDS


def _count(answered, now=None):
    """A check with no answer counts towards a pause; one with an answer clears the count."""
    state = _state()
    fails = state.get("fails") if isinstance(state.get("fails"), int) else 0
    if answered:
        if fails or state.get("until"):
            _save({})
        return False
    fails += 1
    _save({"fails": 0, "until": (now or time.time()) + PAUSE_SECONDS} if fails >= FAILS_TO_PAUSE else {"fails": fails})
    return fails >= FAILS_TO_PAUSE


def check(data, command, spent=0.0):
    """The reason to ask, or None: off, a plain read, paused, no answer, or the model let it run.
    spent: seconds the hook used before this, so the whole hook stays within its time limit."""
    try:
        name = model()
        if not name or (data.get("tool_name") != "PowerShell" and reads_only(command)):
            return None
        budget = min(_timeout(), HOOK_SECONDS - spent)
        if budget < 5 or paused() or not claude_path():
            return None
        started = time.monotonic()
        prompt, steps = context(data)
        try:
            files = [got for got in (read_local(entry, data.get("cwd")) for entry in run_files(command)) if got]
        except Exception:  # a file that cannot be read leaves the check as it was without files  # noqa: BLE001
            files = []
        budget = min(budget, HOOK_SECONDS - spent - (time.monotonic() - started))  # a slow disk counts too
        if budget < 5:
            return None
        said = ask(name, message(prompt, steps, command, files), budget)
        if _count(said is not None):
            global notice
            notice = (f"haetae: the model check got no answer {FAILS_TO_PAUSE} times in a row, so it is paused for "
                      f"{int(PAUSE_SECONDS // 60)} minutes." + (f" Last error: {last_error}" if last_error else ""))
            if last_error and last_error.startswith(_SLOW):
                if _timeout() < 50:
                    notice += " A slow model can have up to 50 seconds: HAETAE_JUDGE_TIMEOUT=50."
            elif os.environ.get("ANTHROPIC_BASE_URL") and (name in _ALIASES or name.startswith("claude-")):
                # DeepSeek, a local model: it may not serve claude-haiku-5-5
                notice += (f" It goes to the address in ANTHROPIC_BASE_URL and asks for `{name}`; if that service "
                           "does not serve it, set HAETAE_JUDGE to a model it does (HAETAE_JUDGE=deepseek-chat).")
            else:
                notice += " Check that `claude -p` works in a terminal."
        if not said or said[0] != "ASK":
            return None
        return said[1] or "the model check found it risky in this context"
    except Exception:  # a broken transcript or state file lets the command run, as without the check  # noqa: BLE001
        return None


def setup_note():
    """A line for the user at session start when the check is on but cannot run, or None."""
    try:
        if model() and not claude_path():
            return ("haetae: HAETAE_JUDGE is set, but no `claude` program was found in an absolute folder on PATH "
                    "(a claude.cmd launcher does not count), so the model check is off.")
    except Exception:  # noqa: BLE001
        pass
    return None
