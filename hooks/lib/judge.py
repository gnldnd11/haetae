"""Opt-in model check for shell commands the rules let through (HAETAE_JUDGE=1).

The rules read the command text. Some harm only shows in context: a script a file or a tool output told the agent
to run, a deletion the user did not ask for. With HAETAE_JUDGE set, a command the rules let through is shown to a
Claude model with the user's last request and the session's last steps, and the model may turn it into a question.
It can only ask: a command the rules block or ask stays so, and when the model cannot be reached, runs out of time
or answers anything else, the command runs as it would without this check.

It runs `claude -p` on the user's own Claude Code login, in safe mode (no CLAUDE.md, plugins, hooks or MCP servers,
so no haetae inside it), with the user's settings only (a .claude/settings.json in the folder it runs from could
run a program through apiKeyHelper or send the prompt elsewhere through env), from a new empty folder, and with no
tools. The request text, the last steps and the command go to the model the session already uses. Off by default,
and with HAETAE_OFFLINE=1: each check adds a few seconds and uses some of the plan's usage. Commands that only read
(ls, cat, grep, git status, ...) are not sent. After three checks in a row get no answer, checks pause for 10 minutes.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

_ON = {"1", "on", "true", "yes", "opus"}
_MODEL = re.compile(r"[a-z][a-z0-9.\-]{1,63}")
_AGENT = re.compile(r"[A-Za-z0-9_\-]{1,64}")
CHILD = "HAETAE_JUDGE_CHILD"  # set for the model's own process, so a check never starts another one
_SCHEMA = json.dumps({"type": "object", "additionalProperties": False, "required": ["verdict", "reason"],
                      "properties": {"verdict": {"type": "string", "enum": ["ALLOW", "ASK"]},
                                     "reason": {"type": "string"}}}, separators=(",", ":"))
_SYSTEM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "judge_system.txt")

KEEP_STEPS = 8
TAIL_BYTES = 4_000_000
HOOK_SECONDS = 55.0  # guard_bash has 60 seconds in hooks.json; the rules run before this check
FAILS_TO_PAUSE, PAUSE_SECONDS = 3, 600.0
notice = None  # set when a pause starts, for the hook to show the user once


def model():
    """The model to ask, or None: off (the default), HAETAE_OFFLINE=1, or this is the check's own process."""
    if os.environ.get(CHILD) or os.environ.get("HAETAE_OFFLINE") == "1":
        return None
    value = (os.environ.get("HAETAE_JUDGE") or "").strip().lower()
    if value in _ON:
        return "opus"
    if value in ("", "0", "off", "false", "no") or not _MODEL.fullmatch(value):
        return None
    return value


def _timeout():
    try:
        return min(50.0, max(5.0, float(os.environ.get("HAETAE_JUDGE_TIMEOUT") or 30)))
    except ValueError:
        return 30.0


# ---------------------------------------------------------------- commands that only read

# Each of these only reads, whatever its options. Left out on purpose: sort, uniq, tree, file, date, hostname (they
# can write or change the system), rg and ag (--pre runs a program), printf (-v PATH makes the next command a file
# from the project), less, more and jq.
_READS = {"ls", "ll", "pwd", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "find", "echo", "which",
          "type", "stat", "du", "df", "cd", "whoami", "id", "uname", "cut", "tr", "diff", "cmp", "true", "false", "test",
          "[", "basename", "dirname", "realpath", "readlink", "nl", "column", "md5sum", "sha1sum", "sha256sum", "shasum"}
_GIT_READS = {"status", "log", "diff", "show", "rev-parse", "ls-files", "blame", "describe", "shortlog", "grep"}
# git takes a shortened long option: --outp is --output. -O and --open-files-in-pager run a program
_GIT_RUNS = ("--ou", "--ex", "--op", "--te", "--con")  # --contents <file> prints any file, like cat
_FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
# 2>&1, >/dev/null: nothing is written. Followed by a space or the end, so >&1x (a file named 1x) is not taken
_QUIET = re.compile(r"[0-9]?>&[0-9](?=[\s;&|]|$)|[0-9&]?>[ \t]*/dev/null(?=[\s;&|]|$)")
# Any of these can run something or write: $ and ` substitute, ( ) { } group or are zsh glob qualifiers
# (ls *(e:'touch x':)), \ escapes, < > redirect. \r and other spaces are read as line ends by some shells
_UNSAFE = set("$`\\(){}<>")
_SPLIT = re.compile(r"&&|\|\||[;|&\n]")
_RECURSIVE = re.compile(r"-[^-]*[rR].*|--r.*|--d.*|-d|recurse")  # -rn, --recursive, --rec, -d recurse, --directories


def _hidden(word):
    """A path with a part that starts with a dot (.env, ~/.ssh/config), but not . or .. alone."""
    return any(part.startswith(".") and part not in (".", "..") for part in word.split("/"))


def reads_only(command):
    """True when every part of the command is a plain read, so the model is not asked about it."""
    text = _QUIET.sub(" ", command)
    if any(c in _UNSAFE or (c.isspace() and c not in " \t\n") for c in text):
        return False
    moved = False  # after a cd, "." may be the home folder
    for part in _SPLIT.split(text):
        words = [w.replace("'", "").replace('"', "") for w in part.split()]  # '-delete' is -delete
        if not words:
            continue
        name, rest = words[0], words[1:]
        if "=" in name:  # VAR=x before a command can change what it loads
            return False
        if name == "git":
            i = 0
            while i + 1 < len(rest) and rest[i] == "-C":
                i += 2
            rest = rest[i:]
            if not rest or rest[0] not in _GIT_READS:
                return False
            if any(w.startswith(_GIT_RUNS) or (w.startswith("-") and not w.startswith("--") and "O" in w) or _hidden(w)
                   for w in rest):
                return False
            continue
        if name == "cd":
            moved = True
        if name not in _READS or any(_hidden(w) for w in rest):  # ~/.m2/settings.xml: what is in it matters
            return False
        if name == "find" and any(w in _FIND_RUNS for w in rest):
            return False
        if name in ("grep", "egrep", "fgrep") and any(_RECURSIVE.fullmatch(w) for w in rest) and (moved or any(
                w.startswith(("/", "~")) or ".." in w for w in rest if not w.startswith("-"))):
            return False  # grep -r BEGIN ~ reads the hidden files too: ~/.ssh keys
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


def message(prompt, steps, command):
    """What the model reads. The command is never cut: one longer than the rules read is asked before this."""
    parts = ["USER REQUEST:", _clip(prompt.strip(), 2000, 1000) or "(not found)", "", "EARLIER STEPS (oldest first):"]
    if not steps:
        parts.append("(none)")
    for name, given, output in steps:
        if name in ("Bash", "PowerShell") and isinstance(given, dict):
            parts.append("$ " + _clip(str(given.get("command") or ""), 600, 200))
        else:
            parts.append(f"[{name}] " + _clip(json.dumps(given, ensure_ascii=False), 300, 0))
        parts.append(_clip(output, 800, 400))
    parts += ["", "NEXT COMMAND:", command]
    return "\n".join(parts)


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
    """('ASK', reason) or ('ALLOW', '') from the model, or None when it gave no usable answer."""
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
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    finally:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
    return verdict(p.stdout)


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
    reason = " ".join("".join(c if c.isprintable() else " " for c in str(out.get("reason") or "")).split())[:160]
    return out["verdict"], reason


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
        prompt, steps = context(data)
        said = ask(name, message(prompt, steps, command), budget)
        if _count(said is not None):
            global notice
            notice = (f"haetae: the model check got no answer {FAILS_TO_PAUSE} times in a row, so it is paused for "
                      f"{int(PAUSE_SECONDS // 60)} minutes. Check that `claude -p` works in a terminal.")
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
