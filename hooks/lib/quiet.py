"""Forms of a risky command that carry no risk, so the user is not stopped for them.

check_bash (patterns.py) asks here only after a rule has asked, never after a block. aside() returns the command
with the harmless part put out of the rules' sight, and the rules read what is left: any other question or block
in the same command still stands. A form counts only as a whole statement outside quotes, comments and heredocs,
and only whole words are replaced, so the quotes of the rest stay as they were. Whatever is not clearly one of
these forms comes back unchanged, and the question is asked as before.

- git worktree remove --force of a working copy in the machine's temporary folder
- a .env file read for its names, a count or a yes or no, or into a variable that only goes to this machine
"""
import bisect
import os
import re
import shlex

_START = r"(?:^|(?<=[;&|\n(]))[ \t]*(?:(?:do|then|else|if|while|until|time|!)[ \t]+)*"
_END = r"(?=[ \t]*(?:2>(?:[ \t]*/dev/null|&1)[ \t]*)?(?:$|[;\n)|]|&&))"

# ---- git worktree remove
_WORD = r"(?:\"[^\"`\\\n]*\"|'[^'\n]*'|[^\s\"'`\\;&|()<>*?\[{]+(?:\{\w+\}[^\s\"'`\\;&|()<>*?\[{]*)*)"
_WORKTREE = re.compile(_START + r"(git(?:[ \t]+-C[ \t]+" + _WORD + r")?[ \t]+worktree[ \t]+remove((?:[ \t]+" + _WORD + r")+))" + _END)
_TEMP = re.compile(r"/+(?:private/+)?(?:tmp|var/+folders)/+[\w.@+/-]*[\w@+-][\w.@+/-]*")
# What can give a variable a value that _expand does not follow
_SETS_UNSEEN = re.compile(r"(?<![\w./-])(?:case|eval|source|read|mapfile|readarray|declare|typeset|local|unset|getopts|printf[ \t]+-v)(?![\w-])|\\[.\w]|\w\[[^\]\n]*\]="
                          r"|(?:^|[;&|\n({])[ \t]*\.[ \t]")
# cut() { cat "$3"; } and alias grep=cat: the names below mean something else
_RENAMES = re.compile(r"(?:^|[;&|\n({])[ \t]*(?:function[ \t]+[\w.-]+|[\w.-]+[ \t]*\([ \t]*\))|(?<![\w.-])alias(?![\w-])")

# ---- .env
_ENV = (r"(?:\"[^\"`\\\n]*\.env(?:\.[\w-]+)*\"|'[^'\n]*\.env(?:\.[\w-]+)*'"
        r"|(?:[^\s\"'`\\;&|()<>*?\[{$]*/)?[\w-]*\.env(?:\.[\w-]+)*)")
_EQ = r"(?:=|'='|\"=\")"
# These print no value: a count or a yes or no (grep -c, -q), names (grep -o '^[A-Z_]*=').
_COUNTS = (r"grep(?:[ \t]+-[EFivwxsn]+)*[ \t]+-[EFivwxsn]*[cq][EFivwxsncq]*(?:[ \t]+-[EFivwxsn]+)*[ \t]+(?:'[^'\n]*'|\"[^\"\n$`\\]*\"|[\w^.=]+)"
           r"|grep(?=(?:[ \t]+-[Eo]+)*[ \t]+-E?o)(?:[ \t]+-[Eo]+)+[ \t]+(?:'\^\[(?:A-Z|a-z|0-9|_)+\][*+]='|\"\^\[(?:A-Z|a-z|0-9|_)+\][*+]=\")")
# These print a line without = whole, such as one from the middle of a private key: the file is looked at.
_LINES = (r"cut[ \t]+(?:-d[ \t]*" + _EQ + r"[ \t]+-f[ \t]*1|-f[ \t]*1[ \t]+-d[ \t]*" + _EQ + r")"
          r"|sed(?:[ \t]+-E)?[ \t]+(?:'s/=\.\*/=[^&\\/'\n]*/'|\"s/=\.\*/=[^&\\/\"$`\n]*/\")")
_NO_VALUE = re.compile(_START + r"(?:" + _COUNTS + r"|(?P<lines>" + _LINES + r"))[ \t]+(?P<file>" + _ENV + r")" + _END)

_GREP_NAME = r"[ \t]*grep(?:[ \t]+-[Em1]+)*[ \t]+(?P<%s>[\"']?)\^(?P<%s>[A-Za-z_]\w*)=(?P=%s)[ \t]+" + _ENV
_FILTERS = (r"(?:[ \t]*\|[ \t]*(?:cut[ \t]+-d[ \t]*" + _EQ + r"[ \t]+-f[ \t]*2-?|(?:head|tail)[ \t]+-(?:n[ \t]*)?1"
            r"|tr[ \t]+-d[ \t]+(?:'[^'\n]*'|\"[^\"\n$`]*\")))*[ \t]*")
_CAPTURE = re.compile(r"(?:^|(?<=[;&\n]))[ \t]*(?:(?P<var>[A-Za-z_]\w*)=(?P<q>\"?)\$\(" + _GREP_NAME % ("q1", "n1", "q1") + _FILTERS + r"\)(?P=q)"
                      r"|(?:source|\.)[ \t]+<\(" + _GREP_NAME % ("q2", "n2", "q2") + r"[ \t]*\))(?=[ \t]*(?:[;\n]|&&|$))")
# Ways out for a variable that do not name it: tracing, a dump of every variable, an indirect name, the last match
_DUMPS = re.compile(r"xtrace|allexport|\bverbose\b|\bset[ \t][^;&|\n]*[-+]\w*[axv]|\$\{!|BASH_|_proxy=|/proc/|\$_(?!\w)|\$\{_"
                    r"|(?<![\w.-])(?:eval|declare|typeset|compgen|export|readonly|local|printenv|trap)(?![\w-])"
                    r"|(?<![\w.-])(?:env|set)[ \t]*(?=$|[;&|\n)`<>}])", re.I)
_LOOPBACK = re.compile(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/[^\s\\]*)?", re.I)
_CURL_ALONE = re.compile(r"-[sSfikgN]+|--(?:silent|show-error|fail|include|insecure|globoff|no-buffer)|\d?>{1,2}(?:/dev/null)?|/dev/null")
_CURL_SENDS = re.compile(r"-[sSfikgN]*[mHXdu]|--(?:max-time|header|request|data|data-raw|user|retry)")
_CURL_KEEPS = re.compile(r"-[sSfikgN]*[ow]|--(?:output|write-out)")
_LEAD = re.compile(r"[ \t]*(?:(?:do|then|else|if|while|until|time|!|\{)[ \t]+)*")
_CD = re.compile(r"\s*cd[ \t]+(\"[^\"$`\\]+\"|'[^']+'|[^\s\"'$`\\*?\[{-][^\s\"'$`\\*?\[{]*)\s*")
_MOVES = re.compile(r"(?<![\w.-])(?:cd|pushd|popd|chdir)(?![\w-])")
_TESTS = re.compile(r"(?:\[\[?|test)[ \t]+(?:![ \t]+)?(?:-[nz][ \t]+\"\$\{?\w+\}?\"|\"\$\{?\w+\}?\"[ \t]+(?:==?|!=)[ \t]+\"[\w.-]*\")(?:[ \t]+\]\]?)?[ \t]*")


def aside(command, expand):
    """The command without its harmless parts, or the command itself. expand(text, skip) fills in the variables
    the command sets; skip leaves out those set only under a condition."""
    return command if _RENAMES.search(command) else _env_reads(_temp_worktrees(command, expand))


def _outside(text):
    """A test of whether a position in text is outside quotes, comments and heredoc bodies."""
    from patterns import _spans  # loaded here: patterns loads this file while it runs
    spans = [(s, e) for _, s, e, _ in _spans(text)]
    starts = [s for s, _ in spans]

    def outside(at):
        i = bisect.bisect_right(starts, at) - 1
        return i < 0 or at >= spans[i][1]
    return outside


def _found(rx, text):
    """The matches of rx that start a statement of text."""
    outside = _outside(text)
    return [m for m in rx.finditer(text) if outside(m.start()) and (not m.start() or (outside(m.start() - 1) and text[m.start() - 2:m.start() - 1] != "\\"))]


def _without(text, matches, new):
    out, at = [], 0
    for m in matches:
        out += [text[at:m.start()], new(m)]
        at = m.end()
    return "".join(out) + text[at:]


def _temp_worktrees(command, expand):
    if "worktree" not in command:
        return command
    here = _found(_WORKTREE, command)
    if not here or (any("$" in m.group(2) for m in here) and _SETS_UNSEEN.search(command)):
        return command
    for skip in (False, True):
        found = _found(_WORKTREE, expand(command, skip))
        if len(found) != len(here) or not all(_all_temp(m.group(2)) for m in found):
            return command
    return _without(command, here, lambda m: m.group(0)[:m.start(1) - m.start()] + "git worktree list")


def _all_temp(args):
    try:
        folders = [w for w in shlex.split(args) if w not in ("-f", "-ff", "--force")]
    except ValueError:
        return False
    return bool(folders) and all(_TEMP.fullmatch(f) and ".." not in f for f in folders)


def _env_reads(command):
    if ".env" not in command:
        return command
    reads = [m for m in _found(_NO_VALUE, command)
             if not m.group("lines") or _a_name_on_every_line(command[:m.start()], m.group("file"))]
    text = _without(command, reads, lambda m: m.group(0)[:m.start("file") - m.start()] + "names")
    held = _found(_CAPTURE, text)
    names = "|".join({m.group("var") or m.group("n2") for m in held})
    if not held or _DUMPS.search(text):
        return text
    rest = _without(text, held, lambda m: " :")
    named, used = re.compile(r"(?<!\w)(?:" + names + r")(?!\w)"), re.compile(r"\$(?:(?:" + names + r")(?!\w)|\{(?:" + names + r")\})")
    if len(named.findall(rest)) != len(used.findall(rest)):  # named other than as $K: K=..., read K, $((K)), ${K:0:9}
        return text
    return rest if all(_stays_here(s, used) for _, s in pieces(rest) if used.search(s)) else text


_MAY_WRITE = re.compile(r">|(?<![\w.-])(?:mv|cp|ln|tee|sed|install|python[0-9.]*|node|perl)(?![\w.-])")


def _a_name_on_every_line(before, word):
    """Whether the .env file the word names is there and each of its lines is NAME=..., a comment or empty."""
    folder = folder_after(before)
    path = os.path.expanduser(word.strip("\"'"))
    if folder is None or "$" in path or (os.path.basename(path) in before and _MAY_WRITE.search(before)):
        return False
    try:
        with open(os.path.join(folder, path), encoding="utf-8", errors="replace") as fh:
            lines = fh.read(1 << 20).splitlines()
    except OSError:
        return False
    return all(re.match(r"\s*(?:$|#|(?:export\s+)?[A-Za-z_][\w.-]*\s*=)", line) for line in lines)


def folder_after(before):
    """The folder the shell is in after the text before a statement, when every cd in it is a plain one that is
    surely run; else None."""
    try:
        folder = os.getcwd()
    except OSError:  # the current folder was deleted
        return None
    if not _MOVES.search(before):
        return folder
    if "(" in before:
        return None
    steps, sign = [], ""  # [what joins it to the step before, the step]
    cuts = pieces(before)
    for i, (at, piece) in enumerate(cuts):
        sign += before[at - 1:at] if at else ""
        if piece or i == len(cuts) - 1:  # && is two cuts with nothing between
            steps.append((sign.strip(";\n") or ";", piece))
            sign = ""
    for i, (sign, piece) in enumerate(steps):
        m = _CD.fullmatch(piece)
        if m:
            after = [s for s, _ in steps[i + 1:]]
            if sign not in (";", "&&") or after[0] not in (";", "&&") or (sign == "&&" and not {"&&", "|"} >= set(after)):
                return None  # cd a & b, cd a || b, false && cd a; b
            folder = os.path.normpath(os.path.join(folder, os.path.expanduser(m.group(1).strip("\"'"))))
            if not os.path.isdir(folder):
                return None
        elif _MOVES.search(piece):
            return None
    return folder


def pieces(text):
    """(start, piece) of text cut at the ; & | ( ) and line ends outside quotes."""
    outside, out, at = _outside(text), [], 0
    for m in re.finditer(r"[;&|()\n]", text):
        if outside(m.start()):
            out.append((at, text[at:m.start()]))
            at = m.end()
    return out + [(at, text[at:])]


def _stays_here(statement, used):
    """Whether a statement that uses the value only tests it, or hands it to a server on this machine."""
    statement = statement[_LEAD.match(statement).end():]
    if "$(" in statement or "`" in statement:
        return False
    if _TESTS.fullmatch(statement):
        return True
    if not re.match(r"curl[ \t]", statement):
        return False
    try:
        words = shlex.split(statement)[1:]
    except ValueError:
        return False
    urls, i = 0, 0
    while i < len(words):
        word, i = words[i], i + 1
        if _CURL_SENDS.fullmatch(word) or _CURL_KEEPS.fullmatch(word):
            if i >= len(words) or words[i].startswith("@") or (_CURL_KEEPS.fullmatch(word) and used.search(words[i])):
                return False
            i += 1
        elif _LOOPBACK.fullmatch(word):
            urls += 1
        elif not _CURL_ALONE.fullmatch(word):
            return False
    return urls > 0
