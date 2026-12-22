"""Words of the dependency notice: the user's language, the short notice for the user, the context for Claude.

The user's notice is a systemMessage: a header line, at most SHOW package lines (new ones first) and a pointer
to /haetae:deps. Claude's context is in English like the rest of haetae's notes and lists up to TELL lines.
Package names, versions and paths come from files anyone can commit, and labels from OSV.dev: each goes through
safetext before it is put in a message.
"""
import os
import re

from hookio import folders_up, read_file
from safetext import plain, token

SHOW = 3
TELL = 15
NAME_CHARS, VERSION_CHARS, PATH_CHARS = 100, 60, 160
HANGUL_WORD = re.compile(r"\S*[가-힣]\S*")
LATIN_WORD = re.compile(r"\b[A-Za-z][A-Za-z'-]+\b")

WORDS = {
    "en": {"new": "[new] ", "malicious": "malicious package", "high": "high", "medium": "medium", "low": "low",
           "more_ids": "{label} and {n} more", "fixed": "fixed in {v}", "nofix": "no fixed version yet", "remove": "remove it"},
    "ko": {"new": "[신규] ", "malicious": "악성 패키지", "high": "등급 상", "medium": "등급 중", "low": "등급 하",
           "more_ids": "{label} 외 {n}건", "fixed": "수정 버전 {v}", "nofix": "수정 버전 없음", "remove": "바로 삭제"},
}


# ------------------------------------------------------------------ language


def mostly_hangul(text):
    """More words with Hangul than Latin words. Korean CLAUDE.md files with code in them sit at 0.67 to 0.84."""
    return len(HANGUL_WORD.findall(text)) > len(LATIN_WORD.findall(text))


def instruction_files(root, home):
    """CLAUDE.md files Claude Code loads for this project: the folder and those above it, then the user's own."""
    for d in folders_up(root, home):
        for name in ("CLAUDE.md", os.path.join(".claude", "CLAUDE.md"), "CLAUDE.local.md"):
            yield os.path.join(d, name)
    yield os.path.join(home, ".claude", "CLAUDE.md")


def language(root, home=None):
    """HAETAE_LANG (ko or en) first; else Korean when a CLAUDE.md of the project or the user is mostly Hangul."""
    env = os.environ.get("HAETAE_LANG", "").lower()
    if env in WORDS:
        return env
    for path in instruction_files(root, home or os.path.expanduser("~")):
        text = read_file(path, 200_000)
        if text and mostly_hangul(text):
            return "ko"
    return "en"


def age_text(seconds, lang):
    m, h, d = int(seconds // 60), int(seconds // 3600), int(seconds // 86400)
    if lang == "ko":
        return "%d분" % max(m, 1) if h < 1 else "%d시간" % h if h < 48 else "%d일" % d
    return "%d min" % max(m, 1) if h < 1 else "%d h" % h if h < 48 else "%d days" % d


# ------------------------------------------------------------------ lines


def line(it, lang, where=False):
    """- [new] lodash 4.17.20: high, CVE-2021-23337 and 2 more, fixed in 4.17.21. where adds (npm, its file)."""
    w = WORDS[lang]
    label, target = token(it["label"]), token(it["target"] or "")
    ids = label if it["count"] < 2 else w["more_ids"].format(label=label, n=it["count"] - 1)
    if it["severity"] == "malicious":
        fix = w["remove"]
    else:
        fix = w["fixed"].format(v=target) if target else w["nofix"]
    pkg = "%s %s" % (plain(it["name"], NAME_CHARS), plain(it["version"], VERSION_CHARS))
    if where:
        pkg += " (%s, %s)" % (plain(it["eco"], NAME_CHARS), plain(it["file"], PATH_CHARS))
    return "- %s%s: %s, %s, %s" % (w["new"] if it["new"] else "", pkg, w[it["severity"]], ids, fix)


def _lines(items, lang, limit):
    out = [line(it, lang) for it in items[:limit]]
    rest = len(items) - limit
    return out, rest


def session_message(notice, lang):
    """The user's notice at session start, or None when nothing is vulnerable."""
    items, n, k = notice.items, len(notice.items), notice.new
    if not items:
        return None
    if lang == "ko":
        head = "haetae: 사용 중인 의존성 버전 %d개에 알려진 취약점이 있어요." % n
        head += " 이 중 %d개는 지난 점검 뒤 새로 확인됐어요." % k if k else ""
    else:
        head = "haetae: %d dependency version%s in use %s known vulnerabilities" % (n, "" if n == 1 else "s", "has" if n == 1 else "have")
        head += ", %d new since the last check." % k if k else "."
    head += _old_result(notice, lang)
    body, rest = _lines(items, lang, SHOW)
    return "\n".join([head] + body + [_tail(rest, lang)])


def _old_result(notice, lang):
    """Why the items come from an earlier check, and how old it is. "" when they are from this run."""
    if notice.age is None:
        return ""
    age = age_text(notice.age, lang)
    if lang == "ko":
        return (" %s 전 점검 결과예요. 새 점검은 백그라운드에서 이어서 해요." % age if notice.pending
                else " 최근 OSV.dev 에 연결하지 못해 %s 전 점검 결과를 보여 드려요." % age)
    return (" This is the check from %s ago; a new one is running in the background." % age if notice.pending
            else " OSV.dev could not be reached recently; this is the check from %s ago." % age)


def file_message(rel, items, lang):
    """The user's notice after a lockfile or manifest changed, for package versions not reported before."""
    n, rel = len(items), plain(rel, PATH_CHARS)
    if lang == "ko":
        head = "haetae: %s 에서 알려진 취약점이 있는 의존성 버전 %d개가 새로 확인됐어요." % (rel, n)
    else:
        head = "haetae: %s now has %d dependency version%s with known vulnerabilities not reported before." % (rel, n, "" if n == 1 else "s")
    body, rest = _lines(items, lang, SHOW)
    return "\n".join([head] + body + [_tail(rest, lang)])


def _tail(rest, lang):
    if lang == "ko":
        return ("외 %d개. " % rest if rest > 0 else "") + "전체 표는 /haetae:deps 로 볼 수 있어요."
    return ("And %d more. " % rest if rest > 0 else "") + "Run /haetae:deps for the full table."


def session_context(notice, shown):
    """What Claude is told. shown: the user got the short notice in this run (not after /clear or compaction)."""
    items = notice.items
    if not items:
        return None
    n, k = len(items), notice.new
    head = "haetae checked this project's dependency versions against OSV.dev at session start: %d of %d package versions have known vulnerabilities" % (n, notice.packages)
    head += (", %d of them new since the previous check." % k) if k else "."
    head += _old_result(notice, "en")
    body = [line(it, "en", where=True) for it in items[:TELL]] + (["And %d more." % (n - TELL)] if n > TELL else [])
    if notice.cut:
        body.append("The search stopped early in this large folder, so the list may be partial; /haetae:deps <subfolder> checks one project fully.")
    told = ("The user saw a short notice of this. In your first reply, mention it in one or two sentences, in the user's language."
            if shown else "The user was told about this at the start of the session; bring it up again only when dependencies come up.")
    return "\n".join([head] + body + [
        told + " /haetae:deps shows the full table with D-xx ids, and /haetae:fix D-xx then updates the manifests."
        " Do not install or upgrade packages yourself: the user updates the lockfile with their own install command."])
