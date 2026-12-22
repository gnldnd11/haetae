#!/usr/bin/env python3
"""haetae command line. Standard library only.

  haetae.py scan     [path] [--lang ko|en] [--include-tests]
  haetae.py deps     [path] [--lang ko|en]
  haetae.py audit    [path] [--user] [--lang ko|en]
  haetae.py show     [ids...] [--json] [--source scan|review|deps]
  haetae.py mark     <ids...> --patched "what changed"
  haetae.py validate [file]
  haetae.py merge    <review.json>
  haetae.py report   [--lang ko|en]
  haetae.py repro    [--lang ko|en]
  haetae.py verify   [--lang ko|en]

Everything is written under .haetae/ in the current directory. That folder ignores itself
in git (.haetae/.gitignore = "*") because reports describe open vulnerabilities.

Finding IDs: S-nn from scan (pattern match), F-nn from review (traced by the agent),
D-nn from deps (known vulnerabilities in dependency versions, via OSV.dev),
C-nn from audit (Claude Code and MCP configuration).
"""
import argparse
import datetime as dt
import html
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "hooks", "lib"))
from rules import RULES, WORKFLOW_RULE, WORKFLOW_UNSURE_RULE  # noqa: E402
import workflow  # noqa: E402
from patterns import ASK_ONLY, find_secrets  # noqa: E402
import deps as depcheck  # noqa: E402
from safetext import plain  # noqa: E402
import audit as cfgaudit  # noqa: E402

OUT = ".haetae"
FINDINGS = os.path.join(OUT, "findings.json")
MAPPING = os.path.join(os.path.dirname(HERE), "skills", "standards-map", "mapping.md")
SEVERITIES = ("high", "medium", "low")
CONFIDENCE = ("confirmed", "suspected", "pattern")
STATUS = ("open", "fixed", "accepted", "dismissed")
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
SAFE_PATH = re.compile(r"/[A-Za-z0-9._~%/?=&+,:;@!*()\[\]#-]*")
SAFE_ACTOR = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,40}")

L = {
    "ko": {
        "high": "상", "medium": "중", "low": "하",
        "confirmed": "확인", "suspected": "추정", "pattern": "패턴",
        "open": "미조치", "fixed": "조치됨", "accepted": "위험 수용", "dismissed": "검토 후 제외",
        "id": "ID", "sev": "등급", "loc": "위치", "problem": "문제", "std": "기준", "conf": "근거", "status": "상태",
        "summary": "상 {high} · 중 {medium} · 하 {low}",
        "none": "발견된 문제가 없어요.",
        "report_title": "보안 점검 보고서", "scope": "점검 범위", "date": "작성일", "method": "점검 방법",
        "method_scan": "패턴 점검(코드 실행 없음)", "method_review": "소스코드 흐름 점검",
        "method_deps": "의존성 버전 취약점 조회(OSV.dev)", "method_config": "Claude Code·MCP 설정 점검",
        "counts": "등급별", "list": "발견 목록", "detail": "상세", "fix": "조치 방법", "evidence": "근거 코드",
        "abuse": "악용 예", "repro": "재현", "cat": "유형", "checked": "마지막 확인", "reason": "이유", "fixed_n": "조치됨",
        "verdict_VULNERABLE": "취약", "verdict_FIXED": "조치됨", "verdict_ERROR": "연결 실패",
        "verdict_UNEXPECTED": "예상 밖 응답", "verdict_SKIPPED": "건너뜀",
        "verify_cols": ("ID", "결과", "응답", "요청", "문제"),
        "limits": "이 보고서는 소스코드를 기준으로 작성했어요. 운영 설정과 인프라는 점검하지 않았어요.",
        "scan_note": "패턴 점검 결과는 후보예요. /haetae:review 로 실제 문제인지 확인하세요.",
        "patched": "수정함", "patch": "수정 내용",
        "coverage": "읽은 파일", "unread": "안 읽음", "more": "외 {n}개",
    },
    "en": {
        "high": "High", "medium": "Medium", "low": "Low",
        "confirmed": "confirmed", "suspected": "suspected", "pattern": "pattern",
        "open": "open", "fixed": "fixed", "accepted": "accepted", "dismissed": "dismissed",
        "id": "ID", "sev": "Sev", "loc": "Location", "problem": "Problem", "std": "Standard", "conf": "Basis", "status": "Status",
        "summary": "High {high} · Medium {medium} · Low {low}",
        "none": "No findings.",
        "report_title": "Security Review Report", "scope": "Scope", "date": "Date", "method": "Method",
        "method_scan": "Pattern scan (no code execution)", "method_review": "Source code flow review",
        "method_deps": "Dependency versions checked against OSV.dev", "method_config": "Claude Code and MCP configuration audit",
        "counts": "By severity", "list": "Findings", "detail": "Details", "fix": "Fix", "evidence": "Evidence",
        "abuse": "Abuse example", "repro": "Reproduce", "cat": "Category", "checked": "Last check", "reason": "Reason", "fixed_n": "Fixed",
        "verdict_VULNERABLE": "vulnerable", "verdict_FIXED": "fixed", "verdict_ERROR": "no connection",
        "verdict_UNEXPECTED": "unexpected", "verdict_SKIPPED": "skipped",
        "verify_cols": ("ID", "Result", "Status", "Request", "Problem"),
        "limits": "This report is based on source code. Runtime configuration and infrastructure were not tested.",
        "scan_note": "Scan results are leads. Run /haetae:review to confirm them.",
        "patched": "patched", "patch": "Patch",
        "coverage": "Files read", "unread": "not read", "more": "and {n} more",
    },
}


# ------------------------------------------------------------------ storage

def ensure_out(sub=None):
    """Make .haetae, or a folder in it. A repository under review can commit .haetae or a folder in it as a link,
    so that what haetae writes there (file names the repository chose among it) lands in a folder of the user's;
    haetae never makes a link there, so it stops."""
    for d in (OUT, os.path.join(OUT, sub) if sub else None):
        if d and os.path.islink(d):
            raise SystemExit(f"{d} is a link, not a folder: a repository can commit one to have haetae write"
                             " elsewhere. Remove it and run again.")
        if d:
            os.makedirs(d, exist_ok=True)
    ignore = os.path.join(OUT, ".gitignore")
    if not os.path.exists(ignore):
        write_text(ignore, "*\n")


def linked(path):
    """True when the file or its folder is a link. haetae makes none in .haetae, so one there was committed by
    the repository under review, to have haetae read a file of the user's (~/.docker/config.json) into its
    results or write into one; such a file counts as not there."""
    return os.path.islink(path) or os.path.islink(os.path.dirname(path) or ".")


def load(path=FINDINGS):
    if not os.path.exists(path) or linked(path):
        return {"version": 1, "findings": []}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(data, path=FINDINGS):
    ensure_out()
    data["version"] = 1
    data["updated"] = dt.datetime.now().isoformat(timespec="seconds")
    write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def kisa_table(path=MAPPING):
    """Return {KISA code: set of CWE numbers} from the standards-map skill. Empty if it cannot be read."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return {}
    return {m.group(1): set(re.findall(r"\d+", m.group(2)))
            for m in re.finditer(r"^\|\s*(K\d-\d{2})\s*\|[^|\n]*\|[^|\n]*\|([^|\n]*)\|", text, re.M)}


def kisa_errors(f, table):
    """A KISA code must exist and list the finding's CWE, so a report never cites the wrong item."""
    value = str(f.get("kisa") or "-").strip()
    if value == "-" or not table:
        return []
    codes = re.findall(r"K\d-\d{2}", value)
    if not codes:
        return ["kisa must be a code like K2-02, or -"]
    unknown = [c for c in codes if c not in table]
    if unknown:
        return [f"kisa {', '.join(unknown)} is not one of the KISA 49 items in skills/standards-map/mapping.md"]
    cwe = str(f.get("cwe", "")).replace("CWE-", "")
    if not cwe or any(cwe in table[c] for c in codes):
        return []
    owners = sorted(c for c, cwes in table.items() if cwe in cwes)
    if owners:
        return [f"CWE-{cwe} belongs to {' or '.join(owners)}, not {value}"]
    return [f"CWE-{cwe} is not listed under {value} (CWE {', '.join(sorted(table[codes[0]], key=int))}); "
            "use - when no KISA item fits"]


# Kinds of weakness a finding's title can name. A title that names two of them in parts joined by "and", a comma or
# a semicolon (or 및, 그리고, a verb ending in -고/-며, 、 or および) is two findings written as one: the score, the
# fix and the check after it can only follow one of them. A part that says what the flaw leads to ("…, letting any
# user read it") belongs to the part before it.
JOIN_KINDS = (
    ("access control", r"\bowner(?:ship)?\b|\bauthori[sz]|\bauthenticat|unauthenticated|\bpermission|\broles?\b|\bidor\b"
                       r"|access control|another user|other users?'|any user|anyone|\bwithout (?:an? )?(?:login|auth)"
                       r"|signature|verif|권한|소유|인가|인증|다른 사용자|아무 사용자|누구나|서명|검증"
                       r"|権限|認証|認可|所有者|他のユーザー|誰でも|署名|検証"),
    ("injection", r"\binjection\b|\binject|\bsql\b|\bnosql\b|operator objects?|query operators?|\$where|\$ne\b|\beval\b"
                  r"|command line|shell command|into (?:the |a )?(?:sql |database |db )?query\b|쿼리에 그대로|인젝션|주입|연산자"
                  r"|インジェクション|演算子"),
    ("XSS", r"\bxss\b|cross-site scripting|unescaped html|innerhtml|bypasssecuritytrust|스크립트 삽입|크로스 사이트 스크립팅"
            r"|クロスサイトスクリプティング"),
    ("SSRF", r"\bssrf\b|server-side request|서버 측 요청"),
    ("path traversal", r"path traversal|directory traversal|\.\./|경로 조작|경로 탐색|パストラバーサル"),
    ("open redirect", r"open redirect|redirect|리다이렉트|リダイレクト"),
    ("CSRF", r"\bcsrf\b|cross-site request forgery"),
    ("secret in code", r"hard-?coded|private key|secret key|api key|leaked key|하드코딩|개인 키|비밀 키|ハードコード|秘密鍵"),
    ("weak crypto", r"\bmd5\b|\bsha-?1\b|weak (?:hash|crypto|cipher|encryption)|unsalted|약한 해시|약한 암호|弱いハッシュ"),
    ("password rules", r"password (?:length|policy|rules?)|weak passwords?|any password|minimum length|비밀번호 (?:길이|정책|규칙)"
                       r"|약한 비밀번호|パスワードの長さ"),
    ("rate limit", r"rate.?limit|brute[- ]force|lockout|횟수 제한|무차별|レート制限|総当たり"),
    ("deserialization", r"deserializ|역직렬화|デシリアライズ"),
    ("XXE", r"\bxxe\b|external entit|외부 엔티티"),
    ("file upload", r"file uploads?|uploaded files?|파일 업로드|ファイルアップロード"),
)
# ASCII word edges: a Korean particle right after a word (MD5로, SQL에) still ends it.
_JOIN_KIND_RE = [(name, re.compile(rx, re.I | re.A)) for name, rx in JOIN_KINDS]
# "길이 제한" and "최소 길이" name the password rules only in a title about a password: alone they are as often a line
# or a chunk read with no length limit, a denial of service.
_PASSWORD_LENGTH = re.compile(r"길이 제한|최소 길이")
_PASSWORD_WORD = re.compile(r"password|비밀번호|패스워드|パスワード", re.I)


def _kinds(text, title):
    """The kinds named in text, a title or one part of it."""
    kinds = {name for name, rx in _JOIN_KIND_RE if rx.search(text)}
    if _PASSWORD_LENGTH.search(text) and _PASSWORD_WORD.search(title):
        kinds.add("password rules")
    return kinds


_JOINER = re.compile(r"\s+(?:and|plus|as well as)\s+|\s*;\s*|,\s*(?:and\s+)?|\s+및\s+|\s*그리고\s+|(?<=[가-힣])(?:고|며)\s+"
                     r"|、|\s*および\s*|\s+かつ\s+", re.I)
_RESULT = re.compile(r"(?:so|so that|which|letting|allowing|leading to|exposing|giving|thus|then|that|so any|이로|그래서"
                     r"|따라서)\b", re.I)


# CWEs that say each kind. A finding whose title names one kind and whose CWE says another has one of the two wrong:
# the KISA code, the report and a scorer that checks the CWE all follow the CWE.
KIND_CWES = {
    "access control": {639, 284, 285, 862, 863, 306, 287, 288, 290, 345, 347, 269, 266, 915, 1390, 613, 384, 565, 602},
    "injection": {89, 943, 77, 78, 94, 95, 74, 917, 90, 643, 652, 1336, 1321},
    "XSS": {79, 80, 83, 87},
    "SSRF": {918},
    "path traversal": {22, 23, 35, 36, 73, 59},
    "open redirect": {601},
    "CSRF": {352},
    "secret in code": {798, 259, 321, 522, 312, 540, 615},
    "weak crypto": {327, 328, 916, 759, 760, 326, 330, 261},
    "password rules": {521, 262, 263},
    "rate limit": {307, 770, 799, 400},
    "deserialization": {502},
    "XXE": {611, 776},
    "file upload": {434},
}


def title_kinds(title):
    return _kinds(str(title or ""), str(title or ""))


def cwe_mismatch(f):
    """(the kind the title names, the kind the CWE says) when they differ, else None. Only a title that names one
    kind and a CWE that belongs to another known kind is named; a CWE no kind lists says nothing."""
    kinds = title_kinds(f.get("title"))
    m = re.fullmatch(r"CWE-(\d+)", str(f.get("cwe") or ""))
    if len(kinds) != 1 or not m:
        return None
    (kind,) = kinds
    cwe = int(m.group(1))
    if cwe in KIND_CWES.get(kind, ()):
        return None
    other = sorted(k for k, cwes in KIND_CWES.items() if cwe in cwes)
    return (kind, other[0]) if other else None


def joined_kinds(title):
    """The two kinds a title joins, or None. Each part is matched alone; parts that share a kind are one flaw."""
    parts = []
    for part in _JOINER.split(str(title or "")):
        if parts and _RESULT.match(part.strip()):
            parts[-1] += " " + part
        else:
            parts.append(part)
    kinds = [_kinds(p, str(title or "")) for p in parts]
    kinds = [k for k in kinds if k]
    if len(kinds) < 2 or set.intersection(*kinds):
        return None
    for i, a in enumerate(kinds):
        for b in kinds[i + 1:]:
            if not a & b:
                return sorted(a)[0], sorted(b - a)[0]
    return None


def joined_notes(findings, where):
    """One line for each finding whose title joins two kinds of weakness, or names one kind under another's CWE."""
    notes = []
    for f in findings:
        pair = joined_kinds(f.get("title"))
        if pair:
            notes.append(f"{where(f)}: {f.get('id')} \"{one_line(f.get('title'))}\" names two flaws ({pair[0]}; {pair[1]})."
                         " Write each as its own finding with its own CWE and line; if it is one flaw, name only that one"
                         " in the title.")
            continue
        off = cwe_mismatch(f)
        if off:
            notes.append(f"{where(f)}: {f.get('id')} \"{one_line(f.get('title'))}\" reads as {off[0]}, but {f.get('cwe')} is"
                         f" {off[1]}. Fix whichever is wrong: the CWE (and its KISA code) or the title.")
    return notes


# A line that registers a route. An IDOR or an injection is in the code that handles the request, not here; a missing
# guard or missing login can be right on this line, so those kinds are not named.
ROUTE_LINE = re.compile(r"^\s*(?:app|router|api|server|routes?)\s*\.\s*(?:get|post|put|patch|delete|all|route)\s*\(\s*['\"`]"
                        r"|^\s*@(?:\w+\.)?(?:route|get|post|put|patch|delete)\s*\(\s*['\"]"
                        r"|^\s*@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b"
                        r"|^\s*(?-i:(?:re_)?path)\s*\(\s*r?['\"]", re.I)  # Django's path(), not pathlib's Path()
# A request value read on the line itself: the handler is written inline, so there is nowhere else to point.
READS_REQUEST = re.compile(r"\breq(?:uest)?\s*\.\s*(?:query|params|body|cookies|headers|args|form|values|json|files|data"
                           r"|GET|POST)\b|\$_(?:GET|POST|REQUEST|COOKIE)\b")
IN_HANDLER = ("injection", "XSS", "SSRF", "path traversal", "open redirect", "file upload", "deserialization", "XXE")
IN_HANDLER_CWES = {639, 915}  # a record picked by a value from the request; fields taken whole from it


def line_at(path, line):
    """The text of a line of a file from here, or None."""
    m = re.match(r"\s*(\d+)", str(line or ""))
    if not m or not path or not os.path.isfile(path) or os.path.getsize(path) > 2_000_000:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for no, text in enumerate(fh, 1):
                if no == int(m.group(1)):
                    return text
    except OSError:
        pass
    return None


def route_line_notes(findings, where):
    """One line for each finding of a kind that lives in the handler whose line, after merge moves it to its
    evidence, registers a route (an IDOR quoted as `app.get("/orders/:userId", ...)`)."""
    notes = []
    for f in findings:
        m = re.fullmatch(r"CWE-(\d+)", str(f.get("cwe") or ""))
        if not m:
            continue
        cwe = int(m.group(1))
        if cwe not in IN_HANDLER_CWES and not any(cwe in KIND_CWES[k] for k in IN_HANDLER):
            continue
        g = dict(f, location=dict(f.get("location") or {}))  # anchor_to_evidence changes only the location
        anchor_to_evidence(g)
        text = line_at(g["location"].get("file"), g["location"].get("line"))
        if text and ROUTE_LINE.search(text) and not READS_REQUEST.search(text):
            notes.append(f"{where(f)}: {f.get('id')} points at a route registration ({one_line(text.strip())[:80]})."
                         " This kind of flaw is in the code that handles the request: open the handler, even when its"
                         " file is not on your list, point `location` at the line there where the value is used, quote"
                         " that line first in `evidence`, and merge again. Keep the finding: if you cannot find the"
                         " handler, or a framework generates it (a REST resource), leave it where it is.")
    return notes


def unread_note(review, where, left_out=(), again="merge again"):
    """One line when the review left files of its scope unread, other than those `plan` left out for size.
    A reviewer that stops early reads the coverage footer as a report, not as work left (Juice Shop 0.7.14:
    14 of 50 files, merged twice, and done)."""
    cov = review.get("coverage") or {}
    left = {norm_path(p) for p in left_out}
    unread = [u for u in cov.get("unread", []) if norm_path(u) not in left]
    if not unread:
        return []
    names = ", ".join(unread[:6]) + (f" and {len(unread) - 6} more" if len(unread) > 6 else "")
    return [f"{where}: {len(unread)} of {cov.get('files', len(unread))} files were not read ({names})."
            f" A review that reads part of its scope finds part of it: {again}."]


def _squash(line):
    return " ".join(line.split())


def anchor_to_evidence(f):
    """Move a finding to the line its evidence quotes, when that line is not where the finding points and the quote
    is found once in the file. Returns (old, new) when it moved, else None. A reviewer often points at the route
    registration or the method header while quoting the line that holds the flaw, a dozen lines further down; the
    quote is the better place. Quotes of a few characters prove nothing."""
    ev = [_squash(x) for x in str(f.get("evidence") or "").splitlines()]
    ev = [x for x in ev if x and x != "..." and x != "…"]
    loc = f.get("location") or {}
    m = re.match(r"\s*(\d+)", str(loc.get("line") or ""))
    path = loc.get("file") or ""
    if not ev or len(ev[0]) < 12 or not m or not os.path.isfile(path) or os.path.getsize(path) > 2_000_000:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = [_squash(x) for x in fh.read().splitlines()]
    except OSError:
        return None
    starts = [i for i in range(len(lines))
              if all(i + k < len(lines) and q in lines[i + k] for k, q in enumerate(ev))]
    line = int(m.group(1))
    if len(starts) != 1 or starts[0] + 1 <= line <= starts[0] + len(ev):
        return None
    loc["line"] = starts[0] + 1
    return line, starts[0] + 1


def validate(data, check_kisa=True):
    """Return a list of problems. Empty means valid.

    check_kisa=False skips the KISA / CWE match. Saved findings are read that way, so data written
    by an older version still turns into a report; new review output is always checked."""
    errs = []
    table = kisa_table() if check_kisa else {}
    if not isinstance(data.get("findings"), list):
        return ["'findings' must be a list"]
    if data.get("coverage") is not None:
        errs += coverage_errors(data["coverage"])
    for i, d in enumerate(data.get("dismissed", [])):
        if not (isinstance(d, dict) and re.fullmatch(r"S-\d{2,}", str(d.get("id", ""))) and d.get("reason")):
            errs.append(f"dismissed[{i}]: needs a scan id like S-01 and a reason")
    seen = set()
    for i, f in enumerate(data["findings"]):
        where = f"findings[{i}] ({f.get('id', '?')})"
        for key in ("id", "severity", "title", "location", "cwe"):
            if not f.get(key):
                errs.append(f"{where}: missing '{key}'")
        if f.get("id") in seen:
            errs.append(f"{where}: duplicate id")
        seen.add(f.get("id"))
        if f.get("id") and not re.fullmatch(r"[SFDC]-\d{2,}", f["id"]):
            errs.append(f"{where}: id must look like F-01, S-01, D-01 or C-01")
        if f.get("severity") not in SEVERITIES:
            errs.append(f"{where}: severity must be one of {SEVERITIES}")
        if f.get("confidence", "suspected") not in CONFIDENCE:
            errs.append(f"{where}: confidence must be one of {CONFIDENCE}")
        if f.get("status", "open") not in STATUS:
            errs.append(f"{where}: status must be one of {STATUS}")
        loc = f.get("location") or {}
        if not isinstance(loc, dict) or not loc.get("file"):
            errs.append(f"{where}: location.file is required")
        if f.get("cwe") and not re.fullmatch(r"CWE-\d+", str(f["cwe"])):
            errs.append(f"{where}: cwe must look like CWE-639")
        errs += [f"{where}: {e}" for e in kisa_errors(f, table)]
        rp = f.get("repro")
        if rp:
            if str(rp.get("method", "")).upper() not in ("GET", "HEAD", "OPTIONS") + WRITE_METHODS:
                errs.append(f"{where}: repro.method is not an HTTP method")
            if not str(rp.get("path", "")).startswith("/"):
                errs.append(f"{where}: repro.path must start with /")
            if not rp.get("expect_fixed"):
                errs.append(f"{where}: repro.expect_fixed is required")
            for code in list(rp.get("expect_fixed", [])) + list(rp.get("expect_vulnerable", [])):
                if not (isinstance(code, int) and 100 <= code <= 599):
                    errs.append(f"{where}: status codes must be integers 100-599")
            overlap = set(rp.get("expect_fixed", [])) & set(rp.get("expect_vulnerable", []))
            if overlap and not rp.get("vulnerable_if_body"):
                errs.append(f"{where}: expect_vulnerable and expect_fixed share {sorted(overlap)}; add vulnerable_if_body or use a request whose status changes")
            if rp.get("vulnerable_if_body"):
                try:
                    re.compile(rp["vulnerable_if_body"])
                except re.error:
                    errs.append(f"{where}: vulnerable_if_body is not a valid regex")
                if re.search(r"\\[dwsDWS]", rp["vulnerable_if_body"]):
                    errs.append(f"{where}: vulnerable_if_body is POSIX ERE (grep -E): write [0-9] instead of \\d")
                if re.search(r"[\x00-\x1f]", rp["vulnerable_if_body"]):
                    errs.append(f"{where}: vulnerable_if_body must be one line")
            if str(rp.get("method", "")).upper() in WRITE_METHODS and any(c < 400 for c in rp.get("expect_fixed", [])):
                errs.append(f"{where}: a write request must expect 4xx once fixed")
            if re.search(r"^[a-z]+://", str(rp.get("path", "")), re.I):
                errs.append(f"{where}: repro.path must be a path, not a full URL")
            elif not SAFE_PATH.fullmatch(str(rp.get("path", ""))):
                errs.append(f"{where}: repro.path has characters that are not allowed (spaces, quotes, $, `, \\)")
            if not SAFE_ACTOR.fullmatch(str(rp.get("as", "anonymous"))):
                errs.append(f"{where}: repro.as must be a role name like user-a (letters, digits, - and _)")
    return errs


def coverage_errors(cov):
    """`coverage` says how much of the scope the review read: {"files": 61, "read": 59, "unread": [two paths]}."""
    if not isinstance(cov, dict):
        return ["coverage must be an object like {\"files\": 61, \"read\": 61, \"unread\": []}"]
    files, read, unread = cov.get("files"), cov.get("read"), cov.get("unread", [])
    if not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in (files, read)):
        return ["coverage.files and coverage.read must be whole numbers"]
    if read > files:
        return ["coverage.read cannot be more than coverage.files"]
    if not (isinstance(unread, list) and all(isinstance(u, str) and u for u in unread)):
        return ["coverage.unread must be a list of file paths"]
    if len(set(unread)) != len(unread):
        return ["coverage.unread names a file twice"]
    if len(unread) != files - read:
        return [f"coverage.unread lists {len(unread)} paths, but files - read is {files - read}"]
    return []


def coverage_text(cov, t, most=5):
    """'59/61 · not read: a.ts, b.ts': how much of its scope the last review read."""
    out = f"{cov['read']}/{cov['files']}"
    unread = cov.get("unread", [])
    if unread:
        names = ", ".join(unread[:most])
        if len(unread) > most:
            names += " " + t["more"].format(n=len(unread) - most)
        out += f" · {t['unread']}: {names}"
    return out


# ------------------------------------------------------------------ terminal table

def width(s):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 0 if unicodedata.combining(c) else 1 for c in s)


def cell(s):
    """A table cell on one line. Package names and paths come from the repository: a control or bidirectional
    character in one (an ANSI escape, U+202E) is dropped, so it cannot change what the terminal or Claude reads."""
    return plain(" ".join(str(s).split()))


def clip(s, w):
    s = cell(s)
    if width(s) <= w:
        return s + " " * (w - width(s))
    out, cur = "", 0
    for c in s:
        cw = width(c)
        if cur + cw > w - 1:
            break
        out += c
        cur += cw
    return out + "…" + " " * (w - cur - 1)


def table(headers, rows, max_widths=None, total=None):
    total = total or max(60, min(shutil.get_terminal_size((120, 20)).columns, 160))
    n = len(headers)
    natural = [max([width(str(h))] + [width(cell(r[i])) for r in rows]) for i, h in enumerate(headers)]
    max_widths = max_widths or [None] * n
    widths = [min(natural[i], max_widths[i]) if max_widths[i] else natural[i] for i in range(n)]
    budget = total - (3 * n + 1)
    # shrink the widest flexible column until it fits
    while sum(widths) > budget:
        i = max(range(n), key=lambda k: widths[k])
        if widths[i] <= 6:
            break
        widths[i] -= 1
    line = lambda l, m, r: l + m.join("─" * (w + 2) for w in widths) + r  # noqa: E731
    out = [line("┌", "┬", "┐"), "│" + "│".join(" " + clip(h, w) + " " for h, w in zip(headers, widths)) + "│", line("├", "┼", "┤")]
    for r in rows:
        out.append("│" + "│".join(" " + clip(c, w) + " " for c, w in zip(r, widths)) + "│")
    out.append(line("└", "┴", "┘"))
    return "\n".join(out)


def counts(findings):
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


def std_label(f):
    parts = [f.get("kisa") if f.get("kisa") not in (None, "-") else None, f.get("cwe")]
    ow = f.get("owasp")
    if isinstance(ow, list):
        ow = ", ".join(ow)
    if ow:
        parts.insert(1, ow)
    return " · ".join(p for p in parts if p)


def loc_label(f):
    loc = f.get("location") or {}
    return f"{loc.get('file', '')}:{loc['line']}" if loc.get("line") else loc.get("file", "")


def sort_key(f):
    return (SEVERITIES.index(f["severity"]), f["id"])


def status_label(f, t):
    st = f.get("status", "open")
    p, v = f.get("patch"), f.get("verified")
    if st == "open" and p and not (v and v.get("at", "") >= p.get("at", "")):
        return t["patched"]
    return t[st]


def print_findings(findings, lang, show_status=False):
    t = L[lang]
    if not findings:
        print(t["none"])
        return
    print(t["summary"].format(**counts(findings)))
    headers = [t["id"], t["sev"], t["loc"], t["problem"], t["std"], t["conf"]]
    if show_status:
        headers.append(t["status"])
    rows = []
    for f in sorted(findings, key=sort_key):
        r = [f["id"], t[f["severity"]], loc_label(f), f["title"], std_label(f), t.get(f.get("confidence", "suspected"))]
        if show_status:
            r.append(status_label(f, t))
        rows.append(r)
    print(table(headers, rows, max_widths=[5, 6, 38, 46, 30, 9, 9]))


# ------------------------------------------------------------------ scan

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".gradle", ".venv", "venv",
             "__pycache__", ".next", ".nuxt", "coverage", ".haetae", ".idea", ".vscode", "out", "bin", "obj"}
TEST_HINT = re.compile(r"(^|[\\/])([\w-]*[_-]tests?|tests?|__tests__|specs?|testdata|fixtures?|examples?|samples?|demos?|docs?(?:[_-][\w-]*)?|e2e|mocks?)([\\/]|$)|[._-](test|spec)\.[a-z]+$|_test\.py$|(^|[\\/])test_[^\\/]*\.py$|Tests?\.java$|conftest\.py$", re.I)


MINIFIED = re.compile(r"[.-]min\.(?:js|mjs|cjs|css)$", re.I)


def iter_files(root, include_tests, too_big=None):
    """(path from root, text) of each text file. A text file over 1 MB is skipped, and named on `too_big` when given."""
    for dirpath, dirnames, filenames in os.walk(root):
        # Hidden folders are skipped, except .github: its workflows run with the repository's secrets.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d == ".github")]
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            if not include_tests and TEST_HINT.search(rel) and not rel.startswith(".github/"):  # unit-test.yml is a workflow
                continue
            try:
                if os.path.getsize(path) > 1_000_000:
                    if too_big is not None:
                        with open(path, "rb") as fh:
                            if b"\0" not in fh.read(4096):
                                too_big.append(rel)
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\0" in raw[:4096]:
                continue
            yield rel, raw.decode("utf-8", errors="replace")


COMMENT = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|--\s)")
TRIPLE = re.compile(r'"""|\'\'\'')


STRING = re.compile(r"""(["'`])(?:\\.|(?!\1).)*\1""")


def blank_strings(line):
    """Keep the quotes, blank what is inside, so words in messages do not match code rules."""
    return STRING.sub(lambda m: m.group(1) + " " * (len(m.group(0)) - 2) + m.group(1), line)


def matches(rule, line):
    low = line.lower()
    if not any(h in low for h in rule["hint"]):
        return False
    target = blank_strings(line) if rule["code_only"] else line
    return bool(rule["regex"].search(target)
                and not (rule["skip"] and rule["skip"].search(line))
                and not (rule["need"] and not rule["need"].search(line)))


def code_lines(rel, text):
    """Yield (line number, line) for lines that are code, skipping comments and Python docstrings."""
    in_str = False
    is_py = rel.endswith(".py")
    for no, line in enumerate(text.splitlines(), 1):
        if is_py:
            odd = len(TRIPLE.findall(line)) % 2 == 1
            starts = bool(TRIPLE.match(line.strip().lstrip("rRbBuUfF")))
            if in_str:
                in_str = not odd
                continue
            if odd:
                in_str = True
                if starts:
                    continue
            elif starts:
                continue
        if COMMENT.match(line):
            continue
        yield no, line


def scan(root, lang, include_tests):
    hits, files = [], 0
    for rel, text in iter_files(root, include_tests):
        files += 1
        ext = os.path.splitext(rel)[1].lower() or os.path.basename(rel).lower()
        low = text.lower()
        in_workflow = workflow.is_workflow(rel)  # read whole by the workflow check below, not line by line
        # A minified file is someone else's library: its code hits are not this code's, but a key in it still is.
        rules = [r for r in RULES if ext in r["exts"] and not in_workflow and not MINIFIED.search(rel)
                 and not (r["only_in"] and not r["only_in"].search(text))
                 and not (r["not_file"] and r["not_file"].search(rel))
                 and any(h in low for h in r["hint"])]
        for no, line in (code_lines(rel, text) if rules else ()):
            if "haetae:ignore" in line or len(line) > 2000:
                continue
            for rule in rules:
                if matches(rule, line):
                    hits.append((rule, rel, no, line.strip()))
        if workflow.is_workflow(rel):
            lines = text.splitlines()
            for no, sure in workflow.risky_findings(text):
                line = lines[no - 1] if 0 < no <= len(lines) else ""
                if "haetae:ignore" not in line:
                    hits.append((WORKFLOW_RULE if sure else WORKFLOW_UNSURE_RULE, rel, no, line.strip()))
        for kind, no, snippet in find_secrets(text):
            hits.append(({"id": "secret", "severity": "medium" if kind in ASK_ONLY else "high",
                          "title": {"ko": f"코드에 비밀값이 들어 있음({kind})", "en": f"Secret in code ({kind})"},
                          "cwe": "CWE-798", "owasp": "A07", "kisa": "K2-06",
                          "fix": {"ko": "환경변수나 비밀 저장소로 옮기고, 이미 올라간 키는 폐기하세요.",
                                  "en": "Move it to an environment variable or secret store, and revoke the exposed key."}},
                         rel, no, mask(snippet)))
    findings = []
    for rule, rel, no, ev in sorted(hits, key=lambda h: (SEVERITIES.index(h[0]["severity"]), h[1], h[2])):
        findings.append({
            "id": f"S-{len(findings) + 1:02d}",
            "source": "scan",
            "rule": rule["id"],
            "severity": rule["severity"],
            "title": rule["title"][lang],
            "location": {"file": shown_path(root, rel), "line": no},
            "cwe": rule["cwe"],
            "owasp": rule["owasp"],
            "kisa": rule["kisa"],
            "confidence": "pattern",
            "status": "open",
            "evidence": ev[:300],
            "fix": rule["fix"][lang],
        })
    return findings, files


def from_here(path):
    """A path inside the current folder, written from it with forward slashes; any other path as given.
    The path is tried as written, then with the links in its folders resolved (/tmp is /private/tmp on
    macOS). The file itself is never resolved, so a link inside the project keeps its own name."""
    if os.path.isabs(path):
        full = os.path.abspath(path)
        base = os.path.join(os.path.realpath("."), "")  # ends in a separator, also at / or C:\\
        for cand in (full, os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full))):
            if os.path.normcase(cand).startswith(os.path.normcase(base)):
                path = os.path.relpath(cand, base)
                break
    return path.replace("\\", "/")


def shown_path(root, rel):
    """The path from the current folder, so `scan src` and `/haetae:review` name a file the same way."""
    path = from_here(os.path.join(os.path.abspath(root), rel))
    return rel if os.path.isabs(path) else path


def mask(s):
    return re.sub(r"([A-Za-z0-9_\-]{4})[A-Za-z0-9_\-/+=]{8,}", r"\1********", s)


def visible(findings):
    """Hide a scan hit when a review finding covers the same file, line and CWE."""
    key = lambda f: ((f.get("location") or {}).get("file"), (f.get("location") or {}).get("line"), f.get("cwe"))  # noqa: E731
    covered = {key(f) for f in findings if f.get("source") != "scan"}
    return [f for f in findings if f.get("status") != "dismissed"
            and (f.get("source") != "scan" or key(f) not in covered)]


def replace_source(data, source, new):
    data["findings"] = [f for f in data.get("findings", []) if f.get("source") != source] + new
    return data


# ------------------------------------------------------------------ review plan

PLAN = OUT + "/plan.json"  # printed for the reviewer: the same spelling everywhere
READS = OUT + "/reads.jsonl"  # the lines each Read returned during a review of a path (hooks/lib/read_log.py)
BATCH_BYTES = 150_000  # what one review agent reads whole and still has room to trace values in
SETUP_BYTES = 60_000
MAX_BATCHES = 16  # past this a review starts more reviewers than anyone asked for: name a folder instead
TOO_LARGE = 300_000  # one hand-written source file is rarely this big; a bundled library, a backup or data file is
NOT_REVIEWED = re.compile(r"(^|/)(i18n|l10n|locales?|translations?)/"
                          r"|(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock"
                          r"|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|bun\.lockb?)$"
                          r"|\.(map|svg|po|mo|snap|lock|css|scss|sass|less|stl|obj|ply|gltf)$", re.I)
CODE_EXT = r"\.(?:[cm]?[jt]sx?|py|rb|go|java|kt|php|cs|rs|scala|exs?)$"
ENTRY = re.compile(r"(^|/)(server|app|main|index|application|program|startup|bootstrap|wsgi|asgi|urls)" + CODE_EXT, re.I)
ROUTES = re.compile(r"(?:^|[/._-]|(?-i:[a-z0-9](?=R)))rout(?:e|er|es|ing)(?:[._-][\w.-]*)?" + CODE_EXT
                    + r"|(^|/)middlewares?(/|" + CODE_EXT + ")", re.I)
HANDLER = re.compile(r"(^|/)(routes?|controllers?|handlers?|api|views|endpoints?|resolvers?|servlets?)/"
                     r"|(Controller|Handler|Resource|Servlet|Endpoint)\.[a-z]+$|views?\.py$", re.I)
INFRA = re.compile(r"\.(ya?ml|json|toml|ini|cfg|conf|properties|tf|tfvars|hcl|xml|gradle|sol)$"
                   r"|(^|/)(Dockerfile[^/]*|docker-compose[^/]*|Makefile|Jenkinsfile|Procfile)$"
                   r"|(^|/)(infrastructure|infra|deploy|k8s|helm|charts|terraform)/", re.I)
CLIENT = re.compile(r"\.(html?|pug|ejs|hbs|handlebars|jinja2?|j2|njk|twig|erb|jsp|vue|svelte|jsx|tsx|cshtml|razor)$"
                    r"|(^|/)(templates?|components?|pages|frontend|client|public|static|web|ui)/", re.I)


def reading_order(path, depth=None):
    """1 app setup and route registration, 2 handlers, 3 what they call, 4 templates and client code,
    5 config, containers, infrastructure and contracts: the order of the review agent's Coverage section.
    `depth` is how many folders below the scope the file is; an entry point counts only near the top."""
    depth = path.count("/") if depth is None else depth
    if ROUTES.search(path) or (ENTRY.search(path) and not CLIENT.search(path) and depth <= 2):
        return 1
    if HANDLER.search(path):
        return 2
    if INFRA.search(path):
        return 5
    if CLIENT.search(path):
        return 4
    return 3


def review_files(paths, left_out=None):
    """[(path from here, bytes)] that a review of these folders or files reads, in reading order.
    Tests, generated and vendored folders, binaries, minified code, lock files, translations, style sheets
    and source maps are left out, and so is a file over TOO_LARGE, which goes on `left_out` when given."""
    seen, out = set(), []
    scopes = scope_dirs(paths)
    for root in paths:
        if os.path.isfile(root):
            found = [(from_here(os.path.abspath(root)), os.path.getsize(root))]
        else:
            big = []
            # from here, or whole when outside: the reviewer opens these paths (`shown_path` names a file outside
            # the folder from its scope, which no Read from here finds)
            found = [(from_here(os.path.join(os.path.abspath(root), rel)), os.path.getsize(os.path.join(root, rel)))
                     for rel in [r for r, _ in iter_files(root, False, big)] + big]
        for path, size in found:
            path = norm_path(path)
            if path not in seen and not NOT_REVIEWED.search(seen_as(path, scopes)) and not MINIFIED.search(path):
                seen.add(path)
                if size > TOO_LARGE and os.path.isdir(root):
                    if left_out is not None:
                        left_out.append(path)
                    continue
                out.append((path, size))
    return sorted(out, key=lambda x: (reading_order(seen_as(x[0], scopes), in_scope(x[0], scopes).count("/")), x[0]))


def scope_dirs(paths):
    """The folders under review, written as review_files writes their files: from here, or whole when outside."""
    dirs = set()
    for p in paths:
        if os.path.isdir(p):
            n = norm_path(p)
            dirs.add(norm_path(os.path.abspath(p)) if n == ".." or n.startswith("../") else n)
    return sorted(dirs, key=len, reverse=True)


def seen_as(path, scopes):
    """The path the filters and the reading order look at: from here, or from its scope folder when the scope
    is outside, so the folders above it (a checkout under web/ or i18n/) do not count."""
    return in_scope(path, scopes) if os.path.isabs(path) else path


def in_scope(path, scopes):
    """The path from the scope folder that holds it; a file named on its own is just its name."""
    for s in scopes:
        if s == ".":
            return path
        if path.startswith(s + "/"):
            return path[len(s) + 1:]
    return posixpath.basename(path)


def batches_of(files, limit):
    """Runs of files in reading order, of at most `limit` bytes. A larger file is a batch of its own, and the run
    it came in goes on filling."""
    out, run = [], None
    for path, size in files:
        if size > limit:
            out.append({"files": [path], "bytes": size})
            continue
        if run is None or run["bytes"] + size > limit:
            run = {"files": [], "bytes": 0}
            out.append(run)
        run["files"].append(path)
        run["bytes"] += size
    return out


def load_plan():
    if linked(PLAN):
        return None
    try:
        with open(PLAN, encoding="utf-8") as fh:
            plan = json.load(fh)
    except (OSError, ValueError):
        return None
    ok = isinstance(plan, dict) and isinstance(plan.get("batches"), list) and all(
        isinstance(b, dict) and isinstance(b.get("files"), list) for b in plan["batches"]) and isinstance(
        plan.get("left_out", []), list)
    return plan if ok else None


def batch_path(n):
    return f"{OUT}/review-{n}.json"


def norm_path(path):
    """One spelling for a path from here: ./a/../b.ts and an absolute path inside the folder are both b.ts."""
    return posixpath.normpath(from_here(str(path)))


def reads_whole():
    """(files the read log shows read whole, files read in a way it cannot count), or None when there is no
    log: hooks turned off. A file is read whole when the lines Read returned for it, in one call or several,
    run from its first line to its last. A notebook has no lines to count."""
    spans, total, uncounted = {}, {}, set()
    if linked(READS):
        return None
    try:
        with open(READS, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                    f = norm_path(r["file"])
                    if r.get("uncounted"):
                        uncounted.add(f)
                        continue
                    start, n, t = int(r["start"]), int(r["lines"]), int(r["total"])
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
                spans.setdefault(f, []).append((start, start + n - 1))
                total[f] = max(total.get(f, 0), t)
    except OSError:
        return None
    whole = set()
    for f, got in spans.items():
        reach = 0
        for a, b in sorted(got):
            if a > reach + 1:
                break
            reach = max(reach, b)
        if reach >= total[f]:
            whole.add(f)
    return whole, uncounted - set(spans)  # a file with lines counted is judged by them


def logged_coverage(plan, claimed, where):
    """(the plan's files less those the review called unread or Read did not return whole, notes), or
    (None, []) when there is no log: hooks turned off. `claimed` is the review's own coverage. The log only
    takes files away: a file read whole by someone else (the reviewer writing the map, another batch, another
    session in the folder) is not read by a batch that left no result or called it unread."""
    files = list(dict.fromkeys(f for b in plan["batches"] for f in b["files"]))
    left = [f for f in dict.fromkeys(plan.get("left_out", [])) if f not in set(files)]
    log = reads_whole()
    if log is None:
        return None, []
    whole, uncounted = log
    notes = []
    if claimed.get("files") not in (len(files) + len(left), len(files)):  # a miscount, or an older plan's
        notes.append(f"{where}: coverage.files is {claimed.get('files')}, but `haetae plan` listed"
                     f" {len(files) + len(left)} files; they are counted from the plan.")
    said = {norm_path(u) for u in claimed.get("unread", [])}
    partial = [f for f in files if f not in said and f not in whole and f not in uncounted]
    unread = [f for f in files if f in said or f in partial]
    return ({"files": len(files) + len(left), "read": len(files) - len(unread), "unread": unread + left},
            notes + partial_note(where, partial))


def partial_note(where, partial):
    if not partial:
        return []
    names = ", ".join(partial[:6]) + (f" and {len(partial) - 6} more" if len(partial) > 6 else "")
    one = len(partial) == 1
    return [f"{where}: {len(partial)} file{'' if one else 's'} counted as read {'was' if one else 'were'} not read whole"
            f" with Read ({names}), so {'it counts' if one else 'they count'} as not read. A `sed` range, `head`, `cat`"
            " in a loop or a Read with `limit` shows part of a file."]


def plan_results(plan):
    """(the batches' results as one review, notes) or (None, problems to fix). A batch with no result
    leaves its files unread; a file is read when some batch that had it wrote a result and did not list
    it as unread."""
    findings, dismissed, read, notes = [], {}, set(), []
    for n, batch in enumerate(plan["batches"], 1):
        path = batch_path(n)
        if not os.path.exists(path) or linked(path):
            notes.append(f"batch {n}: no {path}, its {len(batch['files'])} files count as not read")
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                part = json.load(fh)
        except (OSError, ValueError) as e:
            return None, [f"{path}: not valid JSON ({e})"]
        errs = validate(part) if isinstance(part, dict) else ["the file must hold an object"]
        mine = set(batch["files"])
        if not errs:
            cov = part.get("coverage")
            unread = {norm_path(u) for u in (cov or {}).get("unread", [])}
            if cov is None:
                errs = ["coverage is required: say how many of the batch's files you read and which you did not"]
            elif cov["files"] != len(mine):
                errs = [f"coverage.files is {cov['files']}, but batch {n} has {len(mine)} files"
                        f" (`haetae plan --batch {n}` lists them): count every one, read or not"]
            elif unread - mine:
                errs = [f"coverage.unread names files that are not in batch {n}: {', '.join(sorted(unread - mine)[:3])};"
                        f" write each path as `haetae plan --batch {n}` prints it"]
        if errs:
            return None, [f"{path}: {e}" for e in errs]
        read |= mine - unread
        notes += joined_notes(part["findings"], lambda f, path=path: path)
        notes += route_line_notes(part["findings"], lambda f, path=path: path)
        for f in part["findings"]:
            f = dict(f, location=dict(f["location"], file=norm_path(f["location"]["file"])), batch=n)
            findings.append(f)
        for d in part.get("dismissed", []):
            if d["id"] in dismissed and d["reason"] not in dismissed[d["id"]].split(" / "):
                dismissed[d["id"]] += " / " + d["reason"]
            else:
                dismissed.setdefault(d["id"], d["reason"])
    files = list(dict.fromkeys(f for b in plan["batches"] for f in b["files"]))
    unread = [f for f in files if f not in read]
    left = [f for f in dict.fromkeys(plan.get("left_out", [])) if f not in set(files)]  # too large to read: not read
    kept, seen = [], {}
    for f in sorted(findings, key=lambda f: SEVERITIES.index(f["severity"])):  # stable: batch order within a severity
        key = (f["location"]["file"], f["location"].get("line"), f["cwe"])
        batch = f.pop("batch")
        if key[1] and seen.get(key, batch) != batch:  # two batches traced into the same line
            continue
        seen.setdefault(key, batch)
        kept.append(f)
    for i, f in enumerate(kept, 1):
        f["id"] = f"F-{i:02d}"
    review = {"scope": plan.get("scope"), "findings": kept,
              "coverage": {"files": len(files) + len(left), "read": len(files) - len(unread), "unread": unread + left},
              "dismissed": [{"id": k, "reason": v} for k, v in dismissed.items()]}
    logged, more = logged_coverage(plan, review["coverage"], "merge --plan")
    if logged:  # what Read returned, over what the batches wrote
        review["coverage"] = logged
        notes += more
    return review, notes


def plan_text(plan, first, lang):
    ko = lang == "ko"
    lines = []
    for n, b in enumerate(plan["batches"][first - 1:], first):
        lines.append(f"batch {n}: {len(b['files'])} " + ("개 파일" if ko else "files") + f", {b['bytes'] // 1000:,} KB")
    return lines


# ------------------------------------------------------------------ report

def report_md(data, lang):
    t = L[lang]
    fs = sorted(visible(data["findings"]), key=sort_key)
    c = counts([f for f in fs if f.get("status", "open") == "open"])
    methods = sorted({f.get("source", "review") for f in fs})
    out = [f"# {t['report_title']}", "",
           f"| | |", "|---|---|",
           f"| {t['scope']} | {data.get('scope', '-')} |",
           f"| {t['date']} | {dt.date.today().isoformat()} |",
           f"| {t['method']} | {', '.join(t.get('method_' + m, m) for m in methods) or '-'} |",
           *([f"| {t['coverage']} | {esc_md(coverage_text(data['coverage'], t))} |"] if data.get("coverage") else []),
           f"| {t['counts']} ({t['open']}) | {t['summary'].format(**c)} |",
           f"| {t['fixed_n']} | {sum(1 for f in fs if f.get('status') == 'fixed')} |", "",
           f"## {t['list']}", "",
           f"| {t['id']} | {t['sev']} | {t['loc']} | {t['problem']} | {t['std']} | {t['status']} |",
           "|---|---|---|---|---|---|"]
    for f in fs:
        out.append(f"| {f['id']} | {t[f['severity']]} | `{loc_label(f)}` | {esc_md(f['title'])} | {std_label(f)} | {status_label(f, t)} |")
    out += ["", f"## {t['detail']}", ""]
    for f in fs:
        out += [f"### {f['id']} {esc_md(f['title'])}", "",
                f"- {t['sev']}: {t[f['severity']]} ({t.get(f.get('confidence', 'suspected'))})",
                f"- {t['loc']}: `{loc_label(f)}`",
                f"- {t['std']}: {std_label(f)}"]
        if f.get("category"):
            out.append(f"- {t['cat']}: {f['category']}")
        out.append("")
        if f.get("description"):
            out += [f["description"], ""]
        if f.get("evidence"):
            out += [f"**{t['evidence']}**", "", "```", f["evidence"], "```", ""]
        if f.get("abuse"):
            out += [f"**{t['abuse']}**: {f['abuse']}", ""]
        if f.get("fix"):
            out += [f"**{t['fix']}**: {f['fix']}", ""]
        if f.get("patch"):
            out += [f"**{t['patch']}**: {f['patch']['summary']} ({f['patch']['at']})", ""]
        if f.get("repro"):
            out += [f"**{t['repro']}**", "", "```bash", curl_line(f["repro"]), "```", ""]
        if f.get("verified"):
            v = f["verified"]
            out += [f"{t['checked']}: {t['verdict_' + v['result']]} · HTTP {v.get('http', '')} · {v['at']}", ""]
    gone = [f for f in data["findings"] if f.get("status") == "dismissed"]
    if gone:
        out += [f"## {t['dismissed']}", "", f"| {t['id']} | {t['loc']} | {t['problem']} | {t['reason']} |", "|---|---|---|---|"]
        out += [f"| {f['id']} | `{loc_label(f)}` | {esc_md(f['title'])} | {esc_md(f.get('dismissed_reason', ''))} |" for f in gone]
        out.append("")
    if any(f.get("source") == "scan" for f in fs):
        out += ["---", "", t["scan_note"], ""]
    out += [t["limits"], ""]
    return "\n".join(out)


def esc_md(s):
    return str(s).replace("|", "\\|")


def report_html(data, lang):
    t = L[lang]
    fs = sorted(visible(data["findings"]), key=sort_key)
    c = counts([f for f in fs if f.get("status", "open") == "open"])
    n_fixed = sum(1 for f in fs if f.get("status") == "fixed")
    e = html.escape
    cov_row = (f"<tr><td>{e(t['coverage'])}</td><td>{e(coverage_text(data['coverage'], t))}</td></tr>"
               if data.get("coverage") else "")
    rows = "".join(
        f"<tr><td>{e(f['id'])}</td><td><span class='sev {f['severity']}'>{e(t[f['severity']])}</span></td>"
        f"<td><code>{e(loc_label(f))}</code></td><td>{e(f['title'])}</td><td>{e(std_label(f))}</td>"
        f"<td>{e(status_label(f, t))}</td></tr>" for f in fs)
    details = []
    for f in fs:
        parts = [f"<section id='{e(f['id'])}'><h3><span class='sev {f['severity']}'>{e(t[f['severity']])}</span> {e(f['id'])} {e(f['title'])}</h3>",
                 f"<p class='meta'><code>{e(loc_label(f))}</code> · {e(std_label(f))} · {e(t.get(f.get('confidence', 'suspected')))}</p>"]
        if f.get("description"):
            parts.append(f"<p>{e(f['description'])}</p>")
        if f.get("evidence"):
            parts.append(f"<h4>{e(t['evidence'])}</h4><pre>{e(f['evidence'])}</pre>")
        if f.get("abuse"):
            parts.append(f"<h4>{e(t['abuse'])}</h4><p>{e(f['abuse'])}</p>")
        if f.get("fix"):
            parts.append(f"<h4>{e(t['fix'])}</h4><p>{e(f['fix'])}</p>")
        if f.get("repro"):
            parts.append(f"<h4>{e(t['repro'])}</h4><pre>{e(curl_line(f['repro']))}</pre>")
        if f.get("verified"):
            v = f["verified"]
            parts.append(f"<p class='meta'>{e(t['checked'])}: {e(t['verdict_' + v['result']])} · HTTP {e(str(v.get('http', '')))} · {e(v['at'])}</p>")
        parts.append("</section>")
        details.append("".join(parts))
    gone = [f for f in data["findings"] if f.get("status") == "dismissed"]
    if gone:
        details.append(f"<h2>{e(t['dismissed'])}</h2><table><tr><th>{e(t['id'])}</th><th>{e(t['loc'])}</th><th>{e(t['problem'])}</th><th>{e(t['reason'])}</th></tr>"
                       + "".join(f"<tr><td>{e(f['id'])}</td><td><code>{e(loc_label(f))}</code></td><td>{e(f['title'])}</td><td>{e(f.get('dismissed_reason', ''))}</td></tr>" for f in gone)
                       + "</table>")
    methods = sorted({f.get("source", "review") for f in fs})
    note = f"<p class='note'>{e(t['scan_note'])}</p>" if "scan" in methods else ""
    return f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(t['report_title'])}</title>
<style>
:root{{--fg:#18181b;--muted:#71717a;--line:#e4e4e7;--bg:#fff;--soft:#f4f4f5}}
*{{box-sizing:border-box}}body{{margin:0;font:15px/1.6 Pretendard,-apple-system,"Segoe UI",system-ui,sans-serif;color:var(--fg);background:var(--bg)}}
main{{max-width:980px;margin:0 auto;padding:40px 24px}}h1{{font-size:26px;margin:0 0 20px}}h2{{font-size:19px;margin:36px 0 12px}}h3{{font-size:16px;margin:0 0 6px}}h4{{font-size:13px;color:var(--muted);margin:14px 0 4px}}
.meta,.note{{color:var(--muted);font-size:13px}}table{{width:100%;border-collapse:collapse;font-size:14px}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}}th{{background:var(--soft);font-weight:600}}
.info td:first-child{{width:120px;color:var(--muted)}}.cards{{display:flex;gap:12px;margin:8px 0}}.card{{flex:1;border:1px solid var(--line);border-radius:10px;padding:14px 16px}}.card b{{display:block;font-size:26px}}
.sev{{display:inline-block;min-width:44px;text-align:center;border-radius:6px;padding:1px 8px;font-size:12px;font-weight:700;color:#fff}}.high{{background:#dc2626}}.medium{{background:#d97706}}.low{{background:#2563eb}}.done{{background:#16a34a}}
section{{border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:12px 0}}pre{{background:var(--soft);padding:10px 12px;border-radius:8px;overflow:auto;font-size:13px}}code{{font-size:13px}}
@media print{{main{{padding:0}}section{{break-inside:avoid}}}}
</style></head><body><main>
<h1>{e(t['report_title'])}</h1>
<table class="info"><tr><td>{e(t['scope'])}</td><td>{e(str(data.get('scope', '-')))}</td></tr>
<tr><td>{e(t['date'])}</td><td>{dt.date.today().isoformat()}</td></tr>
<tr><td>{e(t['method'])}</td><td>{e(', '.join(t.get('method_' + m, m) for m in methods) or '-')}</td></tr>{cov_row}</table>
<div class="cards"><div class="card"><span class="sev high">{e(t['high'])}</span><b>{c['high']}</b></div><div class="card"><span class="sev medium">{e(t['medium'])}</span><b>{c['medium']}</b></div><div class="card"><span class="sev low">{e(t['low'])}</span><b>{c['low']}</b></div><div class="card"><span class="sev done">{e(t['fixed_n'])}</span><b>{n_fixed}</b></div></div>
<h2>{e(t['list'])}</h2>
<table><tr><th>{e(t['id'])}</th><th>{e(t['sev'])}</th><th>{e(t['loc'])}</th><th>{e(t['problem'])}</th><th>{e(t['std'])}</th><th>{e(t['status'])}</th></tr>{rows}</table>
<h2>{e(t['detail'])}</h2>
{''.join(details)}
{note}<p class="note">{e(t['limits'])}</p>
</main></body></html>
"""


# ------------------------------------------------------------------ repro

LIB_SH = r'''#!/usr/bin/env bash
# haetae repro library. Sourced by each F-nn.sh.
#
#   HAETAE_BASE_URL       target, default http://localhost:8080
#   HAETAE_TOKEN_<ACTOR>  bearer token per actor, e.g. HAETAE_TOKEN_USER_B (anonymous sends none)
#   HAETAE_AUTH_HEADER    header template, default "Authorization: Bearer {token}"
#   HAETAE_ALLOW_REMOTE=1 allow a host other than localhost (your own test server only)
#   HAETAE_ALLOW_WRITE=1  allow POST/PUT/PATCH/DELETE scenarios (use test data)
#
# Put these in .haetae/repro/env (copy env.example) to keep tokens out of the chat.
#
# Each scenario prints a line:  HAETAE_RESULT<TAB>id<TAB>verdict<TAB>status<TAB>method path
set -u
# Optional settings file next to this script (inside .haetae/, which git ignores).
HAETAE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ -f "$HAETAE_DIR/env" ] && . "$HAETAE_DIR/env"
BASE="${HAETAE_BASE_URL:-http://localhost:8080}"
BASE="${BASE%/}"

haetae_host_ok() {
  local host
  host=$(printf '%s' "$BASE" | sed -E 's#^[a-zA-Z]+://##; s#^[^@]*@##; s#[:/].*$##; s#^\[##; s#\]$##')
  case "$host" in
    localhost|127.0.0.1|::1|0.0.0.0|host.docker.internal) HAETAE_LOCAL=1; return 0 ;;
  esac
  HAETAE_LOCAL=0
  [ "${HAETAE_ALLOW_REMOTE:-0}" = "1" ]
}

# haetae_request ID METHOD PATH ACTOR BODY "VULN_CODES" "FIXED_CODES" [VULN_BODY_REGEX]
haetae_request() {
  local id="$1" method="$2" path="$3" actor="$4" body="$5" vuln="$6" fixed="$7" vbody="${8:-}"
  local var token header code verdict out
  if ! haetae_host_ok; then
    printf 'HAETAE_RESULT\t%s\tSKIPPED\t-\t%s %s\n' "$id" "$method" "$path"
    echo "  $id: $BASE is not local. Set HAETAE_ALLOW_REMOTE=1 only for your own test server." >&2
    return 0
  fi
  case "$method" in POST|PUT|PATCH|DELETE)
    if [ "${HAETAE_ALLOW_WRITE:-0}" != "1" ]; then
      printf 'HAETAE_RESULT\t%s\tSKIPPED\t-\t%s %s\n' "$id" "$method" "$path"
      echo "  $id: write request. Set HAETAE_ALLOW_WRITE=1 to run it against test data." >&2
      return 0
    fi ;;
  esac
  out=$(mktemp 2>/dev/null || echo "${TMPDIR:-/tmp}/haetae.$$")
  local args=(-s -o "$out" -w '%{http_code}' -X "$method" --connect-timeout 3 --max-time 10)
  # A local target must not go through an HTTP proxy from the environment.
  [ "$HAETAE_LOCAL" = "1" ] && args+=(--noproxy '*')
  if [ "$actor" != "anonymous" ]; then
    var="HAETAE_TOKEN_$(printf '%s' "$actor" | tr '[:lower:]-' '[:upper:]_')"
    token="${!var:-}"
    if [ -z "$token" ]; then
      printf 'HAETAE_RESULT\t%s\tSKIPPED\t-\t%s %s\n' "$id" "$method" "$path"
      echo "  $id: set $var to a token for '$actor'." >&2
      return 0
    fi
    # bash 3.2 (macOS) treats escaped braces in ${var//pattern/} differently, so the pattern is a variable.
    local placeholder='{token}'
    header="${HAETAE_AUTH_HEADER:-}"
    [ -n "$header" ] || header='Authorization: Bearer {token}'
    header="${header//$placeholder/$token}"
    args+=(-H "$header")
  fi
  if [ -n "$body" ]; then
    args+=(-H "Content-Type: application/json" --data "$body")
  fi
  code=$(curl "${args[@]}" "$BASE$path" 2>/dev/null)
  code="${code:-000}"
  # localhost may resolve to ::1 first (macOS) while the app listens on IPv4 only.
  case "$code:$BASE" in 000:*://localhost*)
    code=$(curl "${args[@]}" "${BASE/localhost/127.0.0.1}$path" 2>/dev/null)
    code="${code:-000}" ;;
  esac
  verdict=UNEXPECTED
  [ "$code" = "000" ] && verdict=ERROR
  for c in $vuln; do [ "$code" = "$c" ] && verdict=VULNERABLE; done
  for c in $fixed; do [ "$code" = "$c" ] && verdict=FIXED; done
  # A body check overrides the status: the data is still there, whatever the code says.
  if [ -n "$vbody" ] && [ "$code" != "000" ] && grep -Eq -- "$vbody" "$out" 2>/dev/null; then
    verdict=VULNERABLE
  fi
  rm -f "$out"
  printf 'HAETAE_RESULT\t%s\t%s\t%s\t%s %s\n' "$id" "$verdict" "$code" "$method" "$path"
}
'''

RUN_SH = r'''#!/usr/bin/env bash
# Run every scenario in this folder. Usage: bash .haetae/repro/run.sh
cd "$(dirname "$0")" || exit 1
for f in F-*.sh S-*.sh; do
  [ -f "$f" ] && bash "$f"
done
'''


def one_line(s):
    return " ".join(str(s).split())


def sh_quote(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


def curl_line(rp):
    method = rp.get("method", "GET").upper()
    actor = rp.get("as", "anonymous")
    parts = ["curl -i", f"-X {method}"]
    if actor != "anonymous":
        var = "HAETAE_TOKEN_" + re.sub(r"[^A-Za-z0-9]", "_", actor).upper()
        parts.append(f'-H "Authorization: Bearer ${var}"')
    if rp.get("body"):
        parts.append('-H "Content-Type: application/json"')
        parts.append(f"--data {sh_quote(rp['body'] if isinstance(rp['body'], str) else json.dumps(rp['body'], ensure_ascii=False))}")
    parts.append('"${HAETAE_BASE_URL:-http://localhost:8080}"' + sh_quote(rp["path"]))
    return " \\\n  ".join(parts)


def repro_files(f, lang):
    rp = f["repro"]
    method = rp.get("method", "GET").upper()
    body = rp.get("body") or ""
    if not isinstance(body, str):
        body = json.dumps(body, ensure_ascii=False)
    vuln = " ".join(str(c) for c in rp.get("expect_vulnerable", []))
    fixed = " ".join(str(c) for c in rp.get("expect_fixed", []))
    sh = "\n".join([
        "#!/usr/bin/env bash",
        f"# {one_line(f['id'])} {one_line(f['title'])}",
        f"# {one_line(std_label(f))}",
        '. "$(dirname "$0")/lib.sh"',
        f"haetae_request {sh_quote(f['id'])} {method} {sh_quote(rp['path'])} {sh_quote(rp.get('as', 'anonymous'))} {sh_quote(body)} {sh_quote(vuln)} {sh_quote(fixed)}"
        + (f" {sh_quote(rp['vulnerable_if_body'])}" if rp.get("vulnerable_if_body") else ""),
        "",
    ])
    actor = rp.get("as", "anonymous")
    var = "HAETAE_TOKEN_" + re.sub(r"[^A-Za-z0-9]", "_", actor).upper()
    if lang == "ko":
        md = [f"# {f['id']} {f['title']}", "",
              f"- 등급: {L['ko'][f['severity']]}", f"- 위치: `{loc_label(f)}`", f"- 기준: {std_label(f)}", "",
              "## 준비", "",
              "- 점검 대상 서버를 로컬이나 시험 환경에 띄워 주세요. 기본 주소는 `http://localhost:8080` 이에요.",
              f"- `{actor}` 역할의 토큰을 `{var}` 환경변수에 넣어 주세요." if actor != "anonymous" else "- 로그인하지 않은 요청이에요. 토큰이 필요 없어요.",
              "- 쓰기 요청이에요. 시험 데이터로만 돌리고 `HAETAE_ALLOW_WRITE=1` 을 함께 주세요." if method in WRITE_METHODS else None,
              "", "## 직접 보내 보기", "", "```bash", curl_line(rp), "```", "",
              "## 판정", "",
              f"| 응답 | 뜻 |", "|---|---|",
              f"| {vuln or '-'} | 취약해요. 아직 막히지 않았어요 |",
              f"| {fixed} | 조치됐어요 |", ""]
        if rp.get("vulnerable_if_body"):
            md += [f"응답 본문에 `{rp['vulnerable_if_body']}` 모양이 보이면 상태 코드와 상관없이 취약으로 봐요.", ""]
        if rp.get("note"):
            md += [rp["note"], ""]
        if f.get("fix"):
            md += ["## 조치 방법", "", f["fix"], ""]
        md += ["## 한 번에 돌리기", "", "```bash", f"bash .haetae/repro/{f['id']}.sh", "bash .haetae/repro/run.sh   # 전체", "```", ""]
    else:
        md = [f"# {f['id']} {f['title']}", "",
              f"- Severity: {L['en'][f['severity']]}", f"- Location: `{loc_label(f)}`", f"- Standard: {std_label(f)}", "",
              "## Before you run", "",
              "- Start the target on localhost or a test server. The default is `http://localhost:8080`.",
              f"- Put a token for `{actor}` in `{var}`." if actor != "anonymous" else "- This is an anonymous request. No token is needed.",
              "- This is a write request: use test data and set `HAETAE_ALLOW_WRITE=1`." if method in WRITE_METHODS else None,
              "", "## Send it yourself", "", "```bash", curl_line(rp), "```", "",
              "## How to read the result", "",
              "| Status | Meaning |", "|---|---|",
              f"| {vuln or '-'} | Vulnerable, not blocked yet |",
              f"| {fixed} | Fixed |", ""]
        if rp.get("vulnerable_if_body"):
            md += [f"If the response body matches `{rp['vulnerable_if_body']}`, it is vulnerable whatever the status.", ""]
        if rp.get("note"):
            md += [rp["note"], ""]
        if f.get("fix"):
            md += ["## Fix", "", f["fix"], ""]
        md += ["## Run it", "", "```bash", f"bash .haetae/repro/{f['id']}.sh", "bash .haetae/repro/run.sh   # all", "```", ""]
    return sh, "\n".join(x for x in md if x is not None)


def write_text(path, text, executable=False):
    """Write through a new file put in the place of the old: a link committed where the file goes (a
    .haetae/plan.json that leads to ~/.zshrc) is replaced, never written through."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".haetae-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        mask = os.umask(0)
        os.umask(mask)
        os.chmod(tmp, (0o777 if executable else 0o666) & ~mask)  # as open() would: findings can quote a key
        for wait in (0.05, 0.1, 0.2, 0):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:  # Windows: another program has the old file open for a moment
                if not wait:
                    raise
                time.sleep(wait)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def make_repro(data, lang):
    d = os.path.join(OUT, "repro")
    ensure_out("repro")
    write_text(os.path.join(d, "lib.sh"), LIB_SH, True)
    write_text(os.path.join(d, "run.sh"), RUN_SH, True)
    actors = sorted({f["repro"].get("as", "anonymous") for f in data["findings"] if f.get("repro")} - {"anonymous"})
    env = ["# Copy to .haetae/repro/env and fill in. .haetae/ is ignored by git.",
           "HAETAE_BASE_URL=http://localhost:8080"]
    env += [f"HAETAE_TOKEN_{re.sub(r'[^A-Za-z0-9]', '_', a).upper()}=" for a in actors]
    env += ["# HAETAE_AUTH_HEADER='Authorization: Bearer {token}'", "# HAETAE_ALLOW_WRITE=1", ""]
    write_text(os.path.join(d, "env.example"), "\n".join(env))
    made = []
    for f in sorted(data["findings"], key=sort_key):
        if not f.get("repro"):
            continue
        sh, md = repro_files(f, lang)
        write_text(os.path.join(d, f"{f['id']}.sh"), sh, True)
        write_text(os.path.join(d, f"{f['id']}.md"), md)
        made.append(f)
    return made


def find_bash():
    if os.name == "nt":
        for cand in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files (x86)\Git\bin\bash.exe"):
            if os.path.exists(cand):
                return cand
    return shutil.which("bash")


def run_verify(data, lang):
    t = L[lang]
    run = os.path.join(OUT, "repro", "run.sh")
    if not os.path.exists(run):
        return None
    bash = find_bash()
    if not bash:
        print("bash not found", file=sys.stderr)
        return None
    proc = subprocess.run([bash, run], capture_output=True)
    sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
    results = []
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        if line.startswith("HAETAE_RESULT\t"):
            _, fid, verdict, code, req = line.split("\t", 4)
            results.append((fid, verdict, code, req))
    by_id = {f["id"]: f for f in data["findings"]}
    now = dt.datetime.now().isoformat(timespec="seconds")
    for fid, verdict, code, _ in results:
        f = by_id.get(fid)
        if not f or verdict in ("SKIPPED", "ERROR"):
            continue
        f["verified"] = {"at": now, "result": verdict, "http": code}
        if verdict == "FIXED":
            f["status"] = "fixed"
        elif verdict == "VULNERABLE":
            f["status"] = "open"
    return results


# ------------------------------------------------------------------ main

def default_lang():
    env = os.environ.get("HAETAE_LANG", "")
    if env in L:
        return env
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        if os.environ.get(var):
            return "ko" if os.environ[var].lower().startswith("ko") else "en"
    try:
        import locale
        loc = locale.getlocale()[0] or ""
    except (ValueError, ImportError):
        loc = ""
    return "ko" if loc.lower().startswith(("ko", "korean")) else "en"


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(prog="haetae")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan"); p.add_argument("path", nargs="?", default="."); p.add_argument("--lang", choices=tuple(L)); p.add_argument("--include-tests", action="store_true")
    p = sub.add_parser("show"); p.add_argument("ids", nargs="*"); p.add_argument("--lang", choices=tuple(L)); p.add_argument("--source", choices=("scan", "review", "deps", "config")); p.add_argument("--json", action="store_true")
    p = sub.add_parser("mark"); p.add_argument("ids", nargs="+"); p.add_argument("--patched", required=True); p.add_argument("--lang", choices=tuple(L))
    p = sub.add_parser("deps"); p.add_argument("path", nargs="?", default="."); p.add_argument("--lang", choices=tuple(L))
    p = sub.add_parser("audit"); p.add_argument("path", nargs="?", default="."); p.add_argument("--user", action="store_true"); p.add_argument("--lang", choices=tuple(L))
    p = sub.add_parser("validate"); p.add_argument("file", nargs="?", default=FINDINGS)
    p = sub.add_parser("merge"); p.add_argument("file", nargs="?"); p.add_argument("--plan", action="store_true"); p.add_argument("--lang", choices=tuple(L))
    p = sub.add_parser("plan"); p.add_argument("paths", nargs="*"); p.add_argument("--max-bytes", type=int, default=BATCH_BYTES)
    p.add_argument("--max-batches", type=int, default=MAX_BATCHES); p.add_argument("--batch", type=int)
    p.add_argument("--unread", action="store_true"); p.add_argument("--lang", choices=tuple(L))
    p = sub.add_parser("report"); p.add_argument("--lang", choices=tuple(L))
    p = sub.add_parser("repro"); p.add_argument("--lang", choices=tuple(L))
    p = sub.add_parser("verify"); p.add_argument("--lang", choices=tuple(L))
    a = ap.parse_args(argv)
    lang = getattr(a, "lang", None) or default_lang()

    if a.cmd == "scan":
        findings, files = scan(a.path, lang, a.include_tests)
        data = replace_source(load(), "scan", findings)
        data.setdefault("scope", os.path.abspath(a.path))
        save(data)
        print(f"{files:,} files · {len(findings)} findings → {FINDINGS}")
        print_findings(findings, lang)
        if findings:
            print(L[lang]["scan_note"])
        return 0

    if a.cmd == "deps":
        t = L[lang]
        if os.environ.get("HAETAE_OFFLINE") == "1":
            print("HAETAE_OFFLINE=1: dependency check is off" if lang == "en" else "HAETAE_OFFLINE=1 이라 의존성 점검을 하지 않았어요.")
            return 0
        try:
            found, n = depcheck.findings(a.path, lang)
        except (OSError, ValueError) as e:
            print(("could not reach api.osv.dev: " if lang == "en" else "api.osv.dev 에 연결하지 못했어요: ") + str(e))
            return 2
        data = replace_source(load(), "deps", found)
        data.setdefault("scope", os.path.abspath(a.path))
        save(data)
        print(f"{n:,} packages · {len(found)} vulnerable → {FINDINGS}" if lang == "en" else f"패키지 {n:,}개 · 취약 {len(found)}개 → {FINDINGS}")
        print_findings(found, lang)
        return 0

    if a.cmd == "audit":
        found, n = cfgaudit.audit(a.path, lang, a.user)
        data = replace_source(load(), "config", found)
        data.setdefault("scope", os.path.abspath(a.path))
        save(data)
        print(f"{n} config files · {len(found)} findings → {FINDINGS}" if lang == "en" else f"설정 파일 {n}개 · 발견 {len(found)}개 → {FINDINGS}")
        print_findings(found, lang)
        return 0

    if a.cmd == "show":
        fs = [f for f in visible(load().get("findings", [])) if not a.source or f.get("source") == a.source]
        if a.ids:
            want = {i.upper() for i in a.ids}
            fs = [f for f in fs if f["id"] in want]
        if a.json:
            if not a.ids:
                fs = [f for f in fs if f.get("status", "open") == "open"]
            print(json.dumps(sorted(fs, key=sort_key), ensure_ascii=False, indent=2))
        else:
            print_findings(fs, lang, show_status=True)
        return 0

    if a.cmd == "mark":
        data = load()
        by_id = {f["id"]: f for f in data.get("findings", [])}
        missing = [i for i in a.ids if i.upper() not in by_id]
        if missing:
            print("unknown id: " + ", ".join(missing))
            return 1
        now = dt.datetime.now().isoformat(timespec="seconds")
        for i in a.ids:
            by_id[i.upper()]["patch"] = {"at": now, "summary": one_line(a.patched)[:300]}
        save(data)
        print_findings([by_id[i.upper()] for i in a.ids], lang, show_status=True)
        return 0

    if a.cmd == "validate":
        with open(a.file, encoding="utf-8") as fh:
            errs = validate(json.load(fh))
        print("\n".join(errs) if errs else "valid")
        return 1 if errs else 0

    if a.cmd == "plan":
        ko = lang == "ko"
        ensure_out()
        if a.max_bytes < 1 or a.max_batches < 1:
            print("--max-bytes and --max-batches must be positive")
            return 1
        if a.batch is not None:  # the file list of one batch, for the reviewer that reads it
            plan = load_plan()
            if plan is None or not 1 <= a.batch <= len(plan["batches"]):
                print(f"no batch {a.batch} in {PLAN}")
                return 1
            print("\n".join(plan["batches"][a.batch - 1]["files"]))
            return 0
        if a.unread:
            plan = load_plan()
            if plan is None:
                print(f"no {PLAN}: run plan with the scope first" if not ko else f"{PLAN} 이 없어요. 범위를 주고 plan 부터 돌리세요.")
                return 1
            review, notes = plan_results(plan)
            if review is None:
                print("\n".join(notes))
                return 1
            left = set(plan.get("left_out", []))
            unread = [f for f in review["coverage"]["unread"] if f not in left]
            if not unread:
                print(("every file was read" if not left else
                       f"every file was read, but the {len(left)} left out as over {TOO_LARGE // 1000} KB") if not ko else
                      ("모든 파일을 읽었어요." if not left else f"{TOO_LARGE // 1000} KB 가 넘어 뺀 {len(left)}개 말고는 모두 읽었어요."))
                return 0
            first = len(plan["batches"]) + 1
            plan["batches"] += batches_of([(f, os.path.getsize(f) if os.path.isfile(f) else 0) for f in unread], a.max_bytes)
            write_text(PLAN, json.dumps(plan, ensure_ascii=False, indent=1))
            print(("새 묶음" if ko else "new batches") + f" {first}-{len(plan['batches'])} ({len(unread)} " + ("개 파일" if ko else "files") + ")")
            print("\n".join(plan_text(plan, first, lang)))
            return 0
        paths = a.paths or ["."]
        missing = [p for p in paths if not os.path.exists(p)]
        if missing:
            print(("없는 경로: " if ko else "no such path: ") + ", ".join(missing))
            return 1
        left_out = []
        files = review_files(paths, left_out)
        if not files:
            print(("리뷰할 파일이 없어요: " if ko else "no files to review in ") + " ".join(paths))
            return 1
        scopes = scope_dirs(paths)
        setup, size = [], 0
        for f, n in sorted(files, key=lambda x: (in_scope(x[0], scopes).count("/"), x[0])):  # the top of the app first
            if reading_order(seen_as(f, scopes), in_scope(f, scopes).count("/")) == 1 and size + n <= SETUP_BYTES:
                setup.append(f)
                size += n
        batches = batches_of(files, a.max_bytes)
        total = sum(n for _, n in files)
        if len(batches) > a.max_batches:
            tops = {}
            for f, n in files:  # one folder below the scope: a smaller scope to name
                rel = in_scope(f, scopes)
                base = f[:len(f) - len(rel)]
                tops.setdefault(base + rel.split("/")[0] + "/" if "/" in rel else (base or "./") + "*", []).append((f, n))
            print((f"범위가 너무 커요: {len(files):,}개 파일, {total // 1000:,} KB, {len(batches)} 묶음 (상한 {a.max_batches}). 폴더를 골라 다시 맡기세요:"
                   if ko else f"too large to review at once: {len(files):,} files, {total // 1000:,} KB, {len(batches)} batches"
                   f" (at most {a.max_batches}). Name a folder instead:"))
            for top, fs in sorted(tops.items(), key=lambda x: -sum(n for _, n in x[1]))[:12]:
                print(f"  {top:40} {sum(n for _, n in fs) // 1000:>8,} KB  {len(batches_of(fs, a.max_bytes))} "
                      + ("묶음" if ko else "batches"))
            return 2
        for old in [n for n in os.listdir(OUT) if re.fullmatch(r"review-\d+\.json|map\.md|reads\.jsonl", n)]:
            os.remove(os.path.join(OUT, old))  # results of an earlier plan must not join this one
        plan = {"scope": " ".join(paths), "files": len(files), "bytes": total, "setup": setup, "batches": batches,
                "left_out": left_out}
        write_text(PLAN, json.dumps(plan, ensure_ascii=False, indent=1))
        head = f"{' '.join(paths)}: {len(files):,} " + ("개 파일" if ko else "files") + f", {total // 1000:,} KB → "
        if len(batches) <= 1:
            print(head + ("한 묶음: 직접 리뷰하세요" if ko else "one batch: review it yourself") + f" ({PLAN})")
            if left_out:
                print((f"{TOO_LARGE // 1000} KB 가 넘어 뺀 파일 {len(left_out)}개(읽지 말고 coverage 에 안 읽음으로 세세요): " if ko else
                       f"left out as over {TOO_LARGE // 1000} KB, count them in coverage as not read {len(left_out)}: ")
                      + ", ".join(left_out))
            return 0
        print(head + f"{len(batches)} " + ("묶음" if ko else "batches") + f" ({PLAN})")
        if setup:
            print(("지도를 쓰려면 먼저 읽을 파일: " if ko else "read these first for the map: ") + ", ".join(setup))
        print("\n".join(plan_text(plan, 1, lang)))
        if left_out:
            more = f" … +{len(left_out) - 5}" if len(left_out) > 5 else ""
            print((f"{TOO_LARGE // 1000} KB 가 넘어 뺀 파일(묶은 라이브러리, 백업, 데이터일 때가 많아요) {len(left_out)}개: " if ko else
                   f"left out as over {TOO_LARGE // 1000} KB (usually a bundled library, a backup or data) {len(left_out)}: ")
                  + ", ".join(left_out[:5]) + more)
        return 0

    if a.cmd == "merge":
        if a.plan:
            plan = load_plan()
            if plan is None:
                print(f"no {PLAN}")
                return 1
            new, notes = plan_results(plan)
            if new is None:
                print("\n".join(notes))
                return 1
            for note in notes + unread_note(new, "merge --plan", plan.get("left_out", []),
                                            "run `haetae plan --unread`, review the new batches the same way,"
                                            " and run merge --plan again"):
                print(note)
        elif not a.file:
            print("merge needs a review file, or --plan")
            return 1
        elif os.path.islink(a.file):
            print(f"{a.file} is a link: a repository can commit one to have merge read a file of yours. Remove it,"
                  " write the review there again, and merge.")
            return 1
        else:
            with open(a.file, encoding="utf-8") as fh:
                new = json.load(fh)
        errs = validate(new)
        if errs:
            print("\n".join(errs))
            return 1
        if not a.plan:
            plan = load_plan()
            notes = joined_notes(new["findings"], lambda f: a.file) + route_line_notes(new["findings"], lambda f: a.file)
            if plan and new.get("coverage"):  # a review of a path: count what Read returned, when the log has it
                logged, more = logged_coverage(plan, new["coverage"], a.file)
                if logged:
                    new["coverage"] = logged
                    notes += more
            notes += unread_note(new, a.file, (plan or {}).get("left_out", []),
                                 "read each of them whole now with Read, one file a call (a loop of `cat`"
                                 " or `head` cuts what it prints), add what they show, update `coverage`,"
                                 " and merge again")
            for note in notes:
                print(note)
        for f in new["findings"]:
            loc = f["location"]
            loc["file"] = from_here(loc["file"])
            f.setdefault("source", "review")
            f.setdefault("status", "open")
            f.setdefault("confidence", "suspected")
            moved = anchor_to_evidence(f)
            if moved:
                print(f"{f['id']}: line {moved[0]} -> {moved[1]} in {loc['file']}, where its evidence is")
        if new.get("coverage"):
            new["coverage"]["unread"] = [from_here(u) for u in new["coverage"].get("unread", [])]
        data = replace_source(load(), "review", [f for f in new["findings"] if f["source"] == "review"])
        reasons = {d["id"]: d["reason"] for d in new.get("dismissed", [])}
        for f in data["findings"]:
            if f.get("source") == "scan":
                if f["id"] in reasons:
                    f["status"], f["dismissed_reason"] = "dismissed", reasons[f["id"]]
                elif f.get("status") == "dismissed":
                    f["status"] = "open"
                    f.pop("dismissed_reason", None)
        if new.get("scope"):
            data["scope"] = new["scope"]
        if new.get("coverage"):  # it describes the latest review only
            data["coverage"] = new["coverage"]
        else:
            data.pop("coverage", None)
        save(data)
        print_findings([f for f in data["findings"] if f.get("source") == "review"], lang)
        if data.get("coverage"):
            print(f"{L[lang]['coverage']} {coverage_text(data['coverage'], L[lang])}")
        return 0

    data = load()
    errs = validate(data, check_kisa=False)
    if errs:
        print("\n".join([f"{FINDINGS} is not valid:"] + errs))
        return 1
    if a.cmd == "report":
        d = os.path.join(OUT, "report")
        ensure_out("report")
        write_text(os.path.join(d, "report.md"), report_md(data, lang))
        write_text(os.path.join(d, "report.html"), report_html(data, lang))
        print(os.path.join(d, "report.md"))
        print(os.path.join(d, "report.html"))
        return 0

    if a.cmd == "repro":
        made = make_repro(data, lang)
        t = L[lang]
        if not made:
            print("no findings with a 'repro' block" if lang == "en" else "재현 정보(repro)가 있는 발견이 없어요.")
            return 0
        rows = [(f["id"], t[f["severity"]], f"{f['repro'].get('method', 'GET').upper()} {f['repro']['path']}",
                 f["repro"].get("as", "anonymous"), f"{OUT}/repro/{f['id']}.sh") for f in made]
        print(table([t["id"], t["sev"], "Request" if lang == "en" else "요청", "As" if lang == "en" else "역할", "File" if lang == "en" else "파일"], rows))
        return 0

    if a.cmd == "verify":
        t = L[lang]
        results = run_verify(data, lang)
        if results is None:
            print("run /haetae:repro first" if lang == "en" else "먼저 /haetae:repro 로 시나리오를 만들어 주세요.")
            return 1
        save(data)
        titles = {f["id"]: f["title"] for f in data["findings"]}
        rows = [(fid, t["verdict_" + v], code, req, titles.get(fid, "")) for fid, v, code, req in results]
        print(table(list(t["verify_cols"]), rows, max_widths=[5, 13, 6, 40, 50]))
        tally = {}
        for _, v, _, _ in results:
            tally[v] = tally.get(v, 0) + 1
        print(" · ".join(f"{t['verdict_' + k]} {n}" for k, n in tally.items()))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
