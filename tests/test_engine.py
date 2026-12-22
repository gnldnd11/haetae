"""Tests for scripts/haetae.py: rules, table, validation, report, repro and verify.

Run: python -m unittest discover tests
The end-to-end test starts examples/vulnerable-app on a free local port and needs bash and curl.
"""
import contextlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import haetae  # noqa: E402
from rules import RULES, WORKFLOW_RULE, WORKFLOW_UNSURE_RULE  # noqa: E402
from rule_corpus import CASES  # noqa: E402

APP = os.path.join(ROOT, "examples", "vulnerable-app")
REVIEW = os.path.join(APP, "findings.review.json")
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6q7R8"


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def run(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = haetae.main(list(argv))
    return rc, buf.getvalue()


class InTempDir(unittest.TestCase):
    def setUp(self):
        self.old = os.getcwd()
        self.dir = tempfile.mkdtemp(prefix="haetae-")
        os.chdir(self.dir)

    def tearDown(self):
        os.chdir(self.old)
        shutil.rmtree(self.dir, ignore_errors=True)


class Rules(unittest.TestCase):
    def test_every_rule_has_metadata(self):
        ids = set()
        for r in RULES:
            self.assertNotIn(r["id"], ids)
            ids.add(r["id"])
            self.assertIn(r["severity"], haetae.SEVERITIES)
            self.assertRegex(r["cwe"], r"^CWE-\d+$")
            self.assertTrue(r["title"]["ko"] and r["title"]["en"] and r["fix"]["ko"] and r["fix"]["en"])

    def test_kisa_matches_cwe(self):
        table = haetae.kisa_table()
        self.assertEqual(len(table), 49)
        for r in RULES + [WORKFLOW_RULE, WORKFLOW_UNSURE_RULE]:
            with self.subTest(r["id"]):
                self.assertEqual(haetae.kisa_errors(r, table), [])

    def test_hints_cover_every_positive_case(self):
        by_id = {r["id"]: r for r in RULES}
        for rid, _, line, want in CASES:
            if want:
                with self.subTest(rule=rid, line=line):
                    self.assertTrue(any(h in line.lower() for h in by_id[rid]["hint"]))

    def test_every_rule_has_cases(self):
        covered = {c[0] for c in CASES}
        self.assertEqual(set(r["id"] for r in RULES) - covered, set())

    def test_cases(self):
        by_id = {r["id"]: r for r in RULES}
        for rid, ext, line, want in CASES:
            with self.subTest(rule=rid, line=line):
                r = by_id[rid]
                self.assertIn(ext, r["exts"])
                self.assertEqual(haetae.matches(r, line), want)


class Table(unittest.TestCase):
    def test_korean_width_keeps_borders_aligned(self):
        out = haetae.table(["ID", "문제"], [["F-01", "다른 사용자의 주문을 볼 수 있음"], ["F-02", "short"]], total=80)
        widths = {haetae.width(line) for line in out.splitlines()}
        self.assertEqual(len(widths), 1, out)

    def test_clipped_to_terminal(self):
        out = haetae.table(["A", "B"], [["x" * 200, "가" * 200]], total=70)
        self.assertTrue(all(haetae.width(line) <= 70 for line in out.splitlines()), out)
        self.assertIn("…", out)


# What a review writes for each F-nn beyond the basics (haetae.REVIEW_FIELDS)
TOLD = {"impact": "Any user reads another user's record.", "verify": "GET /api/x/1 as user-b returns 404."}


def finding(**over):
    f = {"id": "F-01", "severity": "high", "title": "t", "location": {"file": "a.py", "line": 1}, "cwe": "CWE-639", **TOLD,
         "repro": {"method": "GET", "path": "/api/x/1", "as": "user-a", "expect_vulnerable": [200], "expect_fixed": [404]}}
    f.update(over)
    return {"findings": [f]}


# Titles that join two flaws, and titles of one flaw that look like it. The first is the Juice Shop finding that held
# forgedReview and noSqlReviews in 0.6.11; the second is the example in agents/security-reviewer.md.
JOINED_TITLES = [
    "Review update has no ownership check and accepts operator objects as _id",
    "Any user can delete any comment, and the comment id goes into the query unescaped",
    "Passwords are hashed with MD5 and any password length is accepted",
    "Hard-coded JWT key and missing signature verification on tokens",
    "Search builds SQL from input; results render unescaped HTML (XSS)",
    "Login has no rate limit and SQL injection in the username",
    "리뷰 수정에 소유자 검사가 없고 _id에 연산자 객체를 받음",
    "댓글 삭제에 권한 검사가 없으며 댓글 id가 SQL 쿼리에 그대로 들어감",
    "비밀번호를 MD5로 저장하고 길이 제한도 없음",
    "レビュー更新に所有者チェックがなく、_id に演算子オブジェクトを受け付ける",
]
ONE_FLAW_TITLES = [
    "Any user can read another user's order, card number included",
    "Search keyword goes straight into SQL, letting any user read every order",
    "Admin routes have no authentication and no role check",
    "SQL injection in search and in the sort parameter",
    "JWT is decoded without verification, so anyone can act as another user",
    "Login accepts any password length, and common passwords",
    "No rate limit on password reset; security answers can be brute-forced",
    "Basket ID from the request is trusted, so any user can view and change another user's basket",
    "NoSQL operator injection in order tracking and review lookup",
    "Anyone can upload any file type and it is served as HTML",
    "Metrics endpoint reachable without login and exposes process data",
    "Open redirect: the allowlist check matches any URL that contains an allowed one",
    "관리자 API에 인증과 권한 검사가 없음",
    "로그인 실패 횟수 제한이 없고 계정 잠금도 없음",
    "JWT를 서명 검증 없이 읽어서 누구나 다른 사용자로 행세할 수 있음",
    "파일 이름으로 경로 조작이 가능해 서버의 아무 파일이나 읽음",
    "검색어가 SQL에 그대로 들어감",
]


# (title, CWE): the title names one kind of flaw and the CWE another, or they agree
MISMATCHED = [("Search keyword goes straight into SQL", "CWE-639"), ("Any user can read another user's order", "CWE-89"),
              ("Product description is rendered as trusted HTML (XSS)", "CWE-94"), ("Passwords are hashed with MD5", "CWE-521"),
              ("검색어가 SQL에 그대로 들어감", "CWE-862"), ("비밀번호 최소 길이 검사가 없음", "CWE-770")]
MATCHED = [("Search keyword goes straight into SQL", "CWE-89"), ("Login accepts any password length", "CWE-521"),
           ("JWT key hard-coded in the source", "CWE-321"), ("Passkey login ignores the verification result", "CWE-347"),
           ("Role taken from the request at registration", "CWE-915"),
           # a CWE no kind lists, and a title with two kinds in one part, say nothing
           ("Logout redirects to any URL (open redirect)", "CWE-20"),
           ("Search keyword goes straight into SQL, letting any user read every order", "CWE-89"),
           # a length limit with no password near it is a denial of service, not the password rules
           ("청크 크기 줄을 길이 제한 없이 읽음", "CWE-770"), ("헤더 수에 최소 길이 검사가 없어 메모리를 다 씀", "CWE-789")]


class TitleCwe(unittest.TestCase):
    def test_mismatched(self):
        for t, c in MISMATCHED:
            self.assertTrue(haetae.cwe_mismatch({"title": t, "cwe": c}), (t, c))

    def test_matched(self):
        cases = MATCHED[:]
        for name in ("findings.review.json", "findings.review.en.json"):
            cases += [(f["title"], f["cwe"]) for f in json.loads(read(os.path.join(APP, name)))["findings"]]
        for t, c in cases:
            self.assertIsNone(haetae.cwe_mismatch({"title": t, "cwe": c}), (t, c))


class JoinedTitles(unittest.TestCase):
    def test_joined(self):
        for t in JOINED_TITLES:
            self.assertTrue(haetae.joined_kinds(t), t)

    def test_one_flaw(self):
        titles = ONE_FLAW_TITLES[:]
        for name in ("findings.review.json", "findings.review.en.json"):
            titles += [f["title"] for f in json.loads(read(os.path.join(APP, name)))["findings"]]
        for t in titles:
            self.assertIsNone(haetae.joined_kinds(t), t)


class Validate(unittest.TestCase):
    def test_example_is_valid(self):
        with open(REVIEW, encoding="utf-8") as fh:
            self.assertEqual(haetae.validate(json.load(fh)), [])

    def test_rejects(self):
        bad = {
            "bad id": finding(id="X1"),
            "bad severity": finding(severity="critical"),
            "bad cwe": finding(cwe="639"),
            "no file": finding(location={"line": 3}),
            "full url": finding(repro={"method": "GET", "path": "http://192.0.2.1/x", "expect_fixed": [404]}),
            "shell chars in path": finding(repro={"method": "GET", "path": "/x/$(touch p)", "expect_fixed": [404]}),
            "quote in path": finding(repro={"method": "GET", "path": "/x/'a", "expect_fixed": [404]}),
            "space in path": finding(repro={"method": "GET", "path": "/x y", "expect_fixed": [404]}),
            "bad actor": finding(repro={"method": "GET", "path": "/x", "as": "a;rm -rf", "expect_fixed": [404]}),
            "write expects 2xx when fixed": finding(repro={"method": "DELETE", "path": "/x/1", "expect_fixed": [204]}),
            "no expect_fixed": finding(repro={"method": "GET", "path": "/x"}),
            "bad method": finding(repro={"method": "CONNECT", "path": "/x", "expect_fixed": [404]}),
            "same code both ways": finding(repro={"method": "GET", "path": "/x", "expect_vulnerable": [200], "expect_fixed": [200]}),
            "perl regex": finding(repro={"method": "GET", "path": "/x", "expect_vulnerable": [200], "expect_fixed": [200],
                                         "vulnerable_if_body": "\\d{4}"}),
            "broken regex": finding(repro={"method": "GET", "path": "/x", "expect_vulnerable": [200], "expect_fixed": [200],
                                           "vulnerable_if_body": "[0-9"}),
        }
        for name, data in bad.items():
            with self.subTest(name):
                self.assertTrue(haetae.validate(data))

    def test_coverage(self):
        good = dict(finding(), coverage={"files": 3, "read": 2, "unread": ["b.py"]})
        self.assertEqual(haetae.validate(good), [])
        self.assertEqual(haetae.validate(dict(finding(), coverage=None)), [])  # a diff review may write null
        for cov in ({"files": 3, "read": 4, "unread": []}, {"files": 3, "read": 2, "unread": []},
                    {"files": 3, "read": 1, "unread": ["b.py", "b.py"]},
                    {"files": "3", "read": 3}, {"files": True, "read": 0}, {"files": 2, "read": 1, "unread": [""]}, [3, 3]):
            with self.subTest(cov=cov):
                self.assertTrue(haetae.validate(dict(finding(), coverage=cov)))

    def test_duplicate_ids(self):
        data = finding()
        data["findings"].append(dict(data["findings"][0]))
        self.assertTrue(any("duplicate" in e for e in haetae.validate(data)))

    def test_kisa_must_fit_cwe(self):
        # IDOR was once labeled K3-02 (infinite loop) and the wrong code reached the README.
        errs = haetae.validate(finding(kisa="K3-02"))
        self.assertTrue(any("belongs to K2-02" in e for e in errs), errs)
        self.assertTrue(haetae.validate(finding(kisa="K9-99")))
        self.assertTrue(haetae.validate(finding(kisa="IDOR")))
        self.assertTrue(haetae.validate(finding(kisa="K2-07", cwe="CWE-359")))  # 359 is under no KISA item
        # Saved findings from an older version still turn into a report.
        self.assertEqual(haetae.validate(finding(kisa="K3-02"), strict=False), [])
        for ok in ("K2-02", "-", None, "K2-02 부적절한 인가"):
            with self.subTest(ok):
                self.assertEqual(haetae.validate(finding(kisa=ok)), [])

    def test_kisa_follows_the_guides(self):
        """Item names and the CWE each guide cites, from KISA 소프트웨어 보안약점 진단가이드(2021) and the
        Python·JavaScript 시큐어코딩 가이드(2023). A finding labeled the way the guide labels it must be
        accepted, and a report must cite the item by a name the guide uses (spaces aside)."""
        text = read(haetae.MAPPING)
        rows = re.findall(r"^\|\s*(K\d-\d{2})\s*\|\s*([^|]+?)\s*\|", text, re.M)
        self.assertEqual([code for code, _ in rows], list(KISA_GUIDES))
        table = haetae.kisa_table()
        for code, name in rows:
            names, cwes = KISA_GUIDES[code]
            with self.subTest(code):
                self.assertIn(re.sub(r"\s+", "", name), [re.sub(r"\s+", "", n) for n in names.split("|")])
                for cwe in cwes:
                    self.assertEqual(haetae.kisa_errors({"kisa": code, "cwe": f"CWE-{cwe}"}, table), [], cwe)


# Each KISA item: the names the guides give it (| between wordings), and every CWE they cite for it, but
# CWE-918 under K5-05: the 2021 guide copied K1-12's references there by mistake (see mapping.md).
KISA_GUIDES = {
    "K1-01": ("SQL 삽입", (89,)), "K1-02": ("코드 삽입", (94, 95)), "K1-03": ("경로 조작 및 자원 삽입", (22, 99)),
    "K1-04": ("크로스사이트 스크립트", (79,)), "K1-05": ("운영체제 명령어 삽입", (78,)),
    "K1-06": ("위험한 형식 파일 업로드", (434,)),
    "K1-07": ("신뢰되지 않은 URL 주소로 자동접속 연결|신뢰되지 않는 URL 주소로 자동접속 연결", (601,)),
    "K1-08": ("부적절한 XML 외부 개체 참조", (611,)), "K1-09": ("XML 삽입", (643, 652)), "K1-10": ("LDAP 삽입", (90,)),
    "K1-11": ("크로스사이트 요청 위조", (352,)), "K1-12": ("서버사이드 요청 위조", (918,)), "K1-13": ("HTTP 응답분할", (113,)),
    "K1-14": ("정수형 오버플로우", (190,)), "K1-15": ("보안기능 결정에 사용되는 부적절한 입력값", (807,)),
    "K1-16": ("메모리 버퍼 오버플로우", (119,)), "K1-17": ("포맷 스트링 삽입", (134,)),
    "K2-01": ("적절한 인증 없는 중요 기능 허용", (306,)), "K2-02": ("부적절한 인가", (285,)),
    "K2-03": ("중요한 자원에 대한 잘못된 권한 설정", (732,)), "K2-04": ("취약한 암호화 알고리즘 사용", (327,)),
    "K2-05": ("암호화되지 않은 중요정보", (312, 319)), "K2-06": ("하드코드된 중요정보", (259, 321)),
    "K2-07": ("충분하지 않은 키 길이 사용", (326,)), "K2-08": ("적절하지 않은 난수 값 사용", (330,)),
    "K2-09": ("취약한 비밀번호 허용|취약한 패스워드 허용", (521,)), "K2-10": ("부적절한 전자서명 확인", (347,)),
    "K2-11": ("부적절한 인증서 유효성 검증", (295,)),
    "K2-12": ("사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출", (539,)),
    "K2-13": ("주석문 안에 포함된 시스템 주요정보", (615,)),
    "K2-14": ("솔트 없이 일방향 해쉬 함수 사용|솔트 없이 일방향 해시 함수 사용", (759,)),
    "K2-15": ("무결성 검사 없는 코드 다운로드", (494,)), "K2-16": ("반복된 인증시도 제한 기능 부재", (307,)),
    "K3-01": ("경쟁조건: 검사 시점과 사용 시점(TOCTOU)", (367,)), "K3-02": ("종료되지 않는 반복문 또는 재귀 함수", (674, 835)),
    "K4-01": ("오류 메시지 정보노출", (209,)), "K4-02": ("오류상황 대응 부재", (390,)), "K4-03": ("부적절한 예외 처리", (754,)),
    "K5-01": ("Null Pointer 역참조", (476,)), "K5-02": ("부적절한 자원 해제", (404,)), "K5-03": ("해제된 자원 사용", (416,)),
    "K5-04": ("초기화되지 않은 변수 사용", (457,)), "K5-05": ("신뢰할 수 없는 데이터의 역직렬화", (502,)),
    "K6-01": ("잘못된 세션에 의한 데이터 정보 노출", (488, 543)), "K6-02": ("제거되지 않고 남은 디버그 코드", (489,)),
    "K6-03": ("Public 메소드로부터 반환된 Private 배열|Public 메소드부터 반환된 Private 배열", (495,)),
    "K6-04": ("Private 배열에 Public 데이터 할당", (496,)),
    "K7-01": ("DNS lookup에 의존한 보안결정", (247, 350)), "K7-02": ("취약한 API 사용", (242, 246, 382, 676)),
}


class Scan(InTempDir):
    def test_example_app(self):
        rc, out = run("scan", APP)
        self.assertEqual(rc, 0)
        data = haetae.load()
        rules = {f["rule"] for f in data["findings"]}
        self.assertEqual(rules, {"sql-fstring-py", "cmd-shell-py", "weak-hash"})
        self.assertTrue(all(f["confidence"] == "pattern" and re.fullmatch(r"S-\d\d", f["id"]) for f in data["findings"]))
        self.assertEqual(haetae.validate(data), [])
        self.assertTrue(os.path.exists(os.path.join(".haetae", ".gitignore")))

    def test_secret_masked_tests_skipped_and_ignore_comment(self):
        os.makedirs("src")
        os.makedirs("tests")
        with open("src/config.py", "w") as fh:
            fh.write(f'TOKEN = "{GH}"\n')
            fh.write("h = hashlib.md5(x)  # haetae:ignore\n")
        with open("tests/test_x.py", "w") as fh:
            fh.write("os.system('ls')\n")
        run("scan", ".")
        fs = haetae.load()["findings"]
        self.assertEqual([f["rule"] for f in fs], ["secret"])
        self.assertNotIn(GH, json.dumps(fs))
        run("scan", ".", "--include-tests")
        self.assertIn("cmd-shell-py", {f["rule"] for f in haetae.load()["findings"]})

    def test_skips_comments_docstrings_and_file_filters(self):
        os.makedirs("src/main/resources/mapper")
        os.makedirs("src/main/resources/config")
        with open("src/a.py", "w") as fh:
            fh.write('"""Uses eval(x) in docs\nmore eval(y)\n"""\n# eval(z)\nresult = eval(expr)\n')
        with open("src/main/resources/mapper/A.xml", "w") as fh:
            fh.write('<mapper namespace="a">\nWHERE id = ${id}\n</mapper>\n')
        with open("src/main/resources/logback.xml", "w") as fh:
            fh.write('<fileNamePattern>${log_path}/app.log</fileNamePattern>\n')
        with open("src/main/resources/config/application-local.yml", "w") as fh:
            fh.write("debug: true\n")
        with open("src/main/resources/config/application-prod.yml", "w") as fh:
            fh.write("debug: true\n")
        run("scan", ".")
        got = sorted((f["rule"], f["location"]["file"], f["location"]["line"]) for f in haetae.load()["findings"])
        self.assertEqual(got, [("code-eval", "src/a.py", 5),
                               ("debug-on", "src/main/resources/config/application-prod.yml", 1),
                               ("sql-mybatis-dollar", "src/main/resources/mapper/A.xml", 2)])

    def test_skips_vendor_and_binary(self):
        os.makedirs("node_modules/x")
        with open("node_modules/x/a.js", "w") as fh:
            fh.write("eval(s)\n")
        with open("dat.gui.min.js", "w") as fh:
            fh.write("el.innerHTML = s\n")
        with open("blob.py", "wb") as fh:
            fh.write(b"\0\0eval(s)\n")
        run("scan", ".")
        self.assertEqual(haetae.load()["findings"], [])
        # a minified file is someone else's code, but a key pasted into it is still a leak
        with open("app.min.js", "w") as fh:
            fh.write(f'var t="{GH}";el.innerHTML=s\n')
        run("scan", ".")
        self.assertEqual([f["rule"] for f in haetae.load()["findings"]], ["secret"])

    def test_workflows_are_scanned(self):
        os.makedirs(".github/workflows")
        os.makedirs(".hidden")
        risky = 'on: issues\njobs:\n  a:\n    steps:\n      - run: echo "${{ github.event.issue.title }}"\n'
        for name in ("triage.yml", "unit-test.yml"):
            with open(".github/workflows/" + name, "w") as fh:
                fh.write(risky)
        with open(".github/workflows/ok.yml", "w") as fh:
            fh.write('on: issues\njobs:\n  a:\n    steps:\n      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo "$T"\n')
        os.makedirs(".github/scripts")
        with open(".github/scripts/deploy.py", "w") as fh:
            fh.write("eval(s)\n")
        with open(".hidden/a.py", "w") as fh:
            fh.write("eval(s)\n")
        run("scan", ".")
        got = sorted((f["rule"], f["location"]["file"], f["location"]["line"], f["kisa"]) for f in haetae.load()["findings"])
        self.assertEqual(got, [("code-eval", ".github/scripts/deploy.py", 1, "K1-02"),
                               ("gha-injection", ".github/workflows/triage.yml", 5, "K1-05"),
                               ("gha-injection", ".github/workflows/unit-test.yml", 5, "K1-05")])

    def test_scan_of_a_folder_names_files_from_here(self):
        # /haetae:review names files from the current folder; a lead must name the same file to be matched.
        os.makedirs("src")
        with open("src/a.py", "w") as fh:
            fh.write("result = eval(expr)\n")
        run("scan", "src")
        self.assertEqual([f["location"]["file"] for f in haetae.load()["findings"]], ["src/a.py"])

    def test_rescan_keeps_review_findings(self):
        run("merge", REVIEW)
        run("scan", APP)
        sources = [f["source"] for f in haetae.load()["findings"]]
        self.assertEqual(sources.count("review"), 5)
        self.assertEqual(sources.count("scan"), 3)


class ReportAndRepro(InTempDir):
    def setUp(self):
        super().setUp()
        run("scan", APP)
        self.assertEqual(run("merge", REVIEW)[0], 0)

    def test_merge_makes_paths_relative(self):
        data = json.loads(read(REVIEW))
        data["findings"][0]["location"]["file"] = os.path.join(os.path.abspath("."), "src", "app.py")
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertEqual(run("merge", "r.json")[0], 0)
        f = next(x for x in haetae.load()["findings"] if x["id"] == "F-01")
        self.assertEqual(f["location"]["file"], "src/app.py")

    def test_dismissed_scan_leads(self):
        data = json.loads(read(REVIEW))
        data["dismissed"] = [{"id": "S-02", "reason": "ping is not called by any route"}]
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertEqual(run("merge", "r.json")[0], 0)
        _, out = run("show")
        self.assertNotIn("S-02", out)
        run("report")
        md = read(".haetae/report/report.md")
        self.assertIn("ping is not called by any route", md)
        # a later review without the dismissal brings it back
        run("merge", REVIEW)
        self.assertIn("S-02", run("show")[1])
        bad = {"findings": [], "dismissed": [{"id": "F-01"}]}
        self.assertTrue(haetae.validate(bad))

    def test_merge_fills_defaults(self):
        # a review may leave out source, status and confidence, and a clean folder has no findings at all
        bare = {"findings": [{"id": "F-01", "severity": "low", "title": "t", "location": {"file": "a.py", "line": 1}, "cwe": "CWE-79", **TOLD},
                             {"id": "F-02", "severity": "low", "title": "u", "location": {"file": "b.py", "line": 2}, "cwe": "CWE-79", **TOLD}]}
        for data in (bare, dict(bare, coverage={"files": 2, "read": 2, "unread": []}),
                     {"findings": [], "coverage": {"files": 4, "read": 4, "unread": []}}):
            with open("r.json", "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            rc, out = run("merge", "r.json")
            self.assertEqual(rc, 0, out)
            for f in haetae.load()["findings"]:
                if f["id"].startswith("F-"):
                    self.assertEqual((f["source"], f["status"], f["confidence"]), ("review", "open", "suspected"))

    def test_merge_names_joined_findings(self):
        data = {"findings": [{"id": "F-01", "severity": "high", "location": {"file": "a.ts", "line": 3}, "cwe": "CWE-639", **TOLD,
                              "title": "Review update has no ownership check and accepts operator objects as _id"},
                             {"id": "F-02", "severity": "high", "location": {"file": "a.ts", "line": 9}, "cwe": "CWE-89", **TOLD,
                              "title": "Search keyword goes straight into SQL"}]}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertEqual(rc, 0, out)  # saved all the same: the reviewer splits it and merges again
        self.assertIn('r.json: F-01 "Review update has no ownership check', out)
        self.assertIn("(access control; injection)", out)
        self.assertNotIn("F-02 \"", out)
        data["findings"][1]["cwe"] = "CWE-639"
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertIn('r.json: F-02 "Search keyword goes straight into SQL" reads as injection, but CWE-639 is access control', out)

    def test_merge_moves_line_to_evidence(self):
        with open("server.ts", "w", encoding="utf-8") as fh:
            fh.write("for (const m of models) {\n  const r = finale.resource({ model: m })\n"
                     + "\n" * 8 + "  r.create.send.before((req, res, ctx) => {\n    return ctx.continue\n  })\n}\n")
        base = {"severity": "high", "cwe": "CWE-915", **TOLD}
        data = {"findings": [
            dict(base, id="F-01", title="Role taken from the request at registration", location={"file": "server.ts", "line": 1},
                 evidence="r.create.send.before((req, res, ctx) => {\n  return ctx.continue"),
            dict(base, id="F-02", title="t", location={"file": "server.ts", "line": 12}, evidence="return ctx.continue"),
            dict(base, id="F-03", title="u", location={"file": "server.ts", "line": 1}, evidence="})"),
            dict(base, id="F-04", title="v", location={"file": "server.ts", "line": 2}, evidence="not in the file at all")]}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertIn("F-01: line 1 -> 11 in server.ts, where its evidence is", out)
        lines = {f["id"]: f["location"]["line"] for f in haetae.load()["findings"] if f["source"] == "review"}
        # F-02 already points inside its quote, F-03 quotes too little to place, F-04 quotes nothing in the file
        self.assertEqual(lines, {"F-01": 11, "F-02": 12, "F-03": 1, "F-04": 2})

    def test_merge_names_route_line(self):
        with open("index.js", "w", encoding="utf-8") as fh:
            fh.write('module.exports = (app, h) => {\n  app.get("/allocations/:userId", isLoggedIn, h.displayAllocations);\n'
                     '  router.post("/benefits", h.updateBenefits);\n  const userId = req.params.userId;\n};\n')
        base = {"severity": "high", "location": {"file": "index.js", "line": 2}, **TOLD}
        data = {"findings": [
            dict(base, id="F-01", cwe="CWE-639", title="Allocations of any user id"),
            dict(base, id="F-02", cwe="CWE-862", title="Benefits update has no admin check", location={"file": "index.js", "line": 3}),
            dict(base, id="F-03", cwe="CWE-639", title="Also any user id", evidence="const userId = req.params.userId;"),
            dict(base, id="F-04", cwe="CWE-89", title="Query built from the id", location={"file": "index.js", "line": 4})]}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertIn('r.json: F-01 points at a route registration (app.get("/allocations/:userId"', out)
        self.assertIn("Keep the finding", out)
        # a missing guard can be on the route; a quote of the handler line moves the finding there; line 4 is no route
        for fid in ("F-02", "F-03", "F-04"):
            self.assertNotIn(f"{fid} points at", out)
        for line in ('@app.route("/orders/<int:id>")', '@GetMapping("/orders/{id}")', "path('orders/<int:id>/', views.order)",
                     "  router.delete(`/api/${v}/items/:id`, del)"):
            self.assertTrue(haetae.ROUTE_LINE.search(line), line)
        for line in ("const route = express.Router()", "res.redirect(req.query.url)", "app.use(express.json())",
                     '    Path("uploads", name).write_bytes(data)'):
            self.assertFalse(haetae.ROUTE_LINE.search(line), line)
        # a handler written on the route line has nowhere else to point
        with open("go.js", "w", encoding="utf-8") as fh:
            fh.write("app.get('/go', (req, res) => res.redirect(req.query.url))\n")
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump({"findings": [dict(base, id="F-01", cwe="CWE-601", title="Open redirect",
                                         location={"file": "go.js", "line": 1})]}, fh)
        self.assertNotIn("points at a route registration", run("merge", "r.json", "--lang", "en")[1])

    def test_coverage_shown_then_dropped(self):
        data = json.loads(read(REVIEW))
        data["coverage"] = {"files": 7, "read": 6, "unread": ["src/legacy.py"]}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertEqual(rc, 0)
        self.assertIn("Files read 6/7 · not read: src/legacy.py", out)
        # the footer reads as a report; a note asks for the files to be read
        self.assertIn("r.json: 1 of 7 files were not read (src/legacy.py). A review that reads part of its scope finds"
                      " part of it: read each of them whole now with Read, one file a call", out)
        data["coverage"] = {"files": 7, "read": 7, "unread": []}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertNotIn("were not read", run("merge", "r.json", "--lang", "en")[1])
        data["coverage"] = {"files": 7, "read": 6, "unread": ["src/legacy.py"]}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        run("merge", "r.json", "--lang", "en")
        run("report", "--lang", "en")
        self.assertIn("| Files read | 6/7 · not read: src/legacy.py |", read(".haetae/report/report.md"))
        self.assertIn("6/7 · not read: src/legacy.py", read(".haetae/report/report.html"))
        # a review of a diff says nothing about files, so the old count must not stay
        run("merge", REVIEW)
        self.assertNotIn("coverage", haetae.load())
        run("report", "--lang", "en")
        self.assertNotIn("Files read", read(".haetae/report/report.md"))

    def test_scan_hit_hidden_when_review_covers_it(self):
        _, out = run("show")
        self.assertIn("F-04", out)
        self.assertNotIn("S-01", out)
        self.assertIn("S-02", out)

    def test_report_files(self):
        self.assertEqual(run("report")[0], 0)
        md = read(".haetae/report/report.md")
        page = read(".haetae/report/report.html")
        for fid in ("F-01", "F-02", "F-03", "F-04", "S-02", "S-03"):
            self.assertIn(fid, md)
            self.assertIn(fid, page)
        self.assertIn("CWE-639", md)
        self.assertIn("curl -i", md)
        self.assertNotIn("S-01", md)

    def test_report_escapes_html(self):
        data = haetae.load()
        next(f for f in data["findings"] if f["id"] == "F-01")["title"] = "<script>alert(1)</script>"
        haetae.save(data)
        run("report", "--lang", "en")
        page = read(".haetae/report/report.html")
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)

    def test_repro_files(self):
        rc, out = run("repro")
        self.assertEqual(rc, 0)
        names = sorted(os.listdir(".haetae/repro"))
        self.assertEqual(names, ["F-01.md", "F-01.sh", "F-02.md", "F-02.sh", "F-03.md", "F-03.sh",
                                 "F-05.md", "F-05.sh", "env.example", "lib.sh", "run.sh"])
        env = read(".haetae/repro/env.example")
        self.assertIn("HAETAE_TOKEN_USER_A=", env)
        self.assertNotIn("HAETAE_TOKEN_ANONYMOUS", env)

    def test_title_newline_stays_in_comment(self):
        data = haetae.load()
        f = next(x for x in data["findings"] if x["id"] == "F-01")
        f["title"] = "x\ntouch pwned"
        haetae.save(data)
        run("repro")
        sh = read(".haetae/repro/F-01.sh")
        self.assertFalse(any(line.startswith("touch") for line in sh.splitlines()))

    def test_invalid_findings_refused(self):
        data = haetae.load()
        data["findings"][0]["repro"] = {"method": "GET", "path": "/x/`id`", "expect_fixed": [404]}
        haetae.save(data)
        rc, out = run("repro")
        self.assertEqual(rc, 1)
        self.assertIn("not valid", out)
        self.assertFalse(os.path.exists(".haetae/repro"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ReviewPlan(InTempDir):
    FILES = {"server.ts": 40, "routes/order.ts": 60, "lib/auth.ts": 50, "frontend/src/app/cart.component.html": 30,
             "infrastructure/docker-compose.yml": 20, "package-lock.json": 900, "frontend/src/i18n/en.json": 300,
             "frontend/src/app/style.scss": 300, "lib/vendor.min.js": 300, "test/order.test.ts": 300, "routes/upload.ts": 70}

    def setUp(self):
        super().setUp()
        for path, size in self.FILES.items():
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:  # the same size on Windows
                fh.write("x" * (size - 1) + "\n")

    def write(self, n, findings, unread=(), files=None, dismissed=()):
        files = len(haetae.load_plan()["batches"][n - 1]["files"]) if files is None else files
        data = {"findings": findings, "coverage": {"files": files, "read": files - len(unread), "unread": list(unread)}}
        if dismissed:
            data["dismissed"] = list(dismissed)
        with open(f".haetae/review-{n}.json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)

    @staticmethod
    def finding(file, line, cwe="CWE-639", severity="high", fid="F-01"):
        return {"id": fid, "severity": severity, "title": "t", "location": {"file": file, "line": line}, "cwe": cwe, **TOLD}

    def test_plan_orders_and_leaves_out(self):
        rc, out = run("plan", "--max-bytes", "60", "--lang", "en")
        self.assertEqual(rc, 0, out)
        plan = haetae.load_plan()
        files = [f for b in plan["batches"] for f in b["files"]]
        self.assertEqual(files, ["server.ts", "routes/order.ts", "routes/upload.ts", "lib/auth.ts",
                                 "frontend/src/app/cart.component.html", "infrastructure/docker-compose.yml"])
        self.assertEqual([b["files"] for b in plan["batches"]], [["server.ts"], ["routes/order.ts"], ["routes/upload.ts"],
                         ["lib/auth.ts"], ["frontend/src/app/cart.component.html", "infrastructure/docker-compose.yml"]])
        self.assertEqual(plan["batches"][2]["bytes"], 70)  # a file larger than the limit is a batch of its own
        self.assertEqual(plan["setup"], ["server.ts"])
        self.assertIn("batches", out)
        self.assertIn("read these first for the map: server.ts", out)
        rc, out = run("plan", "routes", "--lang", "en")
        self.assertIn("one batch", out)
        self.assertEqual(haetae.load_plan()["batches"], [{"files": ["routes/order.ts", "routes/upload.ts"], "bytes": 130}])

    def test_merge_plan_joins_batches(self):
        run("plan", "--max-bytes", "60")
        n = len(haetae.load_plan()["batches"])
        self.write(1, [self.finding("server.ts", 3, severity="low")])
        self.write(2, [self.finding("routes/order.ts", 9), self.finding("lib/auth.ts", 4, "CWE-287", fid="F-02")])
        self.write(3, [self.finding("routes/order.ts", 9, fid="F-01")], unread=["routes/upload.ts"])  # traced into the same line
        rc, out = run("merge", "--plan", "--lang", "en")
        self.assertEqual(rc, 0, out)
        for k in range(4, n + 1):
            self.assertIn(f"batch {k}: no .haetae/review-{k}.json", out)
        data = haetae.load()
        review = [f for f in data["findings"] if f["source"] == "review"]
        self.assertEqual([(f["id"], f["location"]["file"], f["severity"]) for f in review],
                         [("F-01", "routes/order.ts", "high"), ("F-02", "lib/auth.ts", "high"), ("F-03", "server.ts", "low")])
        unread = data["coverage"]["unread"]
        self.assertEqual(unread, ["routes/upload.ts", "lib/auth.ts", "frontend/src/app/cart.component.html",
                                  "infrastructure/docker-compose.yml"])
        self.assertIn("merge --plan: 4 of 6 files were not read (routes/upload.ts, lib/auth.ts,", out)
        self.assertIn("run `haetae plan --unread`", out)
        self.assertEqual((data["coverage"]["files"], data["coverage"]["read"]), (6, 2))
        # the files left unread become new batches; when one reads them, nothing stays unread
        rc, out = run("plan", "--unread", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertIn(f"new batches {n + 1}-", out)
        plan = haetae.load_plan()
        for k in range(n + 1, len(plan["batches"]) + 1):
            self.write(k, [])
        rc, out = run("merge", "--plan", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertEqual(haetae.load()["coverage"]["unread"], [])
        self.assertNotIn("were not read", out)
        self.assertIn("every file was read", run("plan", "--unread", "--lang", "en")[1])

    def test_merge_plan_names_joined_findings(self):
        run("plan", "--max-bytes", "60")
        n = len(haetae.load_plan()["batches"])
        joined = dict(self.finding("routes/order.ts", 9), title="리뷰 수정에 소유자 검사가 없고 _id에 연산자 객체를 받음")
        self.write(2, [joined])
        rc, out = run("merge", "--plan", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertIn(haetae.batch_path(2) + ": F-01", out)
        self.assertEqual(len([f for f in haetae.load()["findings"] if f["source"] == "review"]), 1)
        with open("routes/order.ts", "w", encoding="utf-8") as fh:  # the batch results are read for routes too
            fh.write("router.get('/orders/:id', h.order)\n")
        self.write(2, [self.finding("routes/order.ts", 1)])
        rc, out = run("merge", "--plan", "--lang", "en")
        self.assertIn(haetae.batch_path(2) + ": F-01 points at a route registration", out)

    def test_merge_plan_reports_bad_batch(self):
        run("plan", "--max-bytes", "100")
        with open(".haetae/review-2.json", "w", encoding="utf-8") as fh:
            json.dump({"findings": [{"id": "F-01", "severity": "huge", "title": "t", "location": {"file": "a"}, "cwe": "CWE-1"}],
                       "coverage": {"files": 1, "read": 1, "unread": []}}, fh)
        rc, out = run("merge", "--plan")
        self.assertEqual(rc, 1)
        self.assertIn(".haetae/review-2.json: findings[0]", out)
        with open(".haetae/review-2.json", "w", encoding="utf-8") as fh:
            json.dump({"findings": []}, fh)
        rc, out = run("merge", "--plan")
        self.assertEqual(rc, 1)
        self.assertIn("coverage is required", out)
        self.assertEqual(run("merge")[0], 1)

    def test_merge_plan_checks_coverage(self):
        run("plan", "--max-bytes", "60")
        for n in range(1, 6):
            self.write(n, [])
        self.write(5, [], files=1)  # batch 5 has two files
        rc, out = run("merge", "--plan")
        self.assertEqual(rc, 1)
        self.assertIn("coverage.files is 1, but batch 5 has 2 files", out)
        self.write(5, [], unread=["routes/order.ts"])  # a file of another batch
        rc, out = run("merge", "--plan")
        self.assertEqual(rc, 1)
        self.assertIn("not in batch 5: routes/order.ts", out)
        self.write(5, [], unread=["./frontend/src/app/../app/cart.component.html"])  # the same file, spelled otherwise
        self.write(2, [self.finding("./lib/../lib/auth.ts", 4), self.finding("lib/auth.ts", 4, fid="F-02")],
                   dismissed=[{"id": "S-01", "reason": "not called"}])
        self.write(3, [self.finding("lib/auth.ts", 4)], dismissed=[{"id": "S-01", "reason": "test data"}])
        self.write(4, [], dismissed=[{"id": "S-01", "reason": "not called"}])  # a reason already given is not repeated
        rc, out = run("merge", "--plan")
        self.assertEqual(rc, 0, out)
        data = haetae.load()
        self.assertEqual(data["coverage"]["unread"], ["frontend/src/app/cart.component.html"])
        review = [f for f in data["findings"] if f["source"] == "review"]
        # the same line twice in one batch is the reviewer's own choice; the other batch's copy goes
        self.assertEqual([(f["id"], f["location"]["file"]) for f in review], [("F-01", "lib/auth.ts"), ("F-02", "lib/auth.ts")])

    def test_plan_limits_and_lists(self):
        self.assertEqual(run("plan", "nowhere")[0], 1)
        self.assertEqual(run("plan", "package-lock.json")[0], 1)  # nothing a review reads
        rc, out = run("plan", "routes/order.ts", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertEqual(haetae.load_plan()["batches"][0]["files"], ["routes/order.ts"])
        rc, out = run("plan", "--max-bytes", "60", "--max-batches", "3", "--lang", "en")
        self.assertEqual(rc, 2)
        self.assertIn("too large to review at once: 6 files", out)
        self.assertRegex(out, r"(?m)^  routes/\s+0 KB  2 batches$")
        self.assertRegex(out, r"(?m)^  \./\*\s+0 KB  1 batches$")
        run("plan", "--max-bytes", "60")
        rc, out = run("plan", "--batch", "5")
        self.assertEqual((rc, out), (0, "frontend/src/app/cart.component.html\ninfrastructure/docker-compose.yml\n"))
        self.assertEqual(run("plan", "--batch", "9")[0], 1)
        self.assertEqual(run("plan", "--max-bytes", "0")[0], 1)
        for path in ("lib/a/one.ts", "lib/b/two.ts"):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("x" * 49 + "\n")
        rc, out = run("plan", "lib", "--max-bytes", "60", "--max-batches", "1", "--lang", "en")
        self.assertEqual(rc, 2)  # the table names folders below the scope, not the scope again
        self.assertEqual(sorted(re.findall(r"(?m)^  (\S+)", out)), ["lib/*", "lib/a/", "lib/b/"])

    def test_large_files(self):
        with open("lib/bundle.js", "w", encoding="utf-8") as fh:
            fh.write("x" * (haetae.TOO_LARGE + 1))
        rc, out = run("plan", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("lib/bundle.js", [f for b in haetae.load_plan()["batches"] for f in b["files"]])
        self.assertEqual(haetae.load_plan()["left_out"], ["lib/bundle.js"])
        self.assertIn("left out as over 300 KB", out)
        with open("lib/huge.ts", "w", encoding="utf-8") as fh:  # past what any scan reads
            fh.write("x" * 1_000_001)
        with open("lib/blob.ts", "wb") as fh:
            fh.write(b"\0" * 1_000_001)
        rc, out = run("plan", "--max-bytes", "100", "--lang", "en")
        plan = haetae.load_plan()
        self.assertEqual(plan["left_out"], ["lib/bundle.js", "lib/huge.ts"])
        for n, b in enumerate(plan["batches"], 1):
            self.write(n, [])
        rc, out = run("merge", "--plan", "--lang", "en")
        self.assertEqual(rc, 0, out)
        cov = haetae.load()["coverage"]
        self.assertEqual((cov["files"], cov["read"]), (8, 6))  # what was left out for size counts as not read
        self.assertEqual(cov["unread"], ["lib/bundle.js", "lib/huge.ts"])
        self.assertNotIn("were not read", out)  # left out for size: not work left for the reviewer
        with open("r.json", "w", encoding="utf-8") as fh:  # one reviewer, the same files left out
            json.dump({"findings": [], "coverage": cov}, fh)
        self.assertNotIn("were not read", run("merge", "r.json", "--lang", "en")[1])
        rc, out = run("plan", "--unread", "--lang", "en")
        self.assertEqual((rc, len(haetae.load_plan()["batches"])), (0, len(plan["batches"])))  # and gets no batch
        self.assertIn("but the 2 left out", out)
        self.assertEqual(run("plan", "lib/bundle.js")[0], 0)  # named on its own, it is read
        # a file over the batch limit is a batch of its own, and the run around it goes on filling
        self.assertEqual(haetae.batches_of([("a", 30), ("big", 90), ("b", 20), ("c", 20)], 60),
                         [{"files": ["a", "b"], "bytes": 50}, {"files": ["big"], "bytes": 90}, {"files": ["c"], "bytes": 20}])

    def test_new_plan_drops_old_results(self):
        run("plan", "--max-bytes", "100")
        self.write(1, [self.finding("server.ts", 3)])
        with open(".haetae/map.md", "w", encoding="utf-8") as fh:
            fh.write("routes\n")
        self.assertEqual(run("plan", "--max-bytes", "10", "--max-batches", "1")[0], 2)
        self.assertTrue(os.path.exists(".haetae/review-1.json"))  # a plan that was not made keeps the last one
        self.log_read("server.ts", 1, 2, 2)
        run("plan", "--max-bytes", "100")
        self.assertFalse(os.path.exists(".haetae/review-1.json") or os.path.exists(".haetae/map.md")
                         or os.path.exists(haetae.READS))

    @staticmethod
    def log_read(path, start, lines, total):
        with open(haetae.READS, "a", encoding="utf-8") as fh:  # what hooks/lib/read_log.py writes
            fh.write(json.dumps({"file": path, "start": start, "lines": lines, "total": total}) + "\n")

    def test_coverage_counts_what_read_returned(self):
        run("plan", "routes", "--lang", "en")  # one batch: routes/order.ts, routes/upload.ts
        review = {"findings": [], "coverage": {"files": 2, "read": 2, "unread": []}}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(review, fh)
        rc, out = run("merge", "r.json", "--lang", "en")  # no Read logged: the review's own count stands
        self.assertEqual((rc, haetae.load()["coverage"]["read"]), (0, 2), out)
        self.log_read("routes/order.ts", 1, 60, 60)
        self.log_read("./routes/upload.ts", 1, 40, 120)  # head, or a Read with limit
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertIn("r.json: 1 file counted as read was not read whole with Read (routes/upload.ts)", out)
        self.assertIn("1 of 2 files were not read (routes/upload.ts)", out)
        self.assertEqual(haetae.load()["coverage"], {"files": 2, "read": 1, "unread": ["routes/upload.ts"]})
        self.log_read("routes/upload.ts", 30, 91, 120)  # the rest, in a second call that overlaps the first
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertNotIn("were not read", out)
        self.assertEqual(haetae.load()["coverage"], {"files": 2, "read": 2, "unread": []})
        # the log only takes files away: one the review called unread stays so, read whole or not
        review["coverage"] = {"files": 2, "read": 1, "unread": ["routes/order.ts"]}
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(review, fh)
        run("merge", "r.json", "--lang", "en")
        self.assertEqual(haetae.load()["coverage"], {"files": 2, "read": 1, "unread": ["routes/order.ts"]})
        # a miscount does not turn the check off: the files come from the plan, and merge says so
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump(dict(review, coverage={"files": 1, "read": 1, "unread": []}), fh)
        self.log_read("routes/order.ts", 1, 10, 60)
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertIn("r.json: coverage.files is 1, but `haetae plan` listed 2 files", out)
        self.assertEqual(haetae.load()["coverage"], {"files": 2, "read": 2, "unread": []})  # order.ts was read whole before
        # a review of a diff has no coverage, and an old plan and log do not give it one
        run("merge", REVIEW)
        self.assertNotIn("coverage", haetae.load())

    def test_empty_read_log_means_nothing_was_read(self):
        run("plan", "routes", "--lang", "en")
        with open("r.json", "w", encoding="utf-8") as fh:
            json.dump({"findings": [], "coverage": {"files": 2, "read": 2, "unread": []}}, fh)
        open(haetae.READS, "w").close()  # hooks on (the plan call made the log), and no Read: `sed` and `head` only
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertIn("2 files counted as read were not read whole with Read", out)
        self.assertEqual(haetae.load()["coverage"]["read"], 0)
        with open(haetae.READS, "a", encoding="utf-8") as fh:  # a notebook, or a reply the hook cannot count
            fh.write(json.dumps({"file": "routes/order.ts", "uncounted": True}) + "\n")
        self.log_read("routes/upload.ts", 1, 40, 40)
        rc, out = run("merge", "r.json", "--lang", "en")
        self.assertEqual(haetae.load()["coverage"], {"files": 2, "read": 2, "unread": []}, out)

    def test_merge_plan_counts_what_read_returned(self):
        run("plan", "--max-bytes", "60")
        plan = haetae.load_plan()
        files = [f for b in plan["batches"] for f in b["files"]]
        for n, b in enumerate(plan["batches"], 1):
            self.write(n, [])  # every batch says it read all its files
        for f in files[1:]:
            self.log_read(f, 1, 3, 3)
        self.log_read(files[0], 1, 1, 3)
        rc, out = run("merge", "--plan", "--lang", "en")
        self.assertEqual(rc, 0, out)
        self.assertIn(f"merge --plan: 1 file counted as read was not read whole with Read ({files[0]})", out)
        cov = haetae.load()["coverage"]
        self.assertEqual((cov["files"], cov["read"], cov["unread"]), (len(files), len(files) - 1, [files[0]]))
        rc, out = run("plan", "--unread", "--lang", "en")  # and it gets a batch of its own
        self.assertEqual(haetae.load_plan()["batches"][-1]["files"], [files[0]])

    def test_read_log_does_not_read_for_a_batch_that_left_no_result(self):
        run("plan", "--max-bytes", "60")
        plan = haetae.load_plan()
        files = [f for b in plan["batches"] for f in b["files"]]
        for f in files:  # the reviewer read the setup files for the map; every batch read its own
            self.log_read(f, 1, 3, 3)
        for n in range(2, len(plan["batches"]) + 1):
            self.write(n, [])  # batch 1 wrote nothing
        rc, out = run("merge", "--plan", "--lang", "en")
        lost = plan["batches"][0]["files"]
        self.assertIn(f"batch 1: no .haetae/review-1.json, its {len(lost)} files count as not read", out)
        self.assertEqual(haetae.load()["coverage"]["unread"], lost)
        rc, out = run("plan", "--unread", "--lang", "en")
        self.assertEqual(haetae.load_plan()["batches"][-1]["files"], lost)

    @unittest.skipIf(os.name == "nt", "a link needs rights a test runner may not have")
    def test_links_in_haetae_folder_are_not_written_through(self):
        with open("rc", "w", encoding="utf-8") as fh:  # stands for ~/.zshrc
            fh.write("export A=1\n")
        os.makedirs(".haetae")
        os.symlink(os.path.abspath("rc"), ".haetae/plan.json")  # committed by the repository under review
        os.symlink(os.path.abspath("rc"), ".haetae/findings.json")
        self.assertEqual(run("plan", "routes")[0], 0)
        run("scan", "routes")
        with open("rc", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "export A=1\n")
        self.assertFalse(os.path.islink(".haetae/plan.json") or os.path.islink(".haetae/findings.json"))
        self.assertEqual(haetae.load_plan()["scope"], "routes")
        os.makedirs("elsewhere")
        os.symlink(os.path.abspath("elsewhere"), ".haetae/report")
        with self.assertRaises(SystemExit):
            run("report")
        self.assertEqual(os.listdir("elsewhere"), [])
        old = os.umask(0o077)  # a findings file can quote a key: it keeps the mode open() would give it
        try:
            run("scan", "routes")
        finally:
            os.umask(old)
        self.assertEqual(os.stat(".haetae/findings.json").st_mode & 0o777, 0o600)
        shutil.rmtree(".haetae")
        os.symlink(os.path.abspath("elsewhere"), ".haetae")
        with self.assertRaises(SystemExit):
            run("plan", "routes")
        self.assertEqual(os.listdir("elsewhere"), [])

    def test_plan_of_a_folder_outside(self):
        for path in ("anc/i18n/tool/build.py", "anc/web/shared/sub/index.ts", "anc/web/shared/util.ts"):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("x\n")
        os.makedirs("anc/web/app")
        os.chdir("anc/web/app")
        rc, out = run("plan", "../../i18n/tool", "--lang", "en")  # i18n/ above the scope is not a translation folder
        self.assertEqual(rc, 0, out)
        top = os.path.abspath("../..").replace(os.sep, "/")  # as plan writes it (Windows keeps a short RUNNER~1)
        self.assertEqual(haetae.load_plan()["batches"][0]["files"], [top + "/i18n/tool/build.py"])  # Read opens it
        run("plan", "../shared")  # web/ above the scope does not make the code client code
        plan = haetae.load_plan()
        self.assertEqual(plan["setup"], [top + "/web/shared/sub/index.ts"])
        self.assertEqual(plan["batches"][0]["files"][0], top + "/web/shared/sub/index.ts")

    def test_reading_order(self):
        for path, want in [("app.py", 1), ("src/main/java/x/WebConfig.java", 3), ("src/routes/api.js", 2), ("src/router.ts", 1),
                           ("app/controllers/orders_controller.rb", 2), ("src/main/java/x/OrderController.java", 2),
                           ("shop/views.py", 2), ("lib/crypto.ts", 3), ("templates/order.html", 4), ("src/App.tsx", 4), ("src/components/Cart.tsx", 4), ("src/utils/trouter.ts", 3),
                           ("src/components/Button/index.tsx", 4), ("public/main.js", 4), ("frontend/src/app/app.routing.ts", 1),
                           ("a/b/c/d/server.ts", 3), ("src/server.ts", 1), ("src/userRoutes.js", 1), ("web/AppRouter.ts", 1),
                           ("src/Grouter.ts", 3),
                           ("deploy/k8s/app.yaml", 5), ("Dockerfile", 5), ("contracts/Wallet.sol", 5), ("app/urls.py", 1)]:
            with self.subTest(path):
                self.assertEqual(haetae.reading_order(path), want)
        self.assertEqual(haetae.reading_order("a/b/c/d/server.ts", 0), 1)  # at the top of the folder under review
        os.makedirs("a/b/c")
        self.assertEqual(haetae.in_scope("a/b/c/server.ts", haetae.scope_dirs(["a/b", "a"])), "c/server.ts")


@unittest.skipUnless(haetae.find_bash() and shutil.which("curl"), "needs bash and curl")
class EndToEnd(InTempDir):
    """Start the example app, run the scenarios, fix it, run them again."""

    def start(self, fixed):
        port = free_port()
        args = [sys.executable, os.path.join(APP, "app.py"), f"--port={port}"] + (["--fixed"] if fixed else [])
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                return port
            except OSError:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.1)
        self.proc.kill()
        self.fail("example app did not start: " + self.proc.communicate()[0].decode(errors="replace"))

    def stop(self):
        self.proc.terminate()
        self.proc.wait(5)
        self.proc.stdout.close()

    def verify(self, port, **env):
        # 127.0.0.1, not localhost: macOS resolves localhost to ::1 first and the app listens on IPv4.
        os.environ.update({"HAETAE_BASE_URL": f"http://127.0.0.1:{port}", "HAETAE_TOKEN_USER_A": "user-a"}, **env)
        try:
            rc, out = run("verify", "--lang", "ko")
        finally:
            for k in ["HAETAE_BASE_URL", "HAETAE_TOKEN_USER_A"] + list(env):
                os.environ.pop(k, None)
        self.assertEqual(rc, 0, out)
        fs = {f["id"]: f for f in haetae.load()["findings"]}
        self.last_out = out
        return fs, out

    def setUp(self):
        super().setUp()
        run("merge", REVIEW)
        run("repro")

    def test_vulnerable_then_fixed(self):
        port = self.start(fixed=False)
        try:
            fs, out = self.verify(port)
            self.assertEqual(fs["F-01"].get("verified", {}).get("result"), "VULNERABLE", out)
            self.assertEqual(fs["F-02"]["verified"]["result"], "VULNERABLE")
            self.assertEqual(fs["F-05"]["verified"]["result"], "VULNERABLE")  # 200 both ways; body decides
            self.assertNotIn("verified", fs["F-03"])  # write request skipped without HAETAE_ALLOW_WRITE
            fs, _ = self.verify(port, HAETAE_ALLOW_WRITE="1")
            self.assertEqual(fs["F-03"]["verified"]["result"], "VULNERABLE")
        finally:
            self.stop()
        port = self.start(fixed=True)
        try:
            fs, out = self.verify(port, HAETAE_ALLOW_WRITE="1")
        finally:
            self.stop()
        for fid in ("F-01", "F-02", "F-03", "F-05"):
            self.assertEqual(fs[fid]["verified"]["result"], "FIXED", out)
            self.assertEqual(fs[fid]["status"], "fixed")
        self.assertEqual(fs["F-04"]["status"], "open")

    def test_localhost_name_works(self):
        port = self.start(fixed=False)
        try:
            fs, out = self.verify(port, HAETAE_BASE_URL=f"http://localhost:{port}")
        finally:
            self.stop()
        self.assertEqual(fs["F-01"].get("verified", {}).get("result"), "VULNERABLE", out)

    def test_remote_target_refused(self):
        fs, out = self.verify(9, HAETAE_BASE_URL="http://192.0.2.10:9")
        self.assertTrue(all("verified" not in f for f in fs.values()))
        self.assertIn("건너뜀", out)

    def test_server_down_is_error_not_fixed(self):
        fs, out = self.verify(free_port())
        self.assertIn("연결 실패", out)
        self.assertTrue(all(f["status"] == "open" for f in fs.values()))

    def test_env_file(self):
        port = self.start(fixed=False)
        try:
            with open(".haetae/repro/env", "w") as fh:
                fh.write(f"HAETAE_BASE_URL=http://127.0.0.1:{port}\nHAETAE_TOKEN_USER_A=user-a\n"
                         "HAETAE_AUTH_HEADER='Authorization: Bearer {token}'\n")
            rc, out = run("verify", "--lang", "ko")
        finally:
            self.stop()
        fs = {f["id"]: f for f in haetae.load()["findings"]}
        self.assertEqual(fs["F-01"].get("verified", {}).get("result"), "VULNERABLE", out)


class Commands(unittest.TestCase):
    def test_command_files(self):
        d = os.path.join(ROOT, "commands")
        names = sorted(os.listdir(d))
        self.assertEqual(names, ["audit-config.md", "deps.md", "export.md", "fix.md", "handoff.md", "report.md", "repro.md",
                                 "review.md", "scan.md", "threat-model.md", "verify.md"])
        for name in names:
            text = read(os.path.join(d, name))
            with self.subTest(name):
                self.assertTrue(text.startswith("---\n"))
                head = text.split("---\n")[1]
                self.assertRegex(head, r"(?m)^description: \S")
                # Claude invokes commands from plain requests too: say when, and give Korean and English examples.
                desc = re.search(r"(?m)^description: (.*)$", head).group(1)
                when = re.search(r"(?m)^when_to_use: (.*)$", head)
                self.assertIn("Use when", desc)
                self.assertIsNotNone(when)
                self.assertRegex(when.group(1), r"[가-힣]")
                self.assertRegex(when.group(1), r"'[A-Za-z][^']+'")
                self.assertLess(len(desc) + len(when.group(1)), 1536)
                self.assertNotRegex(head, r"(?m)^disable-model-invocation: true")
                for sub in re.findall(r'scripts/haetae" (\w+)', text):
                    self.assertIn(sub, ("scan", "show", "validate", "merge", "plan", "report", "repro", "verify", "deps", "audit", "mark",
                                        "export", "handoff"))

    def test_launcher(self):
        bash = haetae.find_bash()
        if not bash:
            self.skipTest("no bash")
        out = subprocess.run([bash, os.path.join(ROOT, "scripts", "haetae"), "validate", REVIEW], capture_output=True)
        self.assertEqual(out.stdout.decode().strip(), "valid")


if __name__ == "__main__":
    unittest.main()
