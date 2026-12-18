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


def finding(**over):
    f = {"id": "F-01", "severity": "high", "title": "t", "location": {"file": "a.py", "line": 1}, "cwe": "CWE-639",
         "repro": {"method": "GET", "path": "/api/x/1", "as": "user-a", "expect_vulnerable": [200], "expect_fixed": [404]}}
    f.update(over)
    return {"findings": [f]}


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
        self.assertEqual(haetae.validate(finding(kisa="K3-02"), check_kisa=False), [])
        for ok in ("K2-02", "-", None, "K2-02 부적절한 인가"):
            with self.subTest(ok):
                self.assertEqual(haetae.validate(finding(kisa=ok)), [])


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
        with open("blob.py", "wb") as fh:
            fh.write(b"\0\0eval(s)\n")
        run("scan", ".")
        self.assertEqual(haetae.load()["findings"], [])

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
        self.assertEqual(names, ["audit-config.md", "deps.md", "fix.md", "report.md", "repro.md", "review.md", "scan.md", "threat-model.md", "verify.md"])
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
                    self.assertIn(sub, ("scan", "show", "validate", "merge", "report", "repro", "verify", "deps", "audit", "mark"))

    def test_launcher(self):
        bash = haetae.find_bash()
        if not bash:
            self.skipTest("no bash")
        out = subprocess.run([bash, os.path.join(ROOT, "scripts", "haetae"), "validate", REVIEW], capture_output=True)
        self.assertEqual(out.stdout.decode().strip(), "valid")


if __name__ == "__main__":
    unittest.main()
