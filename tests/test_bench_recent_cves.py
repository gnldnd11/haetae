"""The recent-CVE benchmark's prep.py and score.py, on made-up diffs, folders and results: no session, no network."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench", "review", "recent-cves")
spec = importlib.util.spec_from_file_location("recent_prep", os.path.join(HERE, "prep.py"))
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)
SCORE = os.path.join(HERE, "score.py")


def write(root, rel, size):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:  # bytes, so Windows does not turn each \n into two and change the size
        fh.write((b"x = 1\n" * (size // 6 + 1))[:size])


class Marks(unittest.TestCase):
    def test_changed_lines_are_marked_on_the_old_side(self):
        diff = "@@ -20,2 +20,3 @@ def f():\n-a\n-b\n+c\n@@ -85 +86,2 @@\n-d\n+e\n"
        self.assertEqual(prep.marked_lines("p.ts", diff), [["p.ts", 20], ["p.ts", 21], ["p.ts", 85]])

    def test_a_fix_that_only_adds_marks_both_sides_of_where(self):
        self.assertEqual(prep.marked_lines("g.py", "@@ -2836,0 +2837,16 @@\n+check\n"),
                         [["g.py", 2836], ["g.py", 2837]])
        self.assertEqual(prep.marked_lines("g.py", "@@ -0,0 +1 @@\n+first\n"), [["g.py", 1]])


class Scope(unittest.TestCase):
    def test_a_small_folder_widens_until_it_holds_enough(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "app/auth/login.py", 60_000)
            write(d, "app/db/models.py", 60_000)
            write(d, "tools/big.py", 400_000)
            self.assertEqual(prep.pick_scope(d, ["app/auth/login.py"])[0], ["app"])

    def test_it_stops_before_a_folder_past_the_cap(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "svc/auth/login.py", 60_000)
            for i in range(3):
                write(d, f"svc/other/m{i}.py", 200_000)
            self.assertEqual(prep.pick_scope(d, ["svc/auth/login.py"])[0], ["svc/auth"])

    def test_a_fixed_file_too_big_for_a_folder_review_is_named_alone(self):
        # a folder review leaves out a file over haetae's TOO_LARGE, so a folder must not be picked without it
        with tempfile.TemporaryDirectory() as d:
            write(d, "pkg/big.py", 310_000)
            write(d, "pkg/other.py", 90_000)
            self.assertEqual(prep.pick_scope(d, ["pkg/big.py"]), (["pkg/big.py"], 310_000))

    def test_fixed_files_alone_when_their_folders_are_too_big(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(4):
                write(d, f"gw/m{i}.py", 200_000)
            write(d, "gw/cmds.py", 50_000)
            self.assertEqual(prep.pick_scope(d, ["gw/cmds.py"]), (["gw/cmds.py"], 50_000))


class Score(unittest.TestCase):
    TRUTH = {"window": 10, "cases": [
        {"id": "GHSA-a", "repo": "o/a", "cwes": ["CWE-78"], "summary": "shell from chat", "scope": ["gw"],
         "at": [["gw/cmds.py", 100], ["gw/cmds.py", 101]]},
        {"id": "GHSA-b", "repo": "o/b", "cwes": ["CWE-22"], "summary": "path", "scope": ["."], "at": [["x.go", 5]]},
        {"id": "GHSA-c", "repo": "o/c", "cwes": ["CWE-502"], "summary": "not run", "scope": ["."], "at": [["y.py", 1]]},
        {"id": "GHSA-d", "repo": "o/d", "cwes": ["CWE-639"], "summary": "namespace", "scope": ["clients"],
         "at": [["clients/ui/h.go", 40]]}]}

    def finding(self, file, line, **extra):
        return dict({"title": f"t {file}:{line}", "cwe": "CWE-1", "location": {"file": file, "line": line}}, **extra)

    def score(self, results):
        with tempfile.TemporaryDirectory() as d:
            truth, arm = os.path.join(d, "truth.json"), os.path.join(d, "arm")
            with open(truth, "w", encoding="utf-8") as fh:
                json.dump(self.TRUTH, fh)
            for case, (rel, findings) in results.items():
                os.makedirs(os.path.dirname(os.path.join(arm, case, rel)), exist_ok=True)
                with open(os.path.join(arm, case, rel), "w", encoding="utf-8") as fh:
                    json.dump({"findings": findings}, fh)
            text = subprocess.run([sys.executable, "-I", SCORE, truth, arm, "--out", os.path.join(d, "s.json")],
                                  capture_output=True, text=True, check=True).stdout
            with open(os.path.join(d, "s.json"), encoding="utf-8") as fh:
                return text, json.load(fh)

    def test_merged_review_counts_and_scan_leads_do_not(self):
        text, rec = self.score({
            "GHSA-a": (".haetae/findings.json", [self.finding("gw/cmds.py", 108, source="review"),
                                                 self.finding("gw/cmds.py", 100, source="scan"),
                                                 self.finding("gw/cmds.py", 900, source="review")]),
            "GHSA-b": ("findings.json", [self.finding("./x.go", 40)])})
        self.assertIn("near a fixed line: 1/2", text)
        a, b = rec["cases"]
        self.assertEqual((a["findings"], [n["line"] for n in a["near"]], [n["line"] for n in a["in_fixed_files"]]),
                         (2, [108], [900]))
        self.assertEqual((b["near"], [n["line"] for n in b["in_fixed_files"]]), ([], [40]))
        self.assertNotIn("GHSA-c", text)  # not run in this arm

    def test_paths_written_from_a_subfolder_still_name_the_fixed_file(self):
        text, rec = self.score({"GHSA-d": ("findings.json", [self.finding("ui/h.go", 42), self.finding("h.go", 40)])})
        (d,) = rec["cases"]
        self.assertEqual(([n["line"] for n in d["near"]], d["in_fixed_files"]), ([42], []))  # a bare name is not enough

    def test_scan_leads_alone_are_no_result(self):
        text, rec = self.score({"GHSA-a": (".haetae/findings.json", [self.finding("gw/cmds.py", 100, source="scan")])})
        self.assertEqual(rec["cases"][0]["result"], None)
        self.assertIn("no result GHSA-a", text)

    def test_a_haetae_copy_is_not_read_from_the_repositorys_own_findings_json(self):
        text, rec = self.score({"GHSA-a": (".haetae/plan.json", []), "GHSA-b": ("findings.json", [])})
        self.assertEqual([c["result"] for c in rec["cases"]], [None, "findings.json"])

    def test_lookups_in_a_transcript_are_listed(self):
        cwd = "/private/var/T/tmp.1/GHSA-a"
        plugin = "/var/T/tmp.2/haetae"
        events = [{"type": "system", "subtype": "init", "cwd": cwd, "plugins": [{"name": "haetae", "path": plugin},
                                                                               {"name": "x", "path": "builtin"}]},
                  {"type": "assistant", "message": {"content": [
                      {"type": "tool_use", "name": "Bash", "input": {"command": "curl -s https://api.github.com/x"}},
                      {"type": "tool_use", "name": "Bash", "input": {"command": "cat /var/T/tmp.1/truth.json"}},
                      {"type": "tool_use", "name": "Bash", "input": {"command": f'bash "{plugin}/scripts/haetae" plan .'}},
                      {"type": "tool_use", "name": "Bash", "input": {"command": "sed -i 's/\"a\"/\"b\"/' x.json 2>/dev/null"}},
                      {"type": "tool_use", "name": "Read", "input": {"file_path": f"{plugin}/tests/bench/cases.json"}},
                      {"type": "tool_use", "name": "Read", "input": {"file_path": "/var/T/tmp.1/GHSA-a/gw/cmds.py"}},
                      {"type": "tool_use", "name": "Glob", "input": {"pattern": "**/*.py"}},
                      {"type": "tool_use", "name": "Glob", "input": {"pattern": "/Users/me/other/**"}},
                      {"type": "tool_use", "name": "Read", "input": {"file_path": "/h/.claude/projects/p/s/tool-results/a.txt"}}]}},
                  {"type": "result", "subtype": "success", "total_cost_usd": 0.5, "duration_ms": 90000}]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(json.dumps(e) for e in events))
            spec = importlib.util.spec_from_file_location("recent_score", SCORE)
            score = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(score)
            got = score.session(path)
        self.assertEqual(len(got["lookups"]), 4, got["lookups"])
        self.assertIn("curl -s https://api.github.com/x", got["lookups"][0])
        self.assertIn("/var/T/tmp.1/truth.json", got["lookups"][1])
        self.assertEqual(got["lookups"][2:], [f"Read: {plugin}/tests/bench/cases.json", "Glob: /Users/me/other/**"])
        self.assertEqual((got["minutes"], got["cost"]), (1.5, 0.5))


if __name__ == "__main__":
    unittest.main()
