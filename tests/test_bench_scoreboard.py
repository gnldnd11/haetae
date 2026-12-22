"""scoreboard.py: how runs become one score a reviewer. No session, no network."""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bench_scoreboard", os.path.join(HERE, "bench", "scoreboard", "scoreboard.py"))
sb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sb)

SETS = {"recent": {"total": 12}, "benchmark": {"real": 33, "decoys": 33}, "juice": {"total": 24}, "nodegoat": {"total": 19}}


def full(model, found, **tool):
    """One run of every set, each finding found flaws and flagging no decoy."""
    return [dict(tool, set=s, model=model, found=found, decoys=0) for s in ("recent", "benchmark", "juice", "nodegoat")]


def rows(runs, **kw):
    return {label: (cells, total) for _, label, cells, total in sb.board({"sets": SETS, "runs": runs}, **kw)}


class Board(unittest.TestCase):
    def test_total_weighs_the_sets_50_30_10_10(self):
        runs = [{"set": "recent", "model": "m", "found": 6},          # 50
                {"set": "benchmark", "model": "m", "found": 33, "decoys": 0},  # 100
                {"set": "juice", "model": "m", "found": 24}, {"set": "nodegoat", "model": "m", "found": 0}]  # 100, 0
        _, total = rows(runs)["m"]
        self.assertAlmostEqual(total, (50 * 50 + 30 * 100 + 10 * 100 + 10 * 0) / 100)

    def test_a_missing_set_leaves_the_total_out_instead_of_counting_zero(self):
        cells, total = rows([{"set": "recent", "model": "m", "found": 12}])["m"]
        self.assertEqual((cells["recent"][0], cells["benchmark"][0], total), (100, None, None))

    def test_runs_of_a_row_are_averaged_and_their_spread_shown(self):
        runs = [{"set": "recent", "model": "m", "found": f} for f in (7, 8, 9)]
        score, text, n = rows(runs, lang="en")["m"][0]["recent"]
        self.assertAlmostEqual(score, 100 * 8 / 12)
        self.assertEqual((text, n), ("66.7% (7~9/12, n=3)", 3))

    def test_benchmark_is_tpr_minus_fpr_and_shows_precision(self):
        score, text, _ = rows([{"set": "benchmark", "model": "m", "found": 30, "decoys": 6}],
                              lang="en")["m"][0]["benchmark"]
        self.assertAlmostEqual(score, 100 * (30 / 33 - 6 / 33))
        self.assertEqual(text, "72.7 (TPR 90.9%, FPR 18.2%, precision 83.3%, n=1)")

    def test_benchmark_with_nothing_flagged_shows_no_precision(self):
        _, text, _ = rows([{"set": "benchmark", "model": "m", "found": 0, "decoys": 0}], lang="en")["m"][0]["benchmark"]
        self.assertEqual(text, "0.0 (TPR 0.0%, FPR 0.0%, n=1)")

    def test_a_set_with_no_run_is_shown_as_not_run(self):
        cells, total = rows([{"set": "juice", "model": "m", "found": 11}], lang="en")["m"]
        self.assertEqual((cells["juice"][1], cells["nodegoat"], total), ("45.8% (11/24, n=1)", (None, "not run", 0), None))

    def test_rows_are_ordered_by_total_and_rows_without_one_come_last(self):
        runs = full("z", 10) + full("a", 5) + [{"set": "recent", "model": "m", "found": 12}]
        self.assertEqual([label for _, label, _, _ in sb.board({"sets": SETS, "runs": runs})], ["z", "a", "m"])

    def test_a_tool_is_set_against_the_same_model_with_no_tool(self):
        runs = (full("m", 6) + full("m", 6) + full("m", 12, tool="t", version="1")
                + [{"set": "recent", "model": "m", "tool": "t", "version": "1", "found": 12}]
                + [{"set": "recent", "model": "m", "tool": "u", "version": "2", "found": 12}]       # no total
                + [{"set": "juice", "tool": "Semgrep", "version": "1", "found": 4}]                  # no model
                + [{"set": "recent", "model": "q", "found": 6}] + full("q", 12, tool="t", version="1"))  # base has no total
        board = sb.board({"sets": SETS, "runs": runs})
        self.assertEqual(sb.versus(board), ["m + t 1 against m: +36.1 points (fewest runs in a set 1 against 2; "
                                            "no significance test yet)"])
        self.assertEqual(sb.versus(board, "ko"), ["m + t 1 대 m: 종합 +36.1점 (항목별 최소 측정 횟수 1 대 2, 통계 검정 전)"])

    def test_a_scores_file_without_the_benchmark_set_still_prints(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "scores.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"sets": {"recent": {"total": 12}}, "runs": [{"set": "recent", "model": "m", "found": 6}]}, f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                sb.main([path])
        self.assertIn("| m | 50.0% (6/12, n=1) |", out.getvalue())

    def test_only_the_latest_version_of_a_tool_shows_unless_all_is_asked(self):
        runs = [{"set": "recent", "model": "m", "tool": "t", "version": v, "found": 5} for v in ("0.7.9", "0.7.10")]
        self.assertEqual(sorted(rows(runs)), ["m + t 0.7.10"])
        self.assertEqual(sorted(rows(runs, show_all=True)), ["m + t 0.7.10", "m + t 0.7.9"])

    def test_a_draft_is_its_own_row_shown_with_all_only_and_never_the_latest(self):
        runs = [{"set": "recent", "model": "m", "tool": "t", "version": "0.7.9", "found": 5},
                {"set": "recent", "model": "m", "tool": "t", "version": "0.7.10", "draft": "first draft", "found": 9}]
        self.assertEqual(sorted(rows(runs)), ["m + t 0.7.9"])
        self.assertEqual(sorted(rows(runs, show_all=True)), ["m + t 0.7.10 first draft", "m + t 0.7.9"])

    def test_lang_as_the_last_argument_falls_back_to_english(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sb.main(["--lang"])
        self.assertTrue(out.getvalue().startswith("| Reviewer |"))

    def test_a_tool_with_no_model_is_its_own_row(self):
        self.assertIn("Semgrep 1.190.0", rows([{"set": "juice", "tool": "Semgrep", "version": "1.190.0", "found": 4}]))

    def test_the_recorded_runs_parse_and_name_known_sets(self):
        with open(os.path.join(HERE, "bench", "scoreboard", "scores.json"), encoding="utf-8") as f:
            data = json.load(f)
        self.assertTrue({r["set"] for r in data["runs"]} <= set(data["sets"]))
        self.assertTrue(sb.board(data))


if __name__ == "__main__":
    unittest.main()
