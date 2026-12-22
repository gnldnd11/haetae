"""scoreboard.py: how runs become one score a reviewer. No session, no network."""
import contextlib
import importlib.util
import io
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bench_scoreboard", os.path.join(HERE, "bench", "scoreboard", "scoreboard.py"))
sb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sb)

SETS = {"recent": {"total": 12}, "benchmark": {"real": 33, "decoys": 33}, "juice": {"total": 33}, "nodegoat": {"total": 19}}


def rows(runs, **kw):
    return {label: (cells, total) for label, cells, total in sb.board({"sets": SETS, "runs": runs}, **kw)}


class Board(unittest.TestCase):
    def test_total_weighs_the_three_sets_50_30_20(self):
        runs = [{"set": "recent", "model": "m", "found": 6},          # 50
                {"set": "benchmark", "model": "m", "found": 33, "decoys": 0},  # 100
                {"set": "juice", "model": "m", "found": 33}, {"set": "nodegoat", "model": "m", "found": 0}]  # 50
        _, total = rows(runs)["m alone"]
        self.assertAlmostEqual(total, (50 * 50 + 30 * 100 + 20 * 50) / 100)

    def test_a_missing_set_leaves_the_total_out_instead_of_counting_zero(self):
        cells, total = rows([{"set": "recent", "model": "m", "found": 12}])["m alone"]
        self.assertEqual((cells["recent"][0], cells["benchmark"][0], total), (100, None, None))

    def test_runs_of_a_row_are_averaged_and_their_spread_shown(self):
        runs = [{"set": "recent", "model": "m", "found": f} for f in (7, 8, 9)]
        score, note = rows(runs, lang="en")["m alone"][0]["recent"]
        self.assertAlmostEqual(score, 100 * 8 / 12)
        self.assertEqual(note, "7~9 of 12, 3 runs")

    def test_benchmark_subtracts_the_share_of_decoys_flagged(self):
        score, _ = rows([{"set": "benchmark", "model": "m", "found": 33, "decoys": 3}])["m alone"][0]["benchmark"]
        self.assertAlmostEqual(score, 100 * (1 - 3 / 33))

    def test_apps_need_both_apps_for_a_score_but_show_the_one_run(self):
        score, note = rows([{"set": "juice", "model": "m", "found": 11}], lang="en")["m alone"][0]["apps"]
        self.assertEqual((score, note), (None, "juice 11 of 33, nodegoat not run"))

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
