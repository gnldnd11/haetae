"""tests/bench/usage.py: which model answered a bench session, and its token counts."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench"))
import usage  # noqa: E402


def line(**d):
    return json.dumps(d) + "\n"


def answer(mid, model):
    return line(type="assistant", message={"id": mid, "model": model, "content": []})


def result(cost=1.5, basis="list", model="m-1", minutes=2, also=None, is_error=False):
    usage = {model: {"inputTokens": 10, "cacheReadInputTokens": 2000, "cacheCreationInputTokens": 300,
                     "outputTokens": 40, "costBasis": basis}}
    if also:
        usage[also] = {"inputTokens": 1288, "outputTokens": 30, "costBasis": basis}
    return line(type="result", num_turns=0, duration_ms=minutes * 60000, total_cost_usd=cost, is_error=is_error,
                modelUsage=usage)


class UsageTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name, *lines):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
        return path

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = usage.main(list(argv))
        return code, out.getvalue()

    def test_a_response_streamed_in_several_lines_counts_once_and_synthetic_is_left_out(self):
        p = self.write("a.jsonl", answer("r1", "m-1"), answer("r1", "m-1"), answer("r2", "m-1"),
                       answer("s1", "<synthetic>"), result())
        r = usage.read(p)
        self.assertEqual(r["models"], {"m-1": 2})
        self.assertEqual(r["tokens"], [10, 2000, 300, 40])
        self.assertEqual(r["minutes"], 2)
        self.assertEqual(r["cost"], 1.5)

    def test_every_response_from_the_expected_model_passes(self):
        self.write("a.jsonl", answer("r1", "m-1-fast"), result())
        code, out = self.run_main(self.dir.name, "--expect", "m-1")
        self.assertEqual(code, 0)
        self.assertIn("every response came from m-1*", out)

    def test_a_response_from_another_model_fails(self):
        # the sdns case: the last responses of a session came from another model
        self.write("a.jsonl", answer("r1", "m-1"), answer("r2", "m-0"), result())
        code, out = self.run_main(self.dir.name, "--expect", "m-1")
        self.assertEqual(code, 1)
        self.assertIn("m-0 (1), m-1 (1) WRONG MODEL", out)

    def test_a_session_with_no_result_fails_when_a_model_is_expected(self):
        self.write("a.jsonl", answer("r1", "m-1"))
        code, out = self.run_main(self.dir.name, "--expect", "m-1")
        self.assertEqual(code, 1)
        self.assertIn("no result", out)
        self.assertEqual(self.run_main(self.dir.name)[0], 0)

    def test_cost_is_shown_only_when_priced_at_list(self):
        self.write("a.jsonl", answer("r1", "deepseek-x"), result(cost=0.0, basis="unknown", model="deepseek-x"))
        self.write("b.jsonl", answer("r1", "m-1"), result(cost=2.0))
        _, out = self.run_main(self.dir.name)
        rows = {ln.split("\t")[0]: ln.split("\t") for ln in out.splitlines()}
        a = next(v for k, v in rows.items() if k.endswith("a.jsonl"))
        b = next(v for k, v in rows.items() if k.endswith("b.jsonl"))
        self.assertEqual(a[-1], "-")
        self.assertEqual(b[-1], "$2.00")
        total = rows["total"]
        self.assertEqual(total[3:7], ["20", "4.0k", "600", "80"])

    def test_a_billed_model_that_sent_no_response_fails_unless_allowed(self):
        # Claude Code's background calls show only in the result's modelUsage
        self.write("a.jsonl", answer("r1", "m-1"), result(also="small-9"))
        code, out = self.run_main(self.dir.name, "--expect", "m-1")
        self.assertEqual(code, 1)
        self.assertIn("m-1 (1) + billed small-9 (1.3k tokens) WRONG MODEL", out)
        self.assertEqual(self.run_main(self.dir.name, "--expect", "m-1", "--allow", "small")[0], 0)

    def test_a_failed_session_with_no_response_fails(self):
        # a provider that refuses the key or the model id: only Claude Code's own message, and an error result
        self.write("a.jsonl", answer("s1", "<synthetic>"), result(cost=0.0, is_error=True))
        code, out = self.run_main(self.dir.name, "--expect", "m-1")
        self.assertEqual(code, 1)
        self.assertIn("NO RESPONSE ERROR", out)
        self.assertIn("ERROR", self.run_main(self.dir.name)[1])

    def test_no_transcripts(self):
        self.assertEqual(self.run_main(self.dir.name)[0], 1)


if __name__ == "__main__":
    unittest.main()
