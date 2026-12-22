"""prep.py of the OWASP Benchmark sample: how cases are drawn. No checkout, no session, no network."""
import importlib.util
import os
import random
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bench_owasp_prep",
                                              os.path.join(HERE, "bench", "review", "owasp-benchmark", "prep.py"))
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)

GROUPS = {(kind, real): [f"{kind}{real:d}{i:03d}" for i in range(40)]
          for kind in ("sqli", "xss", "hash") for real in (True, False)}


class Draw(unittest.TestCase):
    def test_a_seed_draws_the_same_cases_each_time(self):
        self.assertEqual(prep.draw(GROUPS, 3, 1), prep.draw(GROUPS, 3, 1))

    def test_each_group_gives_the_number_asked(self):
        self.assertEqual({k: len(v) for k, v in prep.draw(GROUPS, 3, 2).items()}, {k: 3 for k in GROUPS})

    def test_a_sample_that_leaves_out_a_seed_shares_no_case_with_it(self):
        taken = {n for names in prep.draw(GROUPS, 3, 1).values() for n in names}
        dev = {n for names in prep.draw(GROUPS, 3, 2, leave_out=1).values() for n in names}
        self.assertEqual((len(dev), taken & dev), (18, set()))

    def test_seed_1_is_drawn_as_before_draw_existed(self):
        # the sample every earlier row of results.md was measured on
        rng = random.Random(1)
        before = {key: rng.sample(sorted(names), 3) for key, names in sorted(GROUPS.items())}
        self.assertEqual(prep.draw(GROUPS, 3, 1), before)


if __name__ == "__main__":
    unittest.main()
