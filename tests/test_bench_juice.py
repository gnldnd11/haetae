"""score.py for the Juice Shop benchmark, on a made-up truth and review: it runs no session and needs no network."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench", "review", "juice", "score.py")
TRUTH = {"window": 5, "flaws": [
    {"id": "forgedReviewChallenge", "at": [["routes/updateProductReviews.ts", 17]]},
    {"id": "noSqlReviewsChallenge", "at": [["routes/updateProductReviews.ts", 18]]},
    {"id": "localXssChallenge", "at": [["frontend/src/app/search-result/search-result.component.ts", 136]]}]}
JOINED = {"title": "Review update has no ownership check and accepts operator objects as _id", "cwe": "CWE-639",
          "location": {"file": "routes/updateProductReviews.ts", "line": 17}}
OWNER = {"title": "Any user can edit any review", "cwe": "CWE-639",
         "location": {"file": "routes/updateProductReviews.ts", "line": 17}}
OPERATOR = {"title": "Review id accepts MongoDB operator objects", "cwe": "CWE-943",
            "location": {"file": "routes/updateProductReviews.ts", "line": 18}}


class JuiceScore(unittest.TestCase):
    def score(self, findings, *extra):
        with tempfile.TemporaryDirectory() as d:
            truth, review, out = (os.path.join(d, n) for n in ("truth.json", "review.json", "score.json"))
            for path, data in ((truth, TRUTH), (review, {"findings": findings})):
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
            text = subprocess.run([sys.executable, "-I", SCORE, truth, review, "--out", out, *extra],
                                  capture_output=True, text=True, check=True).stdout
            with open(out, encoding="utf-8") as fh:
                return text, json.load(fh)

    def test_joined_finding_is_listed(self):
        text, rec = self.score([JOINED])
        self.assertIn("marked: found 1/3", text)
        self.assertIn("near two flaws, one of them missed: 1", text)
        self.assertEqual(rec["near_two"][0]["near"], ["forgedReviewChallenge", "noSqlReviewsChallenge"])

    def test_split_findings_count_twice(self):
        text, rec = self.score([OWNER, OPERATOR])
        self.assertIn("marked: found 2/3", text)
        self.assertNotIn("near two flaws", text)
        self.assertEqual(rec["near_two"], [])

    def test_scan_leads_in_findings_json_do_not_count(self):
        lead = dict(OPERATOR, source="scan")
        text, _ = self.score([dict(OWNER, source="review"), lead])
        self.assertIn("marked: found 1/3, findings 1", text)

    def test_scope_keeps_its_flaws(self):
        text, rec = self.score([OWNER, OPERATOR], "--scope", "routes")
        self.assertIn("scope routes: 2 marked flaws", text)
        self.assertIn("marked: found 2/2", text)
        self.assertEqual([r["id"] for r in rec["marked"]], ["forgedReviewChallenge", "noSqlReviewsChallenge"])


if __name__ == "__main__":
    unittest.main()
