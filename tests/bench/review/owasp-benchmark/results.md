# OWASP Benchmark results

OWASP Benchmark Java commit `86d670ff5ef683a73ba81926c7ba69412e77d364`, sample made by `prep.py` with three real flaws and
three decoys from each of the eleven kinds (66 cases, seed 1), two sessions of 33 cases each with the helpers and the
algorithm properties. A case counts when a finding in its file names a CWE of its kind (`score.py`). The score is the
found rate minus the decoy rate, as in the Benchmark's own scorecards.

| Date | Plugin | Model | Real flaws found | Decoys flagged | Score | Files read | Cost |
|---|---|---|---|---|---|---|---|
| 2026-12-19 | 0.6.9 | sonnet | 33/33 | 1/33 | 97 | 55/55, 60/60 | $1.09 |

The flagged decoy in the 0.6.9 run (weakrand): the case draws a remember-me token with `SecureRandom`, which the
Benchmark counts as safe, but from `nextInt(99)`, so the token has 99 values. The finding says so ("Remember-me token
with only 99 possible values"); it is counted against the score all the same.

Sixty-six cases is a small sample: one more miss or one more flagged decoy moves the score by three. Run with
`PER=10` (220 cases) for a firmer number.
