# OWASP Benchmark results

OWASP Benchmark Java commit `86d670ff5ef683a73ba81926c7ba69412e77d364`, sample made by `prep.py` with three real flaws and
three decoys from each of the eleven kinds (66 cases, seed 1), two sessions of 33 cases each with the helpers and the
algorithm properties. A case counts when a finding in its file names a CWE of its kind (`score.py`). The score is the
found rate minus the decoy rate, as in the Benchmark's own scorecards.

| Date | Plugin | Model | Real flaws found | Decoys flagged | Score | Files read | Cost |
|---|---|---|---|---|---|---|---|
| 2026-12-19 | 0.6.9 | sonnet | 33/33 | 1/33 | 97 | 55/55, 60/60 | $1.09 |
| 2026-12-19 | 0.6.11 | sonnet | 33/33 | 4/33 | 88 | 56/56, 55/55 | $1.04 |

The flagged decoy in the 0.6.9 run (weakrand): the case draws a remember-me token with `SecureRandom`, which the
Benchmark counts as safe, but from `nextInt(99)`, so the token has 99 values. The finding says so ("Remember-me token
with only 99 possible values"); it is counted against the score all the same.

Sixty-six cases is a small sample: one more miss or one more flagged decoy moves the score by three. Run with
`PER=10` (220 cases) for a firmer number.

The decoys flagged in the 0.6.11 run (sqli, ldapi, xss, trustbound) all pass the request value through the same helper:
it goes into a list between two constants, the first is removed, and index 1 is read, which is the constant "moresafe".
The 0.6.9 run read the same four cases right, and the rows added in 0.6.11 do not touch these kinds, so the difference
is run-to-run spread.
