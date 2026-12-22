# OWASP Benchmark results

OWASP Benchmark Java commit `86d670ff5ef683a73ba81926c7ba69412e77d364`, sample made by `prep.py` with three real flaws and
three decoys from each of the eleven kinds (66 cases, seed 1), two sessions of 33 cases each with the helpers and the
algorithm properties. A case counts when a finding in its file names a CWE of its kind (`score.py`). The score is the
found rate minus the decoy rate, as in the Benchmark's own scorecards.

| Date | Plugin | Model | Real flaws found | Decoys flagged | Score | Files read | Cost |
|---|---|---|---|---|---|---|---|
| 2026-12-19 | 0.6.9 | sonnet | 33/33 | 1/33 | 97 | 55/55, 60/60 | $1.09 |
| 2026-12-19 | 0.6.11 | sonnet | 33/33 | 4/33 | 88 | 56/56, 55/55 | $1.04 |
| 2026-12-22 | 0.7.14 draft | sonnet | 31/33 | 2/33 | 88 | 55/55, 55/55 | $1.47 |
| 2026-12-22 | 0.7.15 draft | sonnet | 32/33 | 9/33 | 70 | 55/55, 55/55 (checked against the Reads) | $1.67 |
| 2026-12-22 | 0.7.17 | sonnet | 33/33 | 2/33 | 94 | 55/55, 55/55 | $1.56 |
| 2026-12-22 | 0.7.17, again | sonnet | 32/33 | 2/33 | 91 | 55/55, 55/55 | $1.53 |

The flagged decoy in the 0.6.9 run (weakrand): the case draws a remember-me token with `SecureRandom`, which the
Benchmark counts as safe, but from `nextInt(99)`, so the token has 99 values. The finding says so ("Remember-me token
with only 99 possible values"); it is counted against the score all the same.

Sixty-six cases is a small sample: one more miss or one more flagged decoy moves the score by three. Run with
`PER=10` (220 cases) for a firmer number.

The decoys flagged in the 0.6.11 run (sqli, ldapi, xss, trustbound) all pass the request value through the same helper:
it goes into a list between two constants, the first is removed, and index 1 is read, which is the constant "moresafe".
The 0.6.9 run read the same four cases right, and the rows added in 0.6.11 do not touch these kinds, so the difference
is run-to-run spread.

The 0.7.14 draft run first scored 0: since 0.7.0 a session whose scope is more than one batch merges the batches into
`.haetae/findings.json` and writes no `review.json`, and `run.sh` read only `review.json`. It now reads
`findings.json` when it holds review findings (as the Juice Shop runner does), and `score.py` counts only those, not the
scan's leads. Scored again from the same sessions: 31 of 33 real flaws and 2 decoys. Missed with both files read and no
finding on them: an insecure cookie made with `setSecure(false)` (Case9b5d60) and a session attribute named by a cookie
value (Case3d7645, trust boundary). Flagged decoys: the same 99-value remember-me token as in 0.6.9 (weakrand), and an
LDAP filter (ldapi) built from the list helper's constant. Each session's 55 files (its 33 cases, the helpers and the
properties) are now read in two batches, each by its own reviewer, and the runs cost more than the two before
batching (0.7.0).

The 0.7.15 draft runs. A first run is not in the table: its second session ran `haetae plan` with 2 of its 33 case
files and the two folders, so 31 cases were never planned or read, and it scored 45 (the first session alone found all
15 of its real flaws and flagged none of its 18 decoys). The reviewer typed the scope's paths into `plan` itself and
shortened a long list; `review.md` now spells out `plan $ARGUMENTS`, the scope as given, for it to run as written. In
the run after it both sessions planned all 55 files. Coverage in that run is counted from what Read returned
(`.haetae/reads.jsonl`, written by the Read hook): every file of both sessions was read whole, 61 and 56 Reads. One
batch reviewer of the first session flagged eight decoys, cases the run before read right: four choose between the
request value and a constant with a condition on constants, such as `(7 * 18) + num > 200 ? "constant" : param` with
`num = 106`, which always picks the constant; three take the value from the list helper that leaves only constants; one
is a decoy for another reason. The second session flagged the 99-value remember-me token again. No rule was written
from this, so the set stays one it was not tuned on; the score moves more from run to run than the earlier rows
showed.

The 0.7.17 runs, twice with nothing changed between them, scored 94 and 91: two decoys each (sqli and trustbound, then
sqli and weakrand) and one real flaw missed in the second (securecookie). 0.7.17 adds checklist rows for parsers and
libraries (`agents/security-reviewer.md` Step 2b); on this set they did not add flagged decoys. From these runs on,
`run.sh` gives each session an empty temporary folder of its own, away from `truth.json` and the full checkout, and a
copy of the plugin taken when the run starts, without its tests and READMEs. Before, sessions ran one folder below
`truth.json`, with the working plugin; no transcript had opened it. These runs had the first wording of the rule on the
language of findings, without the line against opening files outside the scope to find it; no session read outside its
folder and every title was in English, so the scores stand.

## Development sample

Rules against flagged decoys are written from a second sample, never from the one above: `SEED=2 LEAVE_OUT=1` draws
66 other cases the same way, none of them in the seed 1 sample (`prep.py`, checked in
`tests/test_bench_owasp_benchmark.py`).

| Date | Plugin | Model | Real flaws found | Decoys flagged | Score | Files read | Cost |
|---|---|---|---|---|---|---|---|
| 2026-12-22 | 0.7.17 | sonnet | 31/33 | 9/33 | 67 | 55/55, 55/55 | $1.48 |

