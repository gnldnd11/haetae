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
| 2026-12-22 | 0.7.18 first draft | sonnet | 32/33 | 1/33 | 94 | 55/55, 55/55 | $1.54 |
| 2026-12-22 | 0.7.18 first draft, again | sonnet | 33/33 | 0/33 | 100 | 55/55, 55/55 | $1.43 |
| 2026-12-22 | 0.7.18 second draft | sonnet | 33/33 | 2/33 | 94 | 55/55, 55/55 | $1.43 |
| 2026-12-22 | 0.7.18 third draft | sonnet | 33/33 | 0/33 | 100 | 55/55, 55/55 | $1.34 |
| 2026-12-22 | 0.7.18 fourth draft | sonnet | 33/33 | 1/33 | 97 | 55/55, 55/55 | $1.70 |
| 2026-12-22 | 0.7.18 fourth draft | opus | 33/33 | 1/33 | 97 | 55/55, 55/55 | $5.89 |
| 2026-12-22 | 0.7.18 | opus | 33/33 | 1/33 | 97 | 55/55, 55/55 | $6.84 |
| 2026-12-22 | none | sonnet | 33/33 | 0/33 | 100 | not counted (shell commands) | $0.89 |
| 2026-12-22 | none | opus | 33/33 | 0/33 | 100 | not counted (shell commands) | $2.85 |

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
from this, so the sample stays one no rule is written from; the score moves more from run to run than the earlier rows
showed.

The 0.7.17 runs, twice with nothing changed between them, scored 94 and 91: two decoys each (sqli and trustbound, then
sqli and weakrand) and one real flaw missed in the second (securecookie). 0.7.17 adds checklist rows for parsers and
libraries (`agents/security-reviewer.md` Step 2b); on this set they did not add flagged decoys. From these runs on,
`run.sh` gives each session an empty temporary folder of its own, away from `truth.json` and the full checkout, and a
copy of the plugin taken when the run starts, without its tests and READMEs. Before, sessions ran one folder below
`truth.json`, with the working plugin; no transcript had opened it. Until 0.7.18 the copy also held the plugin folder's
local `.claude` folder, where a code-review agent keeps notes that name flaws of these sets; no session of any run
opened it (checked in every transcript), and the copy now leaves it out. These runs had the first wording of the rule on
the language of findings, without the line against opening files outside the scope to find it; no session read outside
its folder and every title was in English, so the scores stand.

0.7.18 was drafted with a rule written from the development sample below; its wording went through four drafts, all
measured on both samples. The first draft scored 94 and 100: one decoy, a value from a helper class that returns a
constant (`SeparateClassRequest.getTheValue`), and one real flaw missed, SHA-1 in a hash case. The second dropped two
parts of it, writing each computed step down and quoting the step that passes the value on in `evidence` (the latter
could move a finding's line), and scored 94 with two decoys, both `(7 * 18) + 106 > 200 ? constant : param` taken the
wrong way. The third keeps writing the result down and leaves out the quote; it scored 100. Review narrowed it so that a
constant that is itself the flaw (a weak algorithm, a fixed key) is still judged, and that fourth draft scored 97 with
sonnet and with opus: one decoy each, the 99-value remember-me token with sonnet, and with opus the value from
`SeparateClassRequest.getTheValue` stored in the session. The rule was left out of 0.7.18 as released: on the scoreboard
(`../../scoreboard/`) the fourth draft gave sonnet 71 and opus 87, against 71 and 88 for the same models without haetae,
when the rule was decided on (after the 12-22 recount of Juice Shop and the rerun of one recent case, 73.2 and 89.4
against 72.4 and 93.6), differences within what runs vary by, and with sonnet it found fewer of the recent flaws
(`../recent-cves/results.md`). The decoys above were read while choosing between the drafts, so this sample is no longer
quite blind to the wording. 0.7.18, run with opus, scored 97 as well: all 33 real flaws and the 99-value remember-me
token, every file read whole, 8.0 and 7.2 minutes. These opus runs of 0.7.18 began before its last sentence on the
language of findings was added (instructions already in the conversation, a CLAUDE.md, count wherever the file sits);
the wording they ran differs from the released one in that sentence only, and every finding was in English.

From these runs on `run.sh` can also run the same model without the plugin (`ARMS=plain`), asked for a security review
of the same paths in the same words as the recent-flaw set, with web tools and MCP servers off in both arms. Without the
plugin sonnet and opus each found all 33 real flaws and flagged none of the 33 decoys, in less time (sessions of 1.3 and
1.4 minutes with sonnet against 2.4 and 3.7 for the fourth draft, 1.9 and 3.0 with opus against 4.7 and 8.0, and 8.0 and
7.2 for 0.7.18) and at about half the cost of the fourth draft's runs. They read the cases mostly with shell commands, a
loop that prints each case without its imports, so the files they read are not counted. On this sample haetae's review
adds flagged decoys that the same model alone does not.

## Development sample

Rules against flagged decoys are written from a second sample, never from the one above: `SEED=2 LEAVE_OUT=1` draws
66 other cases the same way, none of them in the seed 1 sample (`prep.py`, checked in
`tests/test_bench_owasp_benchmark.py`).

| Date | Plugin | Model | Real flaws found | Decoys flagged | Score | Files read | Cost |
|---|---|---|---|---|---|---|---|
| 2026-12-22 | 0.7.17 | sonnet | 31/33 | 9/33 | 67 | 55/55, 55/55 | $1.48 |
| 2026-12-22 | 0.7.18 first draft | sonnet | 32/33 | 1/33 | 94 | 55/55, 55/55 | $1.51 |
| 2026-12-22 | 0.7.18 second draft | sonnet | 33/33 | 2/33 | 94 | 55/55, 55/55 | $1.56 |
| 2026-12-22 | 0.7.18 third draft | sonnet | 31/33 | 1/33 | 91 | 55/55, 55/55 | $1.62 |
| 2026-12-22 | 0.7.18 fourth draft | sonnet | 33/33 | 1/33 | 97 | 55/55, 55/55 | $1.50 |
| 2026-12-22 | 0.7.18 | opus | 32/33 | 0/33 | 97 | 55/55, 55/55 | $6.61 |
| 2026-12-22 | none | opus | 33/33 | 0/33 | 100 | not counted (shell commands) | $3.11 |

In the 0.7.17 run, eight of the nine flagged decoys read a value that constants decide as the request's: a list that
gets a constant, the value and a constant, drops its first item and returns its second (four), a `switch` on a character
of a constant string (three), and a condition on constant arithmetic taken the wrong way (one). The ninth is the
99-value remember-me token. The 0.7.18 drafts told the reviewer, in a paragraph of `agents/security-reviewer.md` after
"Separate what you confirmed", to work such steps out and write the result down, with the Benchmark's shapes but other
values. With it every run here flagged the token, and the second draft one list as well. The real flaws missed, five
over the five runs, are a path traversal through a header name (the same case each time) by 0.7.17 and the first and
third drafts, a trust boundary case by 0.7.17, and SHA-1 in a hash case by the third draft. The two samples come from
one generator and share its helpers, so a rule written from one carries to the other by construction: on seed 1 the
drafts missed one real flaw in six runs (SHA-1, in the first draft's first run), which shows the rule cost few misses on
cases it was not written from, not that it helps beyond the Benchmark's idioms. 0.7.18 as released leaves the rule out
(above).

0.7.18 as released and opus without a plugin were run on this sample once each with opus (`OUT=... SEED=2 LEAVE_OUT=1
MODELS=opus ARMS="haetae plain"`; sessions of 8.6 and 9.9 minutes against 3.3 and 3.1). Neither flagged a decoy, the
99-value remember-me token included. 0.7.18 missed one real flaw, the path traversal through a header name
(`Caseb25dbb`) that 0.7.17 and the first and third drafts missed with sonnet; by its read log the session read
`Caseb25dbb.java` whole, twice. This time the reviewer said why it left the case out: "Header names cannot contain `/`,
so a caller can at most test the folder just above the test-files folder". RFC 9110 allows no `/` in a header name (a
field name is a token), so on a server that holds to that rule the name can only be `..` or a name inside the test-files
folder, and the case only tests whether that folder or file exists; the Benchmark marks it a real flaw because the value
comes from the request. HTTP/2 makes servers reject only some characters in a name (RFC 9113, 8.2.1) and leaves the rest
of the rule to them, so a server that lets `/` through would make it a real traversal. With opus, the points haetae lost
on both samples are cases where the reviewer judged the risk itself and the Benchmark's label judges only the generator
or where the value comes from: the token it flagged on seed 1 has 99 values from a generator the Benchmark counts as
safe, and the header name it left out here cannot carry a path on a server that keeps RFC 9110's rule. No rule is
written from either: one that turned both the Benchmark's way would have the review report a traversal such a server
lets no request make and keep quiet about a token with 99 values.
