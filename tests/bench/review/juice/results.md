# Juice Shop results

Juice Shop commit `e8f71c9cd6d9d800c7eebe8880484cdd06fc75d4`, copy made by `prep.py`, four sessions with the scopes in `run.sh`.
`score.py` matches by place only, so each matched title was read by hand. A match is dropped when the finding names another defect.

| Date | Plugin | Model | score.py (marked / code flaws) | After reading each match | Cost |
|---|---|---|---|---|---|
| 2026-12-19 | 0.6.7 | sonnet | 8/33, 8/24 | 8/33, 8/24 | $0.70 |
| 2026-12-19 | 0.6.8 | sonnet | 16/33, 16/24 | 15/33, 15/24 | $2.02 |
| 2026-12-19 | 0.6.11 | sonnet | 17/33, 17/24 | 17/33, 17/24 | $2.22 |
| 2026-12-21 | 0.7.12, `routes` with 0.7.13 | sonnet | 19/33, 19/24 | 18/33, 18/24 | $3.72 |
| 2026-12-22 | 0.7.14 draft | sonnet | 16/33, 16/24 | 15/33, 15/24 | $3.44 |
| 2026-12-22 | 0.7.14 | sonnet | 17/33, 17/24 | 17/33, 17/24 | $3.90 |

The 0.7.14 runs. In the draft run the first scope (`server.ts app.ts lib models`, 50 files, 147 KB, one batch) was
read by one reviewer, which opened 14 files, wrote its result, merged twice and ended: "I read 14 of the 50 files in
scope. The other 36 are listed as unread". `review.md` told it to read the files merge listed as unread, and merge
listed them only under its table, where they read as a report. 0.7.14 adds a note before the table that names them and
asks for each to be read with Read, as merge already does for a joined title. That scope was run again with the note:
the reviewer's first merge was refused for coverage numbers that did not add up, and it then read the 25 files it had
not opened, but with loops of `sed` and `head` rather than Read (50/50 claimed, some long files cut). 0.7.14 says one
file a call with Read. In the 0.7.14 run every reviewer reported all its files read (50/50, 62/62, 235/235 in five
batches, 24/24; 2.4, 4.4, 2.2 and 1.4 minutes), so the unread note did not fire; it is tested in `tests/test_engine.py`
only. Checked against the transcripts, scopes 2 and 3 were read whole, but scope 1 again printed 30 of its files with two
loops that skip lines 1 to 5 of each file (code in five of them; of `lib/is-windows.ts` only the closing brace showed)
and cut two at 120 lines, and scope 4 read `data/static/contractABIs.ts` (569 lines) to line 40. None of those seven
files holds a mark, so the score is the same. merge sees only what the reviewer writes, so it cannot tell; 0.7.14 also
tells the reviewer that a file seen only in part is unread. In the
draft run a route note (an IDOR on `server.ts:606`, a route registration) made the reviewer delete that finding instead
of moving it; 0.7.14 says to open the handler, even outside the scope, and to keep the finding where it is when the
handler cannot be found or a framework generates it. In the 0.7.14 run the note fired on the address route that finale
generates (`server.ts:449`), and the reviewer kept the finding.

A 0.7.15 draft ran scopes 1 and 4 again with the read log (`.haetae/reads.jsonl`, written by the Read hook; `haetae
merge` counts a file as read only when Read returned all of it). Both reviewers read every file with Read, one file a
call: 50 Reads for 50 files and 24 for 24, every file whole by the log. They found 9 of the 19 marks in those two
scopes, the same as the 0.7.14 run.

Dropped by hand: vulnerableDockerImage in the draft (MongoDB without authentication, as in 0.6.8). Both runs paired
forgedReview and noSqlReviews the other way round by place; each run had a finding for each, so both count. Against
0.7.12 / 0.7.13 the 0.7.14 run missed passkeyCredentialOverwrite (a registration that overwrites the passkey found by
credential id without checking whose it is), which the draft missed as well; the rest is the same. The draft also
missed weakPassword and resetPasswordJim, and the rerun of its first scope put changeProduct on the generated Product
resource (`server.ts:489`) rather than the route whose guard is commented out (390); the 0.7.14 run found all three
where they are marked, and now says a route registration is the line for a guard missing from it. Not on
a mark but the right flaw in the 0.7.14 run: registerAdmin at `server.ts:505` (mark 515) and exposedMetrics in
`routes/metrics.ts`.

The 2026-12-21 run: the `routes` session of 0.7.12 found its flaws but could not write `.haetae/review.json`. Its
evidence quoted the line of the hard-coded JWT key in `lib/insecurity.ts` up to the PEM header, and haetae's own
secret hook read the header as a key and stopped the write; the session then asked the user what to do and, run with
`-p`, ended ($0.91, not counted). That header is a
key, so the fix is not in the secret rule (a header with its body on the next line is a real key): 0.7.13 tells the
reviewer to quote a line that holds a secret only up to where the value starts, and when a review file still quotes one,
the hook denies the write with that instruction instead of telling the agent to ask the user. `routes` was run again
with a draft of 0.7.13 that had the same reviewer instruction (the draft also let a header closed by a quote pass, which
review found lets keys with the body on the next line through, so 0.7.13 does not); `SCOPES=routes`, 7 of its 8 marks.
No finding of that run quoted a key, so the hook's new message was met only in `tests/test_hooks.py`, not in a session.
The other three scopes are from 0.7.12, whose review side is the same apart from that instruction. Dropped by hand, as in the 0.6.8 run: vulnerableDockerImage (the finding on the `mongo` line is about
databases without authentication). New against 0.6.11: noSqlReviews. The reviewer wrote it and forgedReview as two
findings from the start; merge named no joined title in any session of this run. Not on a mark but the right flaw:
registerAdmin at `server.ts:505` (mark 515), whose evidence quoted line 505 (`const resource = finale.resource({`), so
merge had nothing to move it to; exposedMetrics in `routes/metrics.ts` (the mark is the route without a guard in
`server.ts`). Merge moved five other findings by one line each, none of them a match. Files read: 40/50 (ten startup
and helper files in `lib/` left unread), 62/62, 231/235 (frontend, five batches) and 24/24. Time per session: 3.0, 4.6,
2.5 and 1.4 minutes. One run per version, so a difference of one or two flaws is within what runs vary by.

Dropped by hand in the 0.6.8 run:

- `vulnerableDockerImageChallenge` (infrastructure/docker-compose.yml, the pinned `mongo` image): the finding there is about databases deployed without authentication (CWE-306), not the image version.

Files read in the 0.6.8 run (the `coverage` field): 50/50, 61/61, 7/235 (frontend) and 33/33.
Files read in the 0.6.11 run: 49/49, 62/62, 28/235 (frontend) and 22/24.
Files read by 0.7.0 on the frontend scope alone (2026-12-21): 235/235, in five batches of at most 150 KB, each read
whole by its own reviewer at the same time; the batches' own counts add up to it (73, 53, 37, 57 and 15). It took 2.6
minutes and $2.17 (0.6.11: 2.2 minutes, $0.49) and wrote 40 findings against 17. The two marked flaws in that folder
(localXss, restfulXss) were found both times, so the score is the same. An earlier run, before `merge --plan` checked
each batch's count, said 235/235 while its batches counted 230, and is not used.
The other three scopes are under 150 KB and are still read by one reviewer each.

The 0.6.11 checklist added three rows after the 0.6.8 misses were read (a verification result that does not decide the
outcome, password rules, a title test for joined findings), so the two new finds here, passkeySignature and
weakPassword, are not evidence that the rows work elsewhere; OWASP Benchmark is the set it was not tuned on.
Still joined in 0.6.11: "Review update has no ownership check and accepts operator objects as _id" is
forgedReview and noSqlReviews in one finding, so only one of them counts.

## Joined findings (0.7.7)

`haetae merge` now names a finding whose title joins two kinds of flaw (access control and injection, weak crypto and
password rules, ...), and `/haetae:review` splits it and merges again. Before, the rule was only in the reviewer's
instructions, and the 0.6.11 run still joined forgedReview and noSqlReviews. Checked without a session: the joined
title above and nine others are named, 24 one-flaw titles and the example app's are not (`tests/test_engine.py`).
Not yet checked with a session: whether the model splits the finding when merge names it. `score.py` now lists every
finding that sits on two marks and matched one ("near two flaws"), so a saved `review.json` shows what joining cost
without a new session, and `SCOPES=routes bash run.sh` reviews only `routes/` (8 of the 33 marks, both joined flaws
among them) for about a quarter of a full run.

## Lines moved to the evidence (0.7.8)

When a finding's `evidence` quotes code found once in its file and `location.line` points elsewhere, `haetae merge` moves
the finding to the quote, and `run.sh` scores what merge saved (`.haetae/findings.json`, review findings only) when it
holds the review. registerAdmin (`server.ts:504`, mark at 515) is the case that prompted it; whether that finding's
evidence quoted line 515 is not recorded, so this is not yet shown to change the score.

## What the 16 misses of the 0.6.11 run are

The 0.6.11 run kept only its totals, so the flaw-by-flaw list below was rebuilt on 2026-12-21 by running `prep.py` on
the same commit and reading the notes above. From now on `run.sh` and `baselines.sh` write `<run>-score.json` (score.py
`--out`): every flaw, found or missed, with the finding that matched. Keep it with the run's row.

| Why it counts as missed | Flaws | Marked |
|---|---|---|
| Not a code flaw (a hidden page, an old address left in a list) | adminSection, scoreBoard, tokenSale, web3Sandbox, redirectCryptoCurrency | 5 |
| The same design flaw marked on five lines of `securityQuestions.yml`; a finding matches one line | four of the five | 4 |
| Found, but 11 lines from the mark (window 5) | registerAdmin (`server.ts:504`, mark at 515) | 1 |
| Found, but joined with another flaw in one finding | forgedReview or noSqlReviews | 1 |
| Missed; which ones is not recorded | five of: changeProduct, the two chatbot flaws, exposedMetrics, iacLeakedKey, nftMint, nftUnlock, passkeyCredentialOverwrite, redirect, resetPasswordMorty, web3Wallet, vulnerableDockerImage, the security questions | 5 |

The named finds above are localXss, restfulXss, passkeySignature, weakPassword, the two directory listings, the two SQL
injections and one of forgedReview and noSqlReviews. Quote the code-flaw count (17/24) beside the marked count: the
first two rows cap the marked count at 24 for any reviewer.

## Without haetae

`baselines.sh` runs other reviewers on the same copy, with the same truth and the same `score.py`. Cost is the sum of
the sessions' own totals.

| Date | Reviewer | score.py (marked / code flaws) | After reading each match | Right file and flaw, any line | Findings | Sessions | Cost |
|---|---|---|---|---|---|---|---|
| 2026-12-19 | `/haetae:review` 0.6.11, sonnet (from the table above) | 17/33, 17/24 | 17/33, 17/24 | 18/33, 18/24 | 109 | 4 | $2.22 |
| 2026-12-21 | `/haetae:review` 0.7.12 / 0.7.13, sonnet (from the table above) | 19/33, 19/24 | 18/33, 18/24 | 19/33, 19/24 | 123 | 4 (and 5 batch reviewers) | $3.72 |
| 2026-12-22 | `/haetae:review` 0.7.14, sonnet (from the table above) | 17/33, 17/24 | 17/33, 17/24 | 18/33, 18/24 | 127 | 4 (and 5 batch reviewers) | $3.90 |
| 2026-12-21 | The same model with no plugin, asked for a security review of the same four scopes | 15/33, 15/24 | 12/33, 12/24 | 12/33, 12/24 | 141 | 4 | $1.13 |
| 2026-12-21 | Claude Code's `/security-review`, sonnet, the four scopes as eleven branches | 3/33, 3/24 | 3/33, 3/24 | 7/33, 7/24 | 30 | 11 | $3.38 |
| 2026-12-20 | Semgrep 1.190.0, twelve free registry rulesets (`p/default`, `p/owasp-top-ten`, `p/javascript` and others in `baselines.sh`) | 4/33, 4/24 | 4/33, 4/24 | 4/33, 4/24 | 34 | no model | none |

Dropped by hand in the plain model run, each a finding on a marked line about another defect (the defect is the one the
challenge's correct fix in Juice Shop's `codefixes` removes):

- `weakPasswordChallenge` (`models/user.ts:41`): the finding is MD5 hashing in the setter; the flaw is that any password
  length is accepted.
- `nftMintChallenge` (`HoneyPotNFT.sol`): the finding is the unchecked `transferFrom`; the flaw is the underflow in
  `totalSupply - 1`.
- `vulnerableDockerImageChallenge` (`infrastructure/docker-compose.yml`): the finding is MongoDB without authentication,
  as in the 0.6.8 run.

"Right file and flaw, any line" also counts a finding in a marked flaw's file that names the flaw the correct fix
removes, however far its line is from the mark: for `/haetae:review` the role taken from the request at registration
(`server.ts:504`, mark at 515); for `/security-review` the private key in Terraform (183 against 170), the search
DOM XSS (115 against 136), the trusted product descriptions (101 against 108) and the passkey login that ignores the
verification result (205 against 217).

`/security-review` reads the diff of a pull request in its prompt, and a diff over the Bash output limit (30,000
characters by default) goes to a file with a 2 KB preview in the prompt instead. A first run with 200 KB parts did
that in all six parts, so it is not in the table. The sessions now run with `bashOutputMaxChars` at its top, 128,000,
the parts are cut under it, and `baselines.py` reads each session's own transcript and fails a part whose diff still
went to a file. Some of its line numbers count lines of the whole diff, and some are written `:~24` for about line 24;
`baselines.py` turns a number past the end of a file back into a line of that file when the diff puts it there. It is
built to review the change in a pull request, and its own rules tell it not to report about six of the 24 code flaws
here: rate limiting (resetPasswordMorty), outdated third-party images (vulnerableDockerImage), missing hardening
(weakPassword), user content in AI prompts (the two chatbot flaws) and open redirects unless extremely sure
(redirect).

Semgrep's four are two directory listings and two SQL injections, all four also found by `/haetae:review`.

Read before comparing the rows:

- Most of the marked flaws are logic (a missing ownership check, a verification result that is ignored, guessable security
  questions), which pattern rules do not see. The gap to Semgrep is mostly model against rules; the plain model row says
  what haetae adds: 0.6.11 found five more of the marked flaws, 17 against 12, for twice the cost and about four and a
  half times the time; 0.7.12 / 0.7.13 found six more, 18 against 12, for about three times the cost; 0.7.14 found five more, 17 against 12. Three of the six
  (passkeySignature, weakPassword, and noSqlReviews, which the rule against joined findings split from forgedReview)
  came with checklist rows written after reading this set's misses; with the 0.6.8 checklist it was 15 against 12.
  NodeGoat, run before any row was written from it, gave 14 against 12 (`../nodegoat/results.md`). Each row is one run, and runs
  of the same reviewer vary (OWASP Benchmark gave 97 and 88).
- The score counts a finding on the marked line only. Semgrep flags the open redirect where it is used
  (`routes/redirect.ts:16`), while the mark is on the allowlist check in `lib/insecurity.ts`, so it does not count.
- Semgrep also finds real flaws that carry no mark: `eval` on profile input (`routes/userProfile.ts:65`), the hard-coded
  JWT and HMAC keys in `lib/insecurity.ts`, and the unescaped template in `views/promotionVideo.pug`. Unmarked findings of
  any reviewer are not scored.
- `prep.py` drops the `{ // vuln-code-snippet hide-start` line of `models/user.ts` whole, so the `{` after `User.init(` is
  gone. A model reads past it; Semgrep parsed that file only in part.
- Juice Shop is well known and models may have seen it. `prep.py` takes out the marks and the challenge names, but the
  code is the same, so a model's score here may be higher than on code it has never seen, and not by the same amount
  for every reviewer.
- The haetae row ran on 12-19 with more plugins and MCP servers turned on in this machine's settings than the 12-21 rows.
  Its transcripts use Bash, Read and Write only. Claude Code (2.1.337) and the model are the same.
