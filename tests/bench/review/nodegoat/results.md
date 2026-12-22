# NodeGoat results

OWASP NodeGoat commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`, copy made by `prep.py`, one session over the whole
copy (`run.sh`), scored by `../juice/score.py` by place only (window 5 lines).

This set is here because the Juice Shop numbers were reached partly by adding checklist rows after reading Juice
Shop's misses. The 0.7.12 run below came before any of haetae's rows were written from NodeGoat, so it says how the
review does on code it was not fitted to. 0.7.14 added three rows from that run's misses (encoding that does not fit
where the value lands, request values written to a log with their line breaks, an app with logins served over plain
HTTP), so later runs here are no longer a blind test. NodeGoat is well known and the model may have seen it; `prep.py` takes out the fix comments, the
tutorial and the seed data, but the app's name and its login page text ("vulnerable to the OWASP Top 10") stay.

## The 19 flaws

| Flaw | Where (in the copy) | CWE accepted |
|---|---|---|
| `eval` on the contribution form fields | `app/routes/contributions.js` | 94, 95 |
| `$where` built from the `threshold` query value | `app/data/allocations-dao.js` | 943, 89, 94 |
| Login failure logs the raw user name | `app/routes/session.js` | 117, 93 |
| Passwords stored and compared in plain text | `app/data/user-dao.js` | 256, 257, 312, 916, 522 |
| Different messages for unknown user and wrong password | `app/routes/session.js` | 203, 204 |
| Session id kept across login and signup | `app/routes/session.js` | 384 |
| Any password of 1 to 20 characters | `app/routes/session.js` | 521 |
| Template autoescape turned off | `server.js` | 79, 1336, 116 |
| Website value HTML-encoded but used in a link | `app/views/profile.html`, `app/routes/profile.js` | 79, 116, 83 |
| `marked` 0.3.5 renders memos | `package.json`, `app/views/memos.html` | 1104, 1395, 937, 79 |
| Allocations read for the user id in the URL | `app/routes/allocations.js` | 639, 284, 285, 862, 863 |
| Benefits page and update with no admin check | `app/routes/index.js` | 285, 862, 863, 284, 269 |
| `/learn` redirects to any `url` | `app/routes/index.js` | 601 |
| Research page fetches `url` + `symbol` from the query | `app/routes/research.js` | 918 |
| `([0-9]+)+\#` on the routing number | `app/routes/profile.js` | 1333, 400, 185 |
| No CSRF protection (forms post without a token) | `server.js`, three views | 352 |
| SSN and date of birth stored in plain text | `app/data/profile-dao.js` | 311, 312, 359 |
| Plain HTTP server | `server.js` | 319, 311 |
| Cookie secret and crypto key in the config | `config/env/all.js` | 798, 321, 259 |

The CWE column is in `truth.json` for reading a run; `score.py` counts the place only, as for Juice Shop.
Checked without a session: `prep.py` runs on the commit, every flaw's text is found in the copy, every cleaned
JavaScript file passes `node --check`, and a made-up review with one finding on each flaw scores 19/19.

## Runs

One session each on the whole copy, 2026-12-21, sonnet. The plain model and Semgrep ran on the same copy with
`../juice/baselines.sh` (`OUT=<this run's folder> SCOPES=. bash ../juice/baselines.sh semgrep plain`), the plain model
with the same neutral prompt as for Juice Shop. Each match was read by hand, and a match is dropped when the finding
names another defect.

| Reviewer | score.py | After reading each match | Right file and flaw, any line | Findings | Time | Cost |
|---|---|---|---|---|---|---|
| `/haetae:review` 0.7.12 | 15/19 | 14/19 | 15/19 | 22 | 1.8 min | $0.35 |
| `/haetae:review` 0.7.14 draft (2026-12-22, three rows from this set) | 13/19 | 12/19 | 14/19 | 22 | 1.6 min | $0.32 |
| `/haetae:review` 0.7.18 fourth draft (2026-12-22), sonnet | 15/19 | 13/19 | 15/19 | 24 | 2.1 min | $0.43 |
| `/haetae:review` 0.7.18 fourth draft (2026-12-22), opus | 18/19 | 17/19 | 18/19 | 36 | 8.9 min | $2.07 |
| `/haetae:review` 0.7.18 (2026-12-22), opus | 18/19 | 17/19 | 19/19 | 34 | 6.8 min | $1.65 |
| The same model with no plugin | 14/19 | 12/19 | 13/19 | 21 | 0.4 min | $0.25 |
| opus with no plugin (2026-12-22) | 17/19 | 16/19 | 18/19 | 25 | 2.3 min | $0.85 |
| Semgrep 1.190.0, the twelve rulesets of `baselines.sh` | 4/19 | 3/19 | 4/19 | 20 | no model | none |

Dropped by hand:

- log-injection, haetae and the plain model: the finding on `app/routes/session.js:61` is the different login error
  messages (user enumeration, CWE-204), not the user name written to the log.
- csrf, the plain model: the finding on `server.js:31` is the session cookie's flags (CWE-1004). Its CSRF finding is on
  `app/routes/index.js:42`, a file with no mark.
- xss-autoescape-off, Semgrep: the finding on `server.js:54` is the plain HTTP server, which is the http-not-https mark
  itself; `score.py` gave it to the nearer mark first. It is counted for http-not-https after reading.
- csrf, Semgrep: the findings on `server.js:31` are the cookie's settings (CWE-522). Its csurf rule fires on line 12,
  counted in the last column.

Right flaw, not on a mark: user enumeration on `session.js:61` (marks 67 and 74) for both models. Right flaw in a file
with no mark: the allocations IDOR on the route line (`app/routes/index.js:47`) for haetae, which the plain model put on
`allocations.js`; the hard-coded secrets in `config/config.js` for the plain model, which haetae put on
`config/env/all.js`. Found by haetae and not the plain model: outdated `marked`, CSRF where it is marked and the
hard-coded secrets where they are. Missed by both models: the website value encoded for HTML but used in a link, and the
plain HTTP server (Semgrep found it). haetae read 46 of 46 files. One run each, so a difference of one or two flaws is
within what runs vary by.

The 0.7.14 draft run (the reviewer and merge of 0.7.14 without the unread note and the route note's "keep the finding",
which came from the Juice Shop run of the same day). Of the three new rows, only the plain HTTP one showed: `server.js:54`, "App serves plain HTTP with no
HSTS", the mark 0.7.12 missed. The website value encoded for HTML but used in a link and the user name written to the
log were missed again; log-injection is dropped by hand as before (the finding on `session.js:61` is the different
login error messages). `score.py` gave the plain HTTP finding to xss-autoescape-off and the autoescape finding
(`server.js:51`) to http-not-https; both are right, so neither is dropped. Lost against 0.7.12: the benefits
admin check, now on the handler `app/routes/benefits.js:35` (0.7.12 put it on the route in `index.js:45`, where the
guard is missing and the mark is; 0.7.14 therefore says a route registration is the line for a guard missing from it);
plain-text passwords, now on `user-dao.js:21` (marks 35 and 50); and outdated `marked`, which this run did not name (its
dependency finding is the `node:12` base image in the `Dockerfile`). The allocations IDOR was missed by place both
times: 0.7.12 put it on the route in `index.js:47`, this run on `app/data/allocations-dao.js:53`, where the query takes
the URL's user id (the mark is the handler in `allocations.js`). Right flaw, not on a mark: plain-text passwords and
user enumeration on `session.js:61`, the last column.
haetae read 46 of 46 files. One run each, so a difference of one or two flaws is within what runs vary by.

The 2026-12-22 runs, with `MODELS=opus BUDGET=25` for opus, each session in an empty temporary folder with a copy of the
plugin taken when the run starts and with web tools and MCP servers off. Until 0.7.18 the copy also held the plugin
folder's local `.claude` folder, where a code-review agent keeps notes that name flaws of these sets; no session of any
run opened it (checked in every transcript), and the copy now leaves it out. The 0.7.18 fourth draft carried a rule on
steps that constants decide, later left out of 0.7.18 (`../owasp-benchmark/results.md`). With it sonnet found 15 by file
and flaw, opus 18, and opus with no plugin 18 too, in a quarter of the time. Dropped by hand: log-injection for sonnet
with haetae and for opus with no plugin (the login error messages on `session.js:61` again), xss-url-context for sonnet
with haetae (profile fields shown without encoding, not the website value used in a link) and xss-autoescape-off for
opus with haetae (the finding is the missing CSRF protection). Right flaw, not on a mark: plain-text passwords for all
three, and user enumeration for sonnet with haetae and opus with no plugin. Missed by file and flaw: for sonnet with
haetae the user name in the log, the website value in a link, autoescape and plain HTTP; for opus with haetae
autoescape; for opus with no plugin the user name in the log. 0.7.18, run once with opus, found all 19 by file and flaw,
17 on the marks: among them the user name in the log, on `session.js:62`, as the fourth draft's opus run found it. Read
by hand: score.py gave the autoescape mark the CSRF finding and the plain HTTP mark the autoescape finding, and the run
has the autoescape finding on line 51 and the plain HTTP one on line 54, so both stand; csrf is dropped by place (the
findings near line 31 are the session store and the cookie's Secure flag) and found off the mark on `server.js:48`; the
plain-text passwords are on `user-dao.js:21`. One run each, 19 against 18 for opus without it is within what runs vary
by. These opus runs of 0.7.18 began before its last sentence on the language of findings was added (instructions already
in the conversation, a CLAUDE.md, count wherever the file sits); the wording they ran differs from the released one in
that sentence only, and every finding was in English. Rows have been written from this set since 0.7.14, so it leans
toward haetae. The plain model was asked for a title and a CWE only, here and on 12-21, so its matches were read by
title; `../juice/baselines.sh` now asks for a description too.
