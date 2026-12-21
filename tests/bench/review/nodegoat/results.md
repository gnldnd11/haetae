# NodeGoat results

OWASP NodeGoat commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`, copy made by `prep.py`, one session over the whole
copy (`run.sh`), scored by `../juice/score.py` by place only (window 5 lines).

This set is here because the Juice Shop numbers were reached partly by adding checklist rows after reading Juice
Shop's misses. None of haetae's rows were written from NodeGoat, so a run here says how the review does on code it
was not fitted to. NodeGoat is well known and the model may have seen it; `prep.py` takes out the fix comments, the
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

None yet. A run is one session, so it should cost less than the four Juice Shop sessions ($2.22 for 0.6.11); the
real figure goes in this table with the score. Semgrep can be run on the copy the same way `../juice/baselines.sh`
does for Juice Shop, at no model cost.

| Date | Plugin | Model | score.py | After reading each match | Cost |
|---|---|---|---|---|---|
