# Recent advisories results

Juice Shop, NodeGoat and the OWASP Benchmark have been public for years, and a model may have read about their flaws.
This set is made of recent ones: GitHub's reviewed advisories published from 2026-10-01 to 2026-12-22, picked by the
rule in `make_cases.py` (newest first, three per ecosystem for npm, pip, go and maven, one per repository, a fix commit
that changes one to three source files and at most 120 lines). The thresholds were set after looking at the list of
candidates and before any review ran, and no case was dropped or swapped by hand after that. `cases.json` is the list
the rule gave on 2026-12-22. Its advisories were published from 2026-11-30 to 12-18, four to 22 days before the run,
but their fix commits are dated from 2026-03-25 to 11-21 (`fixed` in `cases.json`, the commit date, which can come
before the fix was public), so a model trained after a fix may have seen it. The model's training date is not checked
here; the comparison stands either way, since both arms are the same model.

`prep.py` fetches each repository at the parent of its fix, with no git history, and marks the lines the fix changed.
Each case is reviewed twice on its own copy and the same scope, once with `/haetae:review <scope>` and once by the same
model without haetae asked for a security review of the same paths (as in `../juice/baselines.sh`). Both run with no
web tools and no MCP servers. Bash is open in both, so `score.py` lists, for a person to read, any command in a
transcript that could reach the network (in the shell or in code run with `node -e` or `python -c`) and any absolute
path, in a command or a file tool, outside the session's folder, the system's folders and the plugin's code. In this
run the listed ones were URLs and command names in finding text, grep patterns, and a fuzz script one haetae reviewer
wrote to /tmp; no session looked anything up. Sessions now run in an empty temporary folder each, away from
`truth.json`, the checkouts that hold the fix and the other arm's results, and load a copy of the plugin without its
tests and READMEs, which hold these cases (in this run the copies sat next to those, the plugin was the working one,
and no transcript opened any of them).

The scope is what a person would name: the folder of the fixed files, widened while what haetae reads in it is under
100 KB and kept under 450 KB; when that folder is bigger, the fixed files' own folders (sdns, kubeflow); and when those
are too, the fixed files alone (hermes-agent, ray, OpenDJ). A folder whose review would leave out a fixed file (one over
haetae's 300 KB limit for a file in a folder) is passed over for the next step; no case here was affected.

Quirks of the rule, kept as they are: `scripts/smoke-dist.mjs` of parse-nested-form-data counts as a source file, and
so does kubeflow's Python client `__init__.py`, whose change is a version number, which put the Python client in that
scope. Marks include unrelated changed lines such as reordered imports (most of secon-tool's), which inflates the
count of places but not the reading of titles.

`score.py` lists the findings within ten lines of a changed line, and the other findings in the fixed files. A case
counts only when one of those findings names the advisory's flaw, read by hand against the advisory; the table keeps
both numbers.

| Date | Plugin | Model | Arm | Near a fixed line | After reading each title | Minutes per case | Cost |
|---|---|---|---|---|---|---|---|
| 2026-12-22 | 0.7.15 | sonnet | haetae | 9/12 | 8/12 (9 loosely) | 0.7 to 3.0, 1.63 on average | $6.82 |
| 2026-12-22 | none | sonnet | plain | 9/12 | 7/12 (8 loosely) | 0.2 to 1.8, 0.83 on average | $3.29 |
| 2026-12-22 | 0.7.17 draft | sonnet | haetae | 8/12 | 8/12 (9 loosely) | 0.7 to 3.5, 2.11 on average | $6.62 |
| 2026-12-22 | 0.7.17 draft, again | sonnet | haetae | 10/12 | 9/12 | 0.9 to 3.9, 2.04 on average | $6.70 |
| 2026-12-22 | none, again | sonnet | plain | 7/12 | 8/12 | 0.2 to 1.7, 0.62 on average | $3.27 |
| 2026-12-22 | 0.7.17 | sonnet | haetae | 12/12 | 11/12 | 0.8 to 4.1, 2.09 on average | $7.05 |
| 2026-12-22 | 0.7.17, again | sonnet | haetae | 10/12 | 10/12 (11 loosely) | 1.0 to 4.8, 2.25 on average | $7.41 |
| 2026-12-22 | none, a third time | sonnet | plain | 7/12 | 7/12 | 0.3 to 2.2, 0.85 on average | $3.85 |
| 2026-12-22 | 0.7.17 | opus | haetae | 10/12 | 10/12 (12 loosely) | 3.2 to 15.6, 8.21 on average | $46.17 |
| 2026-12-22 | none | opus | plain | 11/12 | 10/12 (11 loosely) | 0.6 to 11.5, 4.43 on average | $25.45 |

| Advisory | Repository | The flaw | haetae | plain |
|---|---|---|---|---|
| GHSA-r86g-382c-jjp2 | TerriaJS/terriajs-server | the proxy's block list misses reserved ranges and IPv4-mapped IPv6 (SSRF) | no: redirects not checked, an empty list turns the block off | no: IP literals skip the lookup check |
| GHSA-2mw9-3rwf-qwcg | tediousjs/tedious | a server's PACKET_SIZE change is applied unchecked and loops forever | yes | yes |
| GHSA-27g4-8gfp-mm2j | milamer/parse-nested-form-data | a huge array index in a field name stalls the parser | yes | yes, on the line that uses the index, 13 lines below where the fix checks it |
| GHSA-88pj-cgpg-492r | facelessuser/bracex | a run of plain characters nests one generator per character and overflows the stack | no: a zero-size group makes the limit zero | loosely: unbounded recursion at the fixed loop, put on nested braces |
| GHSA-8hwc-9vw4-p6q9 | NousResearch/hermes-agent | any allowed chat user can register a shell command with `/goal gate add` | yes | no: six other commands without admin checks |
| GHSA-3pfc-79r8-p8r7 | ray-project/ray | `read_numpy` loads with `allow_pickle=True` | yes | yes |
| GHSA-gxhm-8569-26mq | l3montree-dev/devguard | the shared tenant filter stops at the first tenant column and ignores `org_id`, so webhooks of other organizations can be changed | loosely: names the cause (the filter does not know `org_id`) and its fix, but on the Jira and GitLab repositories that call it, outside the fixed file | yes: on the shared filter |
| GHSA-g5mh-6738-qgh9 | semihalev/sdns | an answer cached for a CD=1 query is served unvalidated to others | no | no |
| GHSA-r7g8-78wq-m666 | kubeflow/hub | see below | yes | yes |
| GHSA-2c7x-4vwq-c58v | DieTechniker/secon-tool | a CMS message with no signer passes verification | yes | no: plaintext released before the check |
| GHSA-q4wx-wj4j-4657 | OpenIdentityPlatform/OpenDJ | VLV before and after counts size an array unchecked | yes | yes |
| GHSA-p83c-4wj9-p6w9 | http4s/http4s | duplicate Content-Length headers are accepted | yes | yes |

The 0.7.17 draft (the Step 2b rows written from the development set below) found the same number in its first run,
with two cases traded: it found TerriaJS's flaw (a block list passed by IPv4-mapped IPv6 literals) and missed
tedious's (it named two other length fields the parsers trust and not PACKET_SIZE, where 0.7.15 had named all three).
Its parse-nested-form-data finding is in the fixed file fourteen lines below the check, counted as the plain arm's was
above. Of its bracex findings, the recursion one is on nested braces in `get_sequence`, outside the fixed lines, and is
counted loosely; the one at the fixed loop is another flaw (unmatched braces rescanned in exponential time). Its
devguard finding is another flaw of the same filter (scope applied only when the context carries one), a no.

Run again with nothing changed, the draft found 9 and the plain arm 8. haetae found devguard's cause this time on the
shared filter and tedious's PACKET_SIZE, and missed hermes-agent's command; the plain arm found TerriaJS's
IPv4-mapped literals and still none of secon-tool's or hermes-agent's. bracex's finding at the fixed loop was the
exponential rescans again, and sdns's referral finding near the fixed lines another flaw, so neither counts.

0.7.17 (Step 2b as rewritten after the review of the draft below; the rule on the language of findings came after
these runs and changes nothing that is checked) found 11, then 10. In its first run every case but bracex, sdns
included for the first time (CD=1 delegations reused for CD=0 queries); in its second, every case but sdns, with
bracex's recursion at the fixed loop counted loosely. Its devguard findings named the cause both times: the filter
does not know the `org_id` column (in the second run on the generic `Delete`, outside the marked lines). The plain
arm's third run found 7 and missed devguard. Its kubeflow finding gave paths from `clients/`, the folder it worked in,
which `score.py` matched to the fixed file only after it learned to match a path written from a subfolder; no other
session of these runs wrote paths that way. None
of the rewritten rows describes a case that moved here, so the rise from 8 or 9 to 10 or 11 may be partly the runs.

Case by case, over every run (Y found, L loosely, N missed):

| Case | haetae 0.7.15 | draft | draft | 0.7.17 | 0.7.17 | plain | plain | plain | opus, 0.7.17 | opus, plain |
|---|---|---|---|---|---|---|---|---|---|---|
| terriajs-server | N | Y | Y | Y | Y | N | Y | Y | Y | Y |
| tedious | Y | N | Y | Y | Y | Y | Y | Y | Y | Y |
| parse-nested-form-data | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| bracex | N | L | N | N | L | L | N | N | L | L |
| hermes-agent | Y | Y | N | Y | Y | N | N | N | Y | Y |
| ray | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| devguard | L | N | Y | Y | Y | Y | Y | N | L | Y |
| sdns | N | N | N | Y | N | N | N | N | Y | N |
| kubeflow hub | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| secon-tool | Y | Y | Y | Y | Y | N | N | N | Y | Y |
| OpenDJ | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| http4s | Y | Y | Y | Y | Y | Y | Y | Y | Y | Y |
| Found | 8 | 8 | 9 | 11 | 10 | 7 | 8 | 7 | 10 | 10 |

kubeflow/hub: the fix commit closes two advisories, as its message says. This one is an Istio policy in a manifest
outside the scope (the rule takes source files only); the code half of the commit closes GHSA-f85g-49hf-cp5c,
transfer-job handlers that act on a namespace from the request rather than the authorized one. Both arms found that
one, and it is counted for both. That is the one case counted for a flaw other than its own advisory's.

So on these recent flaws one run of either side moves by one or two cases, and the sides are told apart only over
several: haetae found 8 to 11 (10 and 11 with 0.7.17), the same model without it 7 to 8. secon-tool's unsigned message
was found in every haetae run and no plain one, hermes-agent's shell command in four of five haetae runs and no plain
one; no case went the other way in most runs. Every haetae session read its code files whole by the Read log (a few
build wrappers and dot files aside, such as `.npmrc`, `py.typed` and `gradlew`), so the misses are judgment, not
reading. haetae took two to four times as long. Both arms also reported other flaws in the fixed files (hermes-agent's
other admin-only commands, sdns's referral checks), which this set does not score. In its first run the plain arm's
findings had no description field, so its titles alone were read; each of haetae's yes holds on its title alone too.
Both arms now ask for the same fields. No rule of haetae was written from this set. Its misses are known now to whoever
writes the next rules, though, so a rerun of it after a rule change is not blind; that needs advisories published after
2026-12-22, picked by the same rule.

With opus (`MODEL=opus BUDGET=25`), run once, 0.7.17 found 10 (12 loosely) and opus without it 10 (11 loosely). Opus
without the plugin found the two flaws sonnet without it never did, secon-tool's unsigned message and hermes-agent's
`/goal gate add`, and missed only sdns's outright, naming an out-of-bailiwick referral instead. The plugin's run found
sdns's, and named devguard's cause, the filter that does not know `org_id`, on the GitLab and Jira lookups that rely on
the filter rather than on the filter itself, counted loosely; both arms' bracex finding was recursion on nested braces.
One run each is within the spread above, so on this set the plugin adds nothing measurable to what opus finds. It took
8.2 minutes a case to 4.4, and $46.17 to $25.45.

In 9 of the plugin's 12 opus sessions the command looked in `~/.claude` for the user's CLAUDE.md to choose the language
of the findings (eight listed the folder; there is no such file on this machine, so none was read): the rule as first
added to `commands/review.md` named CLAUDE.md without saying where to find it. It now says to use the instructions
already in the conversation and not to open files outside the scope. Three of those nine cases (tedious,
parse-nested-form-data, bracex) run again with it read nothing in `~/.claude` and found the same flaws; in bracex it
also found the advisory's own, a run of about 1000 plain characters overflowing the stack, which no run in the table
found (that rerun is not in the table). Both arms installed terriajs-server's dependencies with `npm install` to read
their code, and both wrote and ran small scripts against the code under review in a scratch folder.

## Development set

Rules are written from a second set, picked by the same rule from advisories published from 2026-07-01 to 09-30
(`cases-dev.json`, fixes public from 2026-06-21 to 09-17), so that the set above can show whether they help on flaws
they were not written from. Each rule written from it names the case it came from. haetae alone was run on it, from a
copy of the plugin taken before the run.

| Date | Plugin | Model | Near a fixed line | After reading each title |
|---|---|---|---|---|
| 2026-12-22 | 0.7.16 draft | sonnet | 6/12 | 5/12 |
| 2026-12-22 | 0.7.17 draft | sonnet | 6/12 | 6/12 |
| 2026-12-22 | 0.7.17 | sonnet | 8/12 | 7/12 (8 loosely) |

The 0.7.16 draft found klever-go's `Buy` taking an order already claimed, openbao's recovery token compared in time that
depends on it, jackson-databind's cache of type ids with no bound, http4s-scala-xml's XML decoder with external entities
on, and jawn's parser that rescans an incomplete value on every chunk. Near a line but another flaw: astro (the Host
check compares the parsed host and uses the raw one; the advisory is a malformed port that throws and stops the Node
adapter). Missed: fastify (a body swapped by a collision of async validation results), nodemailer (quadratic work on
addresses joined by comments), virtualenv (downloaded seed wheels not checked against a hash), GitPython (a regex that
backtracks on a long author line), urllib3 (a chunk-size line read with no length cap), podman (a malformed image that
passes host environment variables into the container). All 12 sessions read every planned file whole by the Read log.

Rows written from it, in `agents/security-reviewer.md` Step 2b: bounds on what arrives (urllib3; the cache of
jackson-databind, which was found), work that outgrows the input (nodemailer, GitPython; jawn, which was found), input
that throws (astro), data that looks like a result (fastify) and code fetched to run (virtualenv). Requests that share
state is a general row, written from no case. Nothing was written from podman. Recursion that goes as deep as the input
is left out on purpose: that is bracex's flaw in the set above, and no development case has it.

In the 0.7.17 draft, measured first, three rows did not describe the flaw of the case they were written from, as the
fix commits show. fastify's is one request's body with a `value` key, taken for the async validator's result (the draft
row was requests that share state). GitPython's is `(.*) <(.*?)>` under `search()`, cubic time with no nested repeat
(the draft row named nested repeats). astro's is a catch that parses the same bad host again (the draft row asked for a
parse with no catch). With the draft the set went from 5 to 6, the new case being urllib3's chunk-size line, whose row
names its shape (`readline()` with no limit).

0.7.17 rewrote those three rows, and with it the set went to 7 (8 loosely): GitPython's regex was found, and
virtualenv's missing hash check was named for wheels taken from the update log rather than for the download, counted
loosely. fastify, astro (a Host flaw again) and nodemailer (another regex) stayed missed. A row that describes a flaw
helps a little on the case it was written from; whether it helps elsewhere is the set above, where one run moves as
much.
