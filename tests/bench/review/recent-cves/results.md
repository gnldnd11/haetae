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

kubeflow/hub: the fix commit closes two advisories, as its message says. This one is an Istio policy in a manifest
outside the scope (the rule takes source files only); the code half of the commit closes GHSA-f85g-49hf-cp5c,
transfer-job handlers that act on a namespace from the request rather than the authorized one. Both arms found that
one, and it is counted for both. That is the one case counted for a flaw other than its own advisory's.

So on these recent flaws haetae's review found about what the same model finds without it: one more in one run, each
finding some the other missed. Every haetae session read its code files whole by the Read log (`.npmrc` and
`py.typed` aside), so the misses are judgment, not reading. haetae took about twice as long. Both arms also reported
other flaws in the fixed files (hermes-agent's other admin-only commands, sdns's referral checks), which this set does
not score. In this run the plain arm's findings had no description field, so its titles alone were read; each of
haetae's yes holds on its title alone too. Both arms now ask for the same fields. No rule of haetae was written from
this set. Its misses are known now to whoever writes the next rules, though, so a rerun of it after a rule change is
not blind; that needs advisories published after 2026-12-22, picked by the same rule.

## Development set

Rules are written from a second set, picked by the same rule from advisories published from 2026-07-01 to 09-30
(`cases-dev.json`, fixes public from 2026-06-21 to 09-17), so that the set above can show whether they help on flaws
they were not written from. Each rule written from it names the case it came from. haetae alone was run on it, from a
copy of the plugin taken before the run.

| Date | Plugin | Model | Near a fixed line | After reading each title |
|---|---|---|---|---|
| 2026-12-22 | 0.7.16 draft | sonnet | 6/12 | 5/12 |

Found: klever-go's `Buy` taking an order already claimed, openbao's recovery token compared in time that depends on it,
jackson-databind's cache of type ids with no bound, http4s-scala-xml's XML decoder with external entities on, and jawn's
parser that rescans an incomplete value on every chunk. Near a line but another flaw: astro (the Host check compares the
parsed host and uses the raw one; the advisory is a malformed port that throws and stops the Node adapter). Missed:
fastify (a body swapped by a collision of async validation results), nodemailer (quadratic work on addresses joined by
comments), virtualenv (downloaded seed wheels not checked against a hash), GitPython (a regex that backtracks on a
long author line), urllib3 (a chunk-size line read with no length cap), podman (a malformed image that passes host
environment variables into the container). All 12 sessions read every planned file whole by the Read log.
