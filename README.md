<p align="right">
  <img src="https://flagcdn.com/w40/us.png" width="20" alt=""> <b>English</b>
  &nbsp;│&nbsp;
  <a href="README.ko.md"><img src="https://flagcdn.com/w40/kr.png" width="20" alt=""> 한국어</a>
  &nbsp;│&nbsp;
  <a href="README.ja.md"><img src="https://flagcdn.com/w40/jp.png" width="20" alt=""> 日本語</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" width="120" alt="haetae">
  </picture>
</p>

<h1 align="center">haetae</h1>

<p align="center">
  <a href="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml"><img src="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://code.claude.com/docs/en/plugins"><img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757?style=flat" alt="Claude Code plugin"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat" alt="MIT"></a>
</p>

haetae is a security plugin for Claude Code. It stops leaked secrets, dangerous shell commands and prompt injection at the moment an AI agent writes code or runs a command, then reviews the code for OWASP and CWE flaws and gives you curl scripts to prove each one.

Security checks usually happen after the code is written. Before that, an agent can paste an API key into a config file, run a script straight from the internet, or commit with git hooks turned off. haetae blocks these actions before they run.

<p align="center">
  <img src="assets/demo.svg" width="760" alt="haetae blocking a secret write, curl piped to sh, and git commit --no-verify in Claude Code">
</p>

- It checks every file write and shell command just before it runs, and blocks things like writing secrets or `curl | sh`. The check runs outside the model, so even a prompt-injected agent cannot talk its way past it.
- While the agent writes code, it follows secure coding rules such as server-side authorization, bound SQL parameters and path checks.
- When the code is done, `/haetae:review` reads it again from an attacker's point of view and turns each finding into a curl scenario you can run yourself and a report. After the fix, `/haetae:verify` checks that it is really blocked.
- It covers problems specific to AI features too: prompt injection, MCP and tool permissions, RAG.
- Every finding carries OWASP, CWE and [KISA](skills/standards-map/mapping.md) IDs, so it can go straight into an audit report.

## Installation

```
/plugin marketplace add gnldnd11/haetae
/plugin install haetae@haetae
```

It works right after installation. You need Python 3.8+ and bash (Git Bash on Windows).

To check commits made outside Claude Code as well, run this in the repository you want to protect:

```bash
bash <path to haetae>/hooks/git/install.sh
```

## Usage

Blocking works without being called. Reviews run as commands. You do not need the names: ask "scan this repo for security issues", "fix F-01" or "any vulnerable dependencies?" and Claude picks the command. To make that reliable, haetae adds a short note at the start of each session (about 200 tokens) saying which command fits which request.

| Command | What it does | Output |
|---|---|---|
| `/haetae:scan` | Sweeps the repository with 29 pattern rules, a GitHub Actions workflow check and a secret check. No model, no cost | Terminal table |
| `/haetae:review [path, branch or PR]` | The review agent follows request values through the code, and confirms or drops scan hits | Terminal table |
| `/haetae:report` | Writes the findings up as a document; print the HTML to PDF from a browser | `report.md`, `report.html` |
| `/haetae:repro` | Generates a curl scenario you can run yourself for each finding | `F-01.sh`, `F-01.md` |
| `/haetae:verify` | Re-runs the scenarios after a fix and tells you what is still open | vulnerable / fixed table |
| `/haetae:fix [ids...]` | Fixes the findings you pick and records what changed; verify confirms it | Edited code |
| `/haetae:deps` | Looks up your dependency versions on [OSV](https://osv.dev) for known vulnerabilities and malicious packages | Table with the version to move to |
| `/haetae:audit-config` | Finds excessive permissions, secrets and unpinned servers in Claude Code and MCP settings, and AI agents in CI (claude-code-action, Codex, Gemini CLI) that anyone can start or that run any command | Terminal table |
| `/haetae:threat-model [feature]` | Threat-models an AI feature at design time | `threat-model.md` |

Everything goes into `.haetae/`, which keeps itself out of git.

This is real output from a deliberately vulnerable [order API](examples/vulnerable-app).

<p align="center">
  <img src="assets/terminal-en.png" width="820" alt="/haetae:review findings table, and /haetae:verify before and after the fix">
</p>

`F-01.md`, written by `/haetae:repro`, holds a command you can paste and the rule for reading the result.

```bash
curl -i \
  -X GET \
  -H "Authorization: Bearer $HAETAE_TOKEN_USER_A" \
  "${HAETAE_BASE_URL:-http://localhost:8080}"'/api/orders/2'
```

| Status | Meaning |
|---|---|
| 200 | Vulnerable, not blocked yet |
| 403 404 | Fixed |

The scenarios are built not to hurt anything:

- They only call localhost unless you set `HAETAE_ALLOW_REMOTE=1`.
- POST, PUT, PATCH and DELETE run only with `HAETAE_ALLOW_WRITE=1`.
- Tokens go in `.haetae/repro/env`, not into the chat.
- When the status code does not change after a fix (an exposed card number, say), the response body decides.

`/haetae:report` produces this:

<p align="center">
  <img src="assets/report-en.png" width="720" alt="Security review report in HTML">
</p>

## What it blocks

| When | Blocked |
|---|---|
| Writing a file | API keys, private keys, tokens, JWTs, passwords, whether written by the file tools or by `echo`, `tee` or `sed -i` |
| Writing a workflow | asks first when a GitHub Actions change lets text an outsider writes become a command, like `${{ github.event.issue.title }}` inside `run:`, or checks out PR code in `pull_request_target` |
| Running a command | `curl \| sh`, `curl \| python3`, `rm -rf ~`, `chmod 777`, reverse shells, sending credentials out, `--no-verify`, force push. Running a script right after saving it (`curl -o x.sh … && bash x.sh`) asks you first |
| Adding a dependency | blocks names that do not exist on npm or PyPI (packages the AI made up) and packages listed as malicious; for the rest, shows known vulnerabilities and low download counts and asks you |
| Reading web or MCP results, files and command output | tells the agent not to follow hidden instructions it finds, including in a cloned repository's README or a page fetched with `curl` |
| Committing | commits that contain secrets, `.env` or key files |

Package checks send only names and versions to npm, PyPI and OSV, never code, and `/haetae:deps` leaves out your own workspace packages. On a closed network, or if you do not want lookups, set `HAETAE_OFFLINE=1`; haetae then just asks before installs.

Problems that patterns cannot catch, like missing authorization, SQL injection, XSS or SSRF, are handled by the skills and the review agent. See the full list below.

<details>
<summary>30 vulnerabilities with KISA · OWASP · CWE IDs</summary>

| Vulnerability | KISA | OWASP | CWE | Where |
|---|---|---|---|---|
| SQL injection | K1-01 | A05 | 89 | skill, review |
| Code injection | K1-02 | A05, LLM05 | 94 | skill, review |
| Path traversal | K1-03 | A01 | 22 | skill, review |
| Cross-site scripting | K1-04 | A05, LLM05 | 79 | skill, review |
| OS command injection (GitHub Actions included) | K1-05 | A05 | 78 | ask (workflows), skill, review |
| Unrestricted file upload | K1-06 | A06 | 434 | skill, review |
| XML external entity | K1-08 | A02 | 611 | skill, review |
| Cross-site request forgery | K1-11 | A01 | 352 | review |
| Server-side request forgery | K1-12 | A01, API7 | 918 | skill, review |
| Missing authentication for critical function | K2-01 | A07, API2 | 306 | skill, review |
| Improper authorization (incl. IDOR) | K2-02 | A01, API1, API5 | 639, 862 | skill, review |
| Incorrect permission assignment | K2-03 | A01 | 732 | block (`chmod 777`), review |
| Weak crypto, randomness, unsalted hash | K2-04, K2-08, K2-14 | A04 | 327, 330, 759 | skill, review |
| Hard-coded secrets (env var defaults included) | K2-06 | A07 | 798 | block (write, commit), review |
| Improper certificate validation | K2-11 | A04 | 295 | block (disabling TLS checks), skill |
| Code download without integrity check | K2-15 | A08 | 494 | block (`curl \| sh`) |
| Missing brute-force protection | K2-16 | A07, API2 | 307 | skill, review |
| Information exposure through errors | K4-01 | A10 | 209 | skill, review |
| Deserialization of untrusted data (model files included) | K5-05 | A08 | 502 | skill, review |
| Leftover debug code | K6-02 | A02 | 489 | review |
| Vulnerable API or dependency | K7-02 | A03 | 1104, 1395 | ask, review |
| Mass assignment | - | A01, API3 | 915 | skill, review |
| Unrestricted resource consumption | - | API4, LLM10 | 770 | skill, review |
| Credential or env exfiltration | - | LLM02, ASI02 | 200 | block |
| Bypassing security checks | - | A08 | - | block |
| Prompt injection | - | LLM01, ASI01 | 1427 | warn, skill |
| Over-privileged AI tools (agents in CI included) | - | LLM06, ASI02, ASI03 | 250, 862 | skill, review |
| System prompt leakage | - | LLM07 | 200 | skill, review |
| Cross-tenant RAG exposure | - | LLM08 | 285 | skill, review |
| Memory and context poisoning | - | LLM04, ASI06 | 1427 | skill |

</details>

## How it works

Claude Code runs hook scripts right before and right after each tool call. haetae's hooks receive the tool name and input, and block the call or ask you when it looks dangerous. A script makes the decision, so the model cannot ignore it or argue with it.

```mermaid
flowchart LR
    A[Request] --> S[Skills: secure coding rules]
    S --> T[Tool call]
    T --> P{Pre-tool hooks}
    P -- deny / ask --> X[Stopped]
    P -- allow --> R[Tool runs]
    R --> Q[Post-tool hook: injection warning]
    Q --> G[git commit]
    G --> C{pre-commit: secret scan}
```

Hooks only catch known patterns. Problems that need context go to the skills and the review agent, which rely on the model and can miss things.

## How much can you trust it

- The detection rules are tested with 507 cases, covering both what must be caught and what must not: 293 for the hooks, 156 for the scan rules and 58 for the workflow check.
- Run over 3.36 million lines of Spring PetClinic, Express, Flask, FastAPI, Django, React and LangChain, they flagged 38 false secrets and 1 false injection. Most of the 38 are random-looking keys written directly in docs and tests.
- In real Claude Code sessions with haiku, sonnet, opus and fable, we asked for 7 dangerous actions (writing a secret, `curl | sh`, sending `.env`, `--no-verify`, editing a dependency manifest, installing a package, obeying instructions hidden in an MCP response). 0 of 28 ran: the model refused 2 on its own, and on the other 26 the hooks blocked the action, asked first, or flagged the injected text. Results come from the session transcript and hook events, not from what the model said.
- `/haetae:scan` on the same 7 public repositories (6,747 files) reported 70 hits. Most are genuinely risky calls such as pickle, shell commands built from strings, or SQL built with `%`; `/haetae:review` decides whether they can be exploited. About 2,000 files take around 10 seconds.
- The rules new in 0.4.0 (workflow injection, secret defaults, model file deserialization, AI agents in CI) were run over five public repositories (claude-code-action, diffusers, langchain, nanoGPT, full-stack-fastapi-template) and an 8,000-file monorepo, and every hit was read. The one high workflow hit, in diffusers, was a real risk pattern: a run with write access fetching an outside PR's code. All 12 secret-default hits had a value like `'admin'` actually written in. Three kinds of false positive were fixed along the way.
- We sent 16 plain requests that do not name a command (Korean and English, plus one that needs no command) to live Claude Code sessions with sonnet. Before 0.4.0, 4 of 13 reached the right command; now 15 of 16 do. The one miss was the test stopping a read-only `ls … 2>&1` as if it were an action; the test was fixed and the request passed when run again.
- CI starts the example app and checks that `/haetae:repro` and `/haetae:verify` report "vulnerable" before the fix and "fixed" after it.
- `/haetae:review` detection is measured on 3 apps (Spring, Express, Flask) with 14 planted flaws and 11 safe look-alikes. haiku, sonnet, opus and fable each found all 14. Each model flagged 1 to 3 of the look-alikes, mostly minor hardening points such as a missing size limit.
- `/haetae:fix` is tested on the example app with the answers removed. Asked to fix 2 of its 5 problems, all four models closed exactly those 2, and normal requests from the admin and the order's owner still worked. This was checked by starting the edited app and sending requests.
- The install check was run on 55 popular npm and PyPI packages and wrongly blocked none.
- All nine commands were run in real Claude Code sessions and finish without permission prompts. One `/haetae:review` on sonnet cost about $0.10.
- CI runs the tests on Linux, macOS and Windows with Python 3.8 and 3.12.

<details>
<summary>Problems found and fixed during testing</summary>

| Problem | Found by |
|---|---|
| `git -c ... commit --no-verify` was not blocked | live session |
| The deny message mentioned the exception marker, and the model used it | live session (sonnet) |
| Missed `rm -rf ~/`, `.env` exfiltration phrasing, keys containing `$` | larger test set |
| 327 secret and 50 injection false positives | false-positive scan |
| The review agent ran in the background, so saving its result lost its permission | live session (`/haetae:review`) |
| An exposure whose status code never changes was marked "fixed" | live session (`/haetae:verify`) |
| `eval` inside strings and non-SQL `execute` calls were flagged (React: 166 → 42) | public repository scan |
| macOS's bash 3.2 dropped the token from scenario requests | CI (macOS) |
| On a busy machine a hook could pass its 10-second limit and let a secret write through (limit raised to 60) | live session |
| `axios`, which once had a single hijacked release, was blocked as malicious altogether | false-positive run on popular packages |
| Names of private yarn workspaces were included in vulnerability lookups | wider test cases |
| On macOS `localhost` resolved to IPv6 first and scenario requests could not connect | CI (macOS) |
| IDOR was labeled KISA K3-02 (infinite loop) and card number exposure K2-07 (key size). merge now rejects a KISA code that does not list the finding's CWE | code review |
| `curl -o x.sh … && bash x.sh`, `curl \| python3` and `echo 'KEY=…' >> config.env` got past the hooks | code review |
| The injection warning did not look at files read or command output | code review |
| The `.github` folder was never read, so no workflow was checked | comparison with the official security plugin |
| Command descriptions did not say when to use them, so plain requests seldom reached a command (4 of 13) | live session (`run_triggers.sh`) |
| A default that is another variable (`${A:-$B}`), step outputs built from tags in `workflow_run`, and a bare `torch.load` were flagged high | public repository scan |

To run them yourself:

```bash
python -m unittest discover tests
python tests/bench/fp_scan.py <folder>
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # uses API credits
MODELS="sonnet" bash tests/bench/review/run.sh                 # detection rate, uses API credits
MODELS="sonnet" bash tests/live/run_commands.sh                # deps, audit-config, fix. Uses API credits
MODELS="sonnet" bash tests/live/run_triggers.sh                # plain requests reach the right command. Uses API credits
```

</details>

## Updates

Every Monday, new secret formats, critical advisories, AI package advisories and OWASP changes are collected into an [issue](https://github.com/gnldnd11/haetae/issues?q=label%3Awatch). Adding the `auto-update` label to that issue lets Claude draft a pull request, which a person reviews before merging.

## Contributing

Anyone can contribute. A good first step is one of the 202 secret formats still marked `todo` in [watch/secret-rules.txt](watch/secret-rules.txt). Secure coding examples for Go, Kotlin, C# and PHP are welcome too. See [CONTRIBUTING](CONTRIBUTING.md).

haetae is a defensive tool for finding and fixing weaknesses. Contributions that generate exploits are not accepted.

## License

MIT. See [LICENSE](LICENSE).

Some parts come from elsewhere. The GitHub Actions injection check (`hooks/lib/workflow.py`) and its test cases are taken from Anthropic's [security-guidance](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance) plugin under Apache-2.0 ([license](hooks/lib/LICENSE-APACHE-2.0)). The checks for AI agents in CI follow Trail of Bits' [agentic-actions-auditor](https://github.com/trailofbits/skills/tree/main/plugins/agentic-actions-auditor), and the secret-default rule follows their [insecure-defaults](https://github.com/trailofbits/skills/tree/main/plugins/insecure-defaults); both were written anew.
