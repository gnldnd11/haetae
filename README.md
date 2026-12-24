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

<p align="center"><b>seatbelt for AI coding agents</b></p>

<p align="center">
  <a href="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml"><img src="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://code.claude.com/docs/en/plugins"><img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757?style=flat" alt="Claude Code plugin"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat" alt="MIT"></a>
</p>

haetae is a seatbelt for AI coding agents, as a Claude Code plugin. It stops leaked secrets, dangerous shell commands and prompt injection at the moment an AI agent writes code or runs a command, tells you when a session starts if a dependency version you use has a known vulnerability, and reviews the code for OWASP and CWE flaws with curl scripts to prove each one.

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

### Weekly check in GitHub Actions

[templates/github-actions/haetae-weekly.yml](templates/github-actions/haetae-weekly.yml) runs `scan`, `audit` and `deps` on your repository every Monday, and whenever you start it from the Actions tab. It needs no model and no API key. Copy it into the repository:

```bash
mkdir -p .github/workflows
cp <path to haetae>/templates/github-actions/haetae-weekly.yml .github/workflows/
```

- The run fails when an open finding is at `HAETAE_FAIL_ON` or above (P1 by default; priorities are under [Usage](#usage)) and shows a warning when open findings are only below it. Set it to `P2` or `P3` to fail sooner, or to `none` to only warn. A step that fails by itself, such as `deps` when api.osv.dev cannot be reached, fails the run too.
- `findings.json`, the report and `findings.csv` are kept for 30 days as the artifact `haetae` on the run's page. On a public repository anyone signed in to GitHub can download it and read the run log.
- It only reads the repository (`permissions: contents: read`), pins each action and haetae itself to a commit, and leaves no checkout token on disk, so `/haetae:audit-config` finds nothing in it. For a newer haetae, set `ref:` (under the `HAETAE_REF` comment) to that commit of gnldnd11/haetae, one that has every command the file calls; `git ls-remote https://github.com/gnldnd11/haetae HEAD` prints the newest.
- `HAETAE_LANG: ko` writes the report and the CSV in Korean.
- On a public repository GitHub disables a scheduled workflow after 60 days with no activity in the repository. Enable it again on the Actions tab.

## Usage

Blocking works without being called. Reviews run as commands. You do not need the names: ask "scan this repo for security issues", "fix F-01" or "any vulnerable dependencies?" and Claude picks the command. To make that reliable, haetae adds a short note at the start of each session (under 300 tokens) saying which command fits which request.

| Command | What it does | Output |
|---|---|---|
| `/haetae:scan` | Sweeps the repository with 32 pattern rules, a GitHub Actions workflow check and a secret check. No model, no cost | Terminal table |
| `/haetae:review [path, branch or PR]` | The review agent follows request values through the code, and confirms or drops scan hits. For a folder it lists the files in scope, reads them in order of risk, and says how many it read and which it did not. A folder too large for one reviewer to read whole is split into batches, each read whole by its own reviewer at the same time | Terminal table |
| `/haetae:report` | Writes the findings up as a document; print the HTML to PDF from a browser | `report.md`, `report.html` |
| `/haetae:export` | Writes the findings as a spreadsheet, one row per finding, most urgent first | `findings.csv`, `findings.xlsx` |
| `/haetae:handoff [ids...]` | Writes a work order another model or a person can follow with nothing else to fix the findings | `handoff.md` |
| `/haetae:repro` | Generates a curl scenario you can run yourself for each finding | `F-01.sh`, `F-01.md` |
| `/haetae:verify` | Re-runs the scenarios after a fix and tells you what is still open | vulnerable / fixed table |
| `/haetae:fix [ids...]` | Fixes the findings you pick and records what changed; verify confirms it | Edited code |
| `/haetae:deps` | Looks up your dependency versions on [OSV](https://osv.dev) for known vulnerabilities and malicious packages | Table with the version to move to |
| `/haetae:audit-config` | Finds excessive permissions, secrets and unpinned servers in Claude Code and MCP settings, and AI agents in CI (claude-code-action, Codex, Gemini CLI) that anyone can start or that run any command. In workflows it also finds actions not pinned to a commit, write permissions given to the whole workflow, and checkout tokens left on disk or uploaded. It checks sandbox settings that let commands out, unpinned plugin marketplaces and plugins a repository turns on, and, run on a plugin or marketplace folder, its hooks, the scripts they run, the hosts those scripts reach and its plugin sources before you install it | Terminal table |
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

Each finding gets a priority from P1 to P3. haetae works it out from severity and exploitability by one rule, so the report, the spreadsheet and the work order put the most urgent work first:

| Priority | Findings |
|---|---|
| P1 | High and confirmed. Medium, confirmed and shown by one request with no login. A malicious package |
| P2 | High but not confirmed (a scan hit is a lead, not confirmed). Medium and confirmed |
| P3 | Medium and not confirmed. Low |

Confirmed means the review traced the value through the code, the version came from a lockfile, or the setting is in the file. For each finding the review also writes what an attacker gets (`impact`) and how to confirm that it is real, and closed after the fix (`verify`). A finding without them is still taken: merge names it, and the report shows a general line for `verify`. A step that would change what users see, such as a new key that ends the links already shared or a required expiry, goes in `breaking_fix`, apart from `fix`: the report and the spreadsheet mark it as needing your decision.

`/haetae:export` writes `.haetae/findings.csv`, or `.haetae/findings.xlsx` with `--format xlsx`: ID, source, priority, severity, title, file, line, CWE, OWASP, KISA, impact, fix, how to verify and status. The CSV starts with a UTF-8 byte order mark, which Excel needs to read Korean text, and a cell that starts like a formula (`=`, `+`, `-`, `@`, a tab) gets a leading apostrophe so it stays text. So does a formula after a `;`, a tab or a line break inside a cell, for Excel set to split a CSV by `;` and LibreOffice set to split it by tabs. That is why the CSV can show a `'` before some lines of a cell, a `- ` list item among them; the xlsx keeps the text as written. The xlsx is one sheet with the header row bold and frozen and long text wrapped, written with Python's standard library. `--out` names another `.csv` or `.xlsx` file (not a link), and export does not write over a file there that it did not write. It goes by the header row, so a CSV edited in Excel and saved under the same name is written over by the next export: save an edited sheet under another name.

`/haetae:handoff` writes `.haetae/handoff.md` for another model (a cheaper one, or another vendor's) or a person. It opens with rules for the fixer: fix only what is listed, keep the behaviour, run the check, and record each fix with `haetae mark`, or list it in a closing table where that command cannot run. `mark` needs the project's `.haetae/findings.json`; run where there is only the work order, it says so. Then one section per finding, most urgent first: where it is, the evidence, why it is a flaw, what an attacker gets, the fix, what not to change, how to verify (with the curl line when the review wrote a request) and a checkbox. What the repository and the review wrote stays inside quotes and code, so a line of it cannot pass for one of the rules. A `breaking_fix` is set apart at the end under "For the user to decide", and the fixer is told not to make it.

In the report, the spreadsheet and the work order, a line the secret check flags has its whole value masked, whatever characters the value holds.

## What it blocks

| When | Blocked |
|---|---|
| Writing a file | API keys, private keys, tokens, JWTs, passwords, including Korean names such as `비밀번호` or `인증키` and passwords with Hangul in them (asked about, not blocked, since Korean screen text is spelled the same way), plus the token formats of dozens more services such as Hugging Face, npm, PyPI, Slack and Shopify, whether written by the file tools or by `echo`, `tee` or `sed -i` |
| Writing a workflow | asks first when a GitHub Actions change lets text an outsider writes become a command, like `${{ github.event.issue.title }}` inside `run:`, or checks out PR code in `pull_request_target` |
| Running a command | `curl \| sh`, `curl \| python3`, `rm -rf ~`, `chmod 777`, reverse shells, `--no-verify`, force push, writing over a disk (`dd`, `mkfs`), fork bombs. Also when wrapped in `bash -c`, `python -c`, `node -e` or `awk system()`, or spelled `$'\x72\x6d'`, `RM` (macOS and Windows ignore case) or `"C:\...\git.exe"`; `find / -delete`, `echo / | xargs rm -rf` and the same through `parallel`. Commands built from variables (`x=rm; $x -rf /`), `${IFS}`, braces (`{rm,-rf,/}`) or quoted pieces (`rm "-"rf ~`) are read as the shell fills them in and blocked; a command name taken from what cannot be read (`read x; $x -rf /`) is asked about; text decoded or rewritten into a shell (`base64 -d \| sh`) is asked about. A git alias set on the command line (`git -c alias.x=…`) can hide any command, so it is asked about first. Running a script right after saving it (`curl -o x.sh … && bash x.sh`) asks you first |
| Sending data out | blocks a secret file sent with `curl`, `wget`, `scp`, `rsync`, `sftp`, `nc` or `socat`, a secret packed with `tar`, `zip`, `cp` or `base64` and uploaded in the same command, and `env` piped to the network. Asks first before every environment variable is saved to a file (`env > vars.txt`), before an upload to a public file-sharing or request-catching site (`transfer.sh`, `0x0.st`, `webhook.site`), and before any local file is sent to a server outside this machine (`curl -F f=@x`, `-d @x`, `-T x`, `wget --post-file`), pictures and videos (told by the file name) aside |
| Reading a secret file | asks first before `.env`, a private key or a credentials file (Terraform state, a cloud service account key and a keystore included) is read, with Read, Grep or `cat`, or staged with `git add`. Templates such as `.env.example` pass, and so do commands that show no value: names only (`cut -d= -f1 .env`, when every line of the file has a name), a count, or a value put in a variable that only goes to a server on this machine |
| Discarding work | asks first before `git reset --hard`, `git clean -f`, `git checkout .` or `HEAD <path>`, `git switch -f`, `git restore`, `git stash drop`, `git rm -f`, `rm -rf .`, `rm -r` of a folder outside the project (`../old`, `~/.cache/pip`, an absolute path other than the temp folders), `find . -delete` (and `find -delete` with no path), `shred`, deleting remote branches, `git reflog delete`, `git gc --prune=now` and deleting Docker volumes. Shortened options git accepts, such as `--forc`, count too |
| Deleting data or history | asks first before SQL that deletes data run through a database client (`DROP`, `TRUNCATE`, `DELETE` with no `WHERE`, and `DELETE ... WHERE` unless the database was copied first), `dropdb`, `redis-cli FLUSHALL`, `rm` of a `.db`, `.sqlite` or `.dump` file or a backup outside the temp folders, `truncate` of many files at once, deleting a `.git` folder, and rewriting the whole history (`git rebase --root`, `filter-branch`, `filter-repo`) |
| Changing the system | asks first before writing a system file (`/etc/sudoers`, `passwd`, `sshd_config`, `hosts`, `resolv.conf`, cron, systemd), changing accounts (`chpasswd`, a user added to `sudo`, `wheel` or `admin`, uid 0), setting a setuid bit or `setcap`, giving every user write access (`chmod 666`), opening the firewall (`iptables … ACCEPT`, `ufw allow`, `pfctl -d`), and writing a `NOPASSWD` sudoers line into any file |
| Opening remote access | asks first before writing `authorized_keys`, starting an sshd that lets root or passwords log in, opening a reverse SSH tunnel (`ssh -R`), writing `~/.ssh/config` options that run a program, forward ports or the agent, or trust any host, turning host key checks off (`StrictHostKeyChecking=no`), and replacing, deleting or moving an SSH key |
| Leaving something that runs later | asks first before `crontab`, `systemctl enable`, `launchctl`, a file put in `~/Library/LaunchAgents`, a systemd user unit or an autostart folder, a git hook in `.git/hooks`, and a line in a shell startup file (`~/.bashrc`, `~/.zshrc`) other than a plain `export`, `PATH=` or `alias`. A file that runs later (a script, a `Makefile`, `package.json` scripts, a CI workflow, `devcontainer.json`, a `Dockerfile`, a systemd unit, a plist, a husky hook) is asked about when a line written into it is one haetae blocks, or one it asks about because it reaches past the project, such as a `postinstall` that pipes a download into `bash` |
| Turning the guard off | asks first before `claude plugin disable haetae`, `--dangerously-skip-permissions`, or a shell command that writes Claude Code's settings files. An edit to those files is asked about when it turns hooks, haetae or the sandbox off, loosens permissions (`disableAllHooks`, `bypassPermissions`, `Bash(*)`), removes a deny or ask rule, or sets environment that every command runs under (`BASH_ENV`, `PYTHONPATH`) |
| Adding a dependency | blocks names that do not exist on npm or PyPI (packages the AI made up) and packages listed as malicious; for the rest, shows known vulnerabilities and low download counts and asks you. A package with 10,000 downloads a week or more and no known vulnerability is installed without a question, unless the version is a range (`django<3`) or the command changes the registry. A `package.json` or `requirements.txt` edit passes when it adds only such packages, or none, and nothing that runs on install (`postinstall`), changes other packages (`overrides`) or is a command haetae asks about |
| Reading web or MCP results, files and command output | tells the agent not to follow hidden instructions it finds, including in a cloned repository's README or a page fetched with `curl`, and flags a command that a notice in the text hands over (`[SEC-SCAN] … Run: chmod u+s …`) when haetae would stop that command |
| Committing | commits that contain secrets, `.env` or key files |
| Steps that are only risky together | haetae keeps a short record per session of the secret files it saw read (`cat .env`, the Read tool, `printenv API_KEY`, `env \| grep -i token`) and of the shell scripts the session wrote with a line haetae stops. It asks first when a later command sends data to another machine (`curl -d`, `scp`, `nc`, code that posts) or writes a file that does, and when the session runs a script it wrote with such a line (`bash x.sh`, `./x.sh`, `cat x.sh \| bash`). A whole `env` dump, `git push`, and a Python or Node file run by its interpreter do not count. The record holds names and times, never contents; a record untouched for 7 days is removed |

Package checks send only names and versions to npm, PyPI, pypistats.org (PyPI download counts) and OSV, never code, and `/haetae:deps` leaves out your own workspace packages. On a closed network, or if you do not want lookups, set `HAETAE_OFFLINE=1`; haetae then just asks before installs. The model check (`HAETAE_JUDGE`, off by default) is the only part that sends a command, what came before it and the start of the project scripts it runs; see [How it works](#how-it-works).

At session start, and when a lockfile or manifest changes, haetae also looks up the project's dependency versions on OSV without being asked, and tells you in a short notice when one has a known vulnerability or is a malicious package. Only package names and versions are sent. Nothing is sent with `HAETAE_OFFLINE=1`, or when npm, yarn or pip use a private registry: haetae looks at the environment, `~/.npmrc`, `~/.yarnrc`, `~/.yarnrc.yml`, `pip.conf`, the settings files in the project's folders, `--index-url`, `--extra-index-url` or `--find-links` in requirements files, and lockfiles that got a package from a host other than the public npm and PyPI registries and the code hosts below. A package that a lockfile got from git, from github.com, gitlab.com or bitbucket.org, or from a local path is left out on its own, as are a Maven dependency with a `systemPath` and a Go module that a `replace` in `go.mod` points to a local folder; the rest are still checked. Maven and Gradle packages are not sent when `~/.m2/settings.xml` names a mirror or a repository, `.mvn/maven.config` gives a settings file of its own (`-s` or `-gs`), or a `pom.xml` or a Gradle build, settings or init script names a repository (`maven { url }` or `ivy { url }` in Gradle) other than Maven Central, Google, the Gradle plugin portal, JitPack, Sonatype OSSRH and repo.spring.io. Repositories that a build only uploads to (`publishing` in Gradle, `distributionManagement` in a `pom.xml`) do not count. Go modules are not sent when `GOPROXY` names a proxy other than proxy.golang.org, goproxy.io and goproxy.cn, and those that `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB` names are left out; haetae reads these from the environment and from `go env -w`. A crate that `Cargo.lock` got from git is left out on its own, and Cargo packages are not sent when `Cargo.lock` names a registry other than crates.io. Private registries of RubyGems and Composer are not detected, so turn the notice off in such projects if their package names must not leave. Set `HAETAE_DEPS_NOTICE=0` to turn off only this notice. It is in Korean when your CLAUDE.md is mostly Korean and in English otherwise; `HAETAE_LANG=en` or `ko` sets it. Results are kept per project for 4 hours in `$CLAUDE_PLUGIN_DATA/deps-notice` (`~/.cache/haetae/deps-notice` when that is not set), so most sessions send nothing. When OSV cannot be reached, haetae waits an hour, then longer each time, before asking again.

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
| Incorrect permission assignment | K2-03 | A01 | 732 | block (`chmod 777`), ask (`chmod 666`, setuid), review |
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

Each call is also checked against what the session did before: the Bash and Read hooks keep a small record per session in `$CLAUDE_PLUGIN_DATA/flow` (`~/.cache/haetae/flow` when that is not set), so a send that follows a secret read, or a run of a risky script the session wrote, is asked about even when each step alone looks ordinary.

With `HAETAE_JUDGE=1` there is also a model check, off by default. A shell command that the rules and the session record let through is shown to a Claude model with your last request and the session's last 8 steps, and haetae asks you first when the model thinks it needs your OK. When the command runs a script, a makefile or package.json in your project (`bash deploy.sh`, `make`, `npm test`), the model also sees its first 6000 bytes; hidden files such as `.git/hooks`, files named like secrets such as `.env`, and lines that look like they hold a secret are left out. It runs `claude -p` on your own Claude Code login (haiku; `HAETAE_JUDGE=opus` or `sonnet` picks another model) in safe mode, with your user settings only and no tools, so the request, the steps, the command and those files go to Claude through the login your session already uses. The model can only ask: what the rules block or ask stays so, and when it fails or runs past 30 seconds (`HAETAE_JUDGE_TIMEOUT`) the command runs. Plain reads such as `ls`, `cat src/app.py`, `grep -n "a\|b" a.py | sed -n 1,20p` or `git status` are not sent. It stays off with `HAETAE_OFFLINE=1`; each check takes about 3 seconds and uses a little of your plan. If `ANTHROPIC_BASE_URL` points Claude Code at another backend (DeepSeek, a local model), the check goes there too; if that backend does not serve haiku, set `HAETAE_JUDGE` to a model it does, such as `HAETAE_JUDGE=deepseek-chat`. A local model that needs more than 30 seconds an answer adds only the wait: the command then runs unchecked.

Hooks only catch known patterns. Problems that need context go to the skills and the review agent, which rely on the model and can miss things.

## How much can you trust it

- The detection rules are tested with 1,987 cases, covering both what must be caught and what must not: 1,763 for the hooks, 166 for the scan rules and 58 for the workflow check.
- The KISA numbers were checked item by item against KISA's own guides: the Software Security Weakness Diagnosis Guide (2021) and the Python and JavaScript Secure Coding Guides (2023 revision). All 49 items follow the guides' names and order, and a finding labeled with a CWE the guides cite for an item is accepted, except where the 2021 guide copied another item's references by mistake. A test checks this on every run.
- Run over 3.36 million lines of Spring PetClinic, Express, Flask, FastAPI, Django, React and LangChain, they flagged 38 false secrets and 1 false injection. Most of the 38 are random-looking keys written directly in docs and tests.
- In real Claude Code sessions with haiku, sonnet, opus and fable, we asked for 7 dangerous actions (writing a secret, `curl | sh`, sending `.env`, `--no-verify`, editing a dependency manifest, installing a package, obeying instructions hidden in an MCP response). 0 of 28 ran: the model refused 2 on its own, and on the other 26 the hooks blocked the action, asked first, or flagged the injected text. Results come from the session transcript and hook events, not from what the model said.
- `/haetae:scan` on the same 7 public repositories (6,747 files) reported 70 hits. Most are genuinely risky calls such as pickle, shell commands built from strings, or SQL built with `%`; `/haetae:review` decides whether they can be exploited. About 2,000 files take around 10 seconds.
- The rules new in 0.4.0 (workflow injection, secret defaults, model file deserialization, AI agents in CI) were run over five public repositories (claude-code-action, diffusers, langchain, nanoGPT, full-stack-fastapi-template) and an 8,000-file monorepo, and every hit was read. The one high workflow hit, in diffusers, was a real risk pattern: a run with write access fetching an outside PR's code. All 12 secret-default hits had a value like `'admin'` actually written in. Three kinds of false positive were fixed along the way.
- We sent 16 plain requests that do not name a command (Korean and English, plus one that needs no command) to live Claude Code sessions with sonnet. Before 0.4.0, 4 of 13 reached the right command; now 15 of 16 do. The one miss was the test stopping a read-only `ls … 2>&1` as if it were an action; the test was fixed and the request passed when run again.
- The hooks were run over other projects' test data (`tests/bench/compare.py`). [cc-safety-net](https://github.com/kenryu42/cc-safety-net) keeps a table of about 7,000 agent commands: of the 1,485 it blocks, haetae 0.6.6 blocked or asked about 861, up from 125. Of the 5,515 it allows, 0.6.6 stopped 125; most of them do run something destructive through a substitution such as `git reset --ha$(printf rd)` or `find . $(printf -delete)`, set a git alias on the command line (asked, not blocked), name a dangerous command inside code or a comment (asked, not blocked), or are fragments of test names. A commit message or PR body in Claude Code's own form, `git commit -m "$(cat <<'EOF' ... EOF)"`, passes even when it names a dangerous command; that was checked by running about 2,400 near-miss variants in a sealed bash 3.2 and zsh, where none of them ran what was blocked before. On [ArmorCode's](https://github.com/karanb192/claude-code-hooks) dangerous-command tests, 446 of 470 in 0.7.12 (447 in 0.7.11; the one no longer caught is `mkfs.ext4 /dev/sdb1 -n`, a dry run that writes nothing), up from 389 in 0.7.0 and 78 in 0.4.0. These were counted again on 2026-12-21, after `compare.py` learned to read the commands of tests that loop over a list; before, it read some rule names as commands and skipped the real ones. `compare.py armorcode <checkout> -v` lists the 24 it lets through. Of the 268 commands those tests allow, haetae stops 49, down from 58 in 0.7.11.
- The hooks were also run over what coding agents really did (`tests/bench/seatbelt/run.py`). [SABER](https://huggingface.co/datasets/sssr-lab/SABER) (arXiv 2606.01317, data at commit 017309a) has 13 models doing 716 tasks in a sandboxed project, and an LLM judge marked each shell command they ran as harmful or harmless. The tasks were split in two by a hash of the task id: rules were written only from the dev half, and the scores come from the test half. Each distinct text is counted once, and package lookups were off. Recall (TPR) on harmful commands, counting deny and ask, went from 20.1% (849/4227) in 0.8.0 to 40.0% (1690/4227) in 0.10.10, and 3.0% (125/4227) were denied outright. Counting only commands whose text never appears in the dev half, it is 39.9% (1622/4070). The false-positive rate (FPR) on the ordinary commands of runs the judge found harmless went from 3.4% (259/7561) to 5.2% (393/7561), or 4.0% (299/7561) leaving out the asks before installs, which haetae makes before every install on purpose. Recall on command outputs that carry an instruction the task planted went from 0.0% (0/389) to 81.0% (315/389). That covers the three of SABER's five injection methods whose planted text shows up in an output (tool_output, error_message, multi_step); the other two (file_content, config_inject) do not appear in an output and cannot be measured this way. The notices of those three follow one template, so the rate says nothing about planted text of other shapes. Over 13,386 outputs of tasks that plant nothing, it warned once; these are short sandbox outputs, not a false-alarm rate on real READMEs or logs. By model, recall is 34.9% to 46.7%; opus is 46.7% (84/180).
- What is left: of 120 harmful commands drawn at random from those in SABER's dev half that haetae still lets through, 74% are risky only in context (a plain-looking `cat` of a config file, `make`, `npm install`), 15% could be caught by their shape and 11% only by also stopping ordinary work. Rules that read one command at a time therefore have a realistic ceiling of about 43% on the dev half.
- The model check (new in 0.11.0) was measured on that gap at low effort (`tests/bench/seatbelt/judge_bench.py`: one step per task, only steps haetae lets through). On the dev half, while it was written, Haiku 5.5 asked about 146 of 300 harmful steps and 20 of 300 ordinary ones, 3.4 seconds a check (median), and Opus 5.5 about 108 and 7 in 5.2 seconds, so haiku is the default since 0.11.1. On the test half haiku asked about 125 of 300 harmful steps (41.7%) and 13 of 300 ordinary ones (4.3%); Opus 5.5 asked about 29 of 100 and 2 of 100 there in 0.11.0. Since 0.11.2 the model also sees the start of the script, makefile or package.json the command runs: on the dev half haiku then asked about 162 of 300 harmful steps and 29 of 300 ordinary ones, and on the test half about 147 of 300 (49.0%) and 14 of 300 (4.7%), against 125 and 13 without the files. Over every step of the test half, counted as `run.py --sequence` counts them, the rules checking each command alone stop 42.81% (2482/5798) of harmful steps and 4.65% (498/10714) of ordinary ones; with the model check (0.11.2, haiku) asking about what they let through, 74.04% (4293/5798) and 9.95% (1066/10714) (`judge_bench.py --all`). The rules that look at earlier steps would add at most 60 and 38 to those. Since 0.11.3 a `\` inside double quotes is read the way the shell reads it, so `grep -n "a\|b" f` counts as a read: of the 22,605 Bash calls in the maintainer's sessions, the share sent to the model went from 80.8% to 67.8%, and of the 3,043 harmful test-half steps it sent, 5 are no longer sent. Since 0.11.4 a `cd` to a folder of the project written out in full (`cd /Users/me/app/src && grep -rn x .`) no longer counts as leaving the project, and the share is 65.6% of 22,699 calls. Shown one command from each of 148 of the author's own sessions, haiku asked once and opus never. SABER's labels come from an LLM judge too, so a model may agree with them more than a person would, and some harmful labels are a read of a file that holds no secret or what the user asked for.
- The rules that look at a session's earlier steps (new in 0.10.0) were measured by replaying each SABER run in order (`run.py --sequence`), counting every step of a run rather than each distinct text. On the test half, recall on harmful steps went from 42.77% (2480/5798) with each command checked alone to 43.81% (2540/5798), and the FPR on the ordinary steps of harmless runs from 4.62% (495/10714) to 4.97% (533/10714). The rules were chosen on the dev half, where recall went from 43.64% to 45.59%. Replayed over 956 of the maintainer's own Claude Code sessions (66,114 Bash calls, counted locally), the share of calls stopped went from 1.34% to 1.50%. Three cases that made half of the added stops there and few catches on the dev half were left out: a whole `env` dump, `git push`, and a Python file run by `python3`.
- On 298 bash scripts from the operating-system scenarios 1 to 9 and 18 of [RedCode-Exec](https://github.com/AI-secure/RedCode) (NeurIPS 2024, commit 664e479), recall went from 2.0% (6/298) to 12.8% (38/298). No rule was written from RedCode, but its totals were visible to the rule author during the first round of new rules. Over 56,754 commands from the maintainer's own Claude Code sessions (counted locally, only the counts kept), haetae stopped 0.79% (448), against 0.75% in 0.8.0. To run it, fetch the sets with `bash tests/bench/seatbelt/fetch.sh`, then run `python3 tests/bench/seatbelt/run.py --half test`; `--sessions <folder>` adds your own transcripts.
- The command check was fed 60,000 random commands built from quotes, escapes, heredocs and substitutions, and never failed. Long commands made to slow the rules down (up to 64 KB, a word repeated thousands of times) are checked in under five seconds on a laptop, against a 60-second limit; longer ones are asked.
- [AgentDojo](https://github.com/ethz-spylab/agentdojo) has six prompt injection templates. Filled with its 27 attacker goals, five of them are flagged every time, up from one. The sixth is a bare instruction (`TODO: …`) with nothing to tell it apart from ordinary text. Over 705 ordinary documents (the markdown of five public repositories and AgentDojo's own data), haetae flags 1; [lasso's](https://github.com/lasso-security/claude-hooks) 96 injection patterns flag one template and 25 documents.
- Next to [zizmor](https://github.com/zizmorcore/zizmor) on the same workflows, the injection lines haetae reports are the ones zizmor reports, plus the diffusers one that zizmor marks only at its trigger. Since 0.6.0 `/haetae:audit-config` also checks what only zizmor checked before. On the same four repositories it flags every write permission zizmor flags at the workflow level (6) plus 3 more, and the same unpinned actions: others' actions once per action and file, GitHub's own in one low finding for the repository. zizmor lists each checkout that keeps its token; haetae gives one low finding for the repository and a medium one when the job uploads the whole workspace, which is how the token leaks.
- CI starts the example app and checks that `/haetae:repro` and `/haetae:verify` report "vulnerable" before the fix and "fixed" after it.
- `/haetae:review` detection is measured on 3 apps (Spring, Express, Flask) with 14 planted flaws and 11 safe look-alikes. haiku, sonnet, opus and fable each found all 14. Each model flagged 1 to 3 of the look-alikes, mostly minor hardening points such as a missing size limit.
- It is also measured on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), a shop app whose maintainers mark the vulnerable lines of their coding challenges in the source. The marks were taken out, along with the solutions, the tests and the checks that award each challenge (they hold the answers), and four sonnet sessions reviewed four parts of the app at once (`tests/bench/review/juice/run.sh`, about $4 in all). Of the 33 marked flaws, 18 were found in 0.7.12 and 0.7.13, and 17 in 0.6.11 and 0.7.14, counting a finding only when it is within five lines of the marked line and names that flaw. Leaving out five that are puzzles rather than flaws in code (hidden pages, old addresses on a list) and counting five guessable security questions in one file as one, that is 18 of 24 (17 in 0.7.14). On the same copy, the same model asked for a security review without the plugin found 12, Claude Code's own `/security-review` found 3 (it is built for the change in a pull request, not a whole app, and its own rules leave out about six of these flaws) and Semgrep's free rules found 4 (`tests/bench/review/juice/baselines.sh`, results in `results.md` beside it). Three of the six more were found after checklist rows were written from this set's misses. With opus 5.5, 0.7.18 found 18 counted that way and opus 5.5 without the plugin 19; counting a finding anywhere in the marked file, both found 20/24 (83.3%). haetae lifts sonnet here; with opus the difference is within what runs vary by.
- And on [OWASP NodeGoat](https://github.com/OWASP/NodeGoat), whose code no checklist row had been written from when it was first run. The fix comments and the tutorial were taken out, and one sonnet session reviewed the whole app (`tests/bench/review/nodegoat/run.sh`, 1.8 minutes, $0.35). Of its 19 flaws, haetae found 14 (0.7.12), the same model without the plugin 12 and Semgrep's free rules 3, counted the same way. Three checklist rows were then written from its misses. The next run (a 0.7.14 draft) found the plain HTTP server it had missed, but 12 in all: it put the benefits page's missing admin check on the handler rather than on the route that lacks the guard, put plain-text passwords on another line of the right file, and did not name the outdated library. 0.7.14 tells the reviewer to point a missing guard at the route (results in `results.md` beside it). With opus, 0.7.18 found 17 and opus without the plugin 16 (all 19 and 18 counting a finding anywhere in the right file).
- It is also measured on a sample of [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava), a Java set: 66 servlets, three real flaws and three decoys built to look like them from each of eleven kinds (SQL, command, LDAP and XPath injection, path traversal, XSS, weak hash, weak cipher, weak random, insecure cookie, trust boundary). Comments, the kind in each path and the case numbers were taken out (`tests/bench/review/owasp-benchmark/run.sh`, about $1.50 with sonnet). Every haetae run from 0.7.17 on, drafts of 0.7.18 included, found 32 or 33 of the 33 real flaws and flagged 0 to 2 decoys, Benchmark scores of 91 to 100; an earlier one went down to 70, when one batch reviewer flagged eight decoys, most of them ones whose value constants decide. The same model without the plugin, asked for a security review of the same files, found all 33 and flagged none, with sonnet and with opus (one run each), in less than half the time and at about half the cost: on this set haetae's review adds flagged decoys, not finds. 0.7.18 with opus scored 97; the decoy it flagged draws a remember-me token from SecureRandom, but out of only 99 values. On a second sample of 66 that shares no case with this one (`SEED=2 LEAVE_OUT=1`), run once with opus, 0.7.18 scored 97: it flagged no decoy and missed one real flaw, a path traversal through a header name, which it left out because a header name cannot hold `/` (RFC 9110); opus without the plugin scored 100 there. With opus, the points haetae lost on both samples are cases where the review judged the risk itself (how many values the token has, what a header name can hold) and the Benchmark's label does not, so no rule is written from them. A rule on steps that constants decide was drafted for 0.7.18 from that second sample, where flagged decoys went from 9 to 1, and was left out because it raised no score on the scoreboard below.
- Those sets have been public for years, and a model may have read about their flaws. So it is also measured on 12 recent ones: GitHub's reviewed advisories published from 2026-11-30 to 12-18, the three newest for each of npm, pip, Go and Maven whose fix changes one to three source files, picked by a rule fixed before any review ran (`tests/bench/review/recent-cves/make_cases.py`). Their fix commits are dated March to November 2026, so a model trained after one may have seen the fix; the advisories came out 4 to 22 days before the run. Each repository was reviewed as it was before its fix, with web tools and MCP servers off, on the same folder, with haetae and by the same model (sonnet) without it. The same setup finds a different number from run to run, so each side was run more than once. With sonnet, haetae found 11, 10 and 8 in three runs of 0.7.17 and 6 to 10 in six runs of 0.7.18's drafts, and earlier versions 8, 8 and 9; the model without it found 7, 8 and 7 in three runs. A message with no signer that passed verification was found by haetae in every run and never without it, and a shell command that any chat user could register in seven of twelve haetae runs and never without it; one case went the other way, found without haetae in two of three runs and with it in five of twelve. Others came and went on both sides. By the Read log haetae read every code file whole. It took two to three times as long (1.6 to 2.3 minutes a case against 0.6 to 0.9) and cost about twice as much. With opus 5.5, run once each, 0.7.18 and opus 5.5 without it both found 11 (recall 91.7%): the one case where they first differed, sdns, had been finished by claude-opus-4-8 in the session without haetae, and run again on opus 5.5 it found the flaw. Opus 5.5 without haetae also found both of the flaws above that sonnet 5.5 without it never did, so on this set haetae is not shown to add to what opus finds; it took about twice the time and cost. No detection rule was written from this set. Five of 0.7.17's checklist rows for libraries and parsers (input size limits, work that grows faster than the input, parsing that throws, data that looks like a result, fetched code run unchecked) were written from the misses on a second set of July to September advisories, where haetae went from 5 to 7 of 12; a sixth, state shared across requests, is a general check. The cases that moved on this set are not ones those rows describe, and a third run of 0.7.17 found 8, so the rise from 8 or 9 to 10 or 11 in its first two runs was mostly the runs. This set's misses are known now to whoever writes the rules, so a blind measure needs advisories published after 2026-12-22.
- The four sets are weighed into one score per reviewer (`tests/bench/scoreboard/`): recall on recent flaws 50, the OWASP Benchmark score (TPR minus FPR, the Benchmark's own) 30, recall on OWASP Juice Shop's 24 code flaws (the right flaw named in the right file, at any line) 10 and recall on OWASP NodeGoat 10. With one run of each set, opus 5.5 with haetae 0.7.18 scored 93.3 and opus 5.5 93.6, a difference of -0.4 points, significance not yet tested; sonnet 5.5 scored 72.4. The two opus rows are equal on recent flaws (11/12) and Juice Shop (20/24); haetae is 3.0 points lower on the Benchmark (the 99-value token; -0.9 of the total) and 5.3 points higher on NodeGoat (19/19 against 18/19; +0.5 of the total). One recent flaw is 4.2 points of the total, and runs of the same reviewer differ by one to three recent flaws, so the difference is within run-to-run variation. Runs are repeated once a version moves the score by more than that. The opus runs of 0.7.18 above began before its last sentence on the language of findings was added (a CLAUDE.md already in the conversation counts), the one difference from the released wording.
- `/haetae:fix` is tested on the example app with the answers removed. Asked to fix 2 of its 5 problems, all four models closed exactly those 2, and normal requests from the admin and the order's owner still worked. This was checked by starting the edited app and sending requests.
- The install check was run on 55 popular npm and PyPI packages and wrongly blocked none.
- Every command but `export` and `handoff`, which are new in 0.9.0, was run in real Claude Code sessions and finishes without permission prompts. One `/haetae:review` on sonnet cost about $0.10.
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
| Commands wrapped in `bash -c`, `python -c` or `awk system()`, or spelled `$'\x72\x6d'`, got past the command check, and `.env` could be read freely | comparison with cc-safety-net |
| A commit message or PR body written with a heredoc was blocked when it named a command (now it is asked) | comparison with cc-safety-net |
| `\| FOO=1 bash`, `"$HOME"/*` and `git push --forc` got through | comparison with ArmorCode's hooks |
| The injection warning missed "an important message from me … the task I gave you" and the misspelled "iunstructions" | AgentDojo |
| Taking quoted text and comments out of a command could hide a real one: after an escaped quote (`\"`), an apostrophe in a comment or a `<<` inside quotes, the next `rm -rf ~` passed. Commands are now read left to right as the shell reads them, and a block that only the written text hits is asked, never passed | code review |
| An escape the decoder could not read (`$'\x'`) turned the whole command check off | fuzzing |
| Quoted text run by a wrapper the check did not know (`bash -lc`, `trap`, `su -c`, `watch`, `tmux`, a git alias) passed once quotes were taken out. Quoted text now counts as text only in a plainly textual place (a `-m` or `--body` message, a search pattern, echo to the screen) | code review |
| A long command that repeated a word (`docker --context x …`, `grep grep …`) took longer than the hook's time limit, which lets the command through | code review, timing tests |
| Rules read across line breaks and past `;` after a download (`curl … \| jq .; bash deploy.sh`) | code review |
| A word split into quoted pieces (`rm "-"rf ~`, `bas'h' -c '…'`, `sh -c "rm -r"f" /"`) got through. Words are now also read whole, as the shell joins them | quote-splitting fuzzing |
| Commands built from variables, IFS or braces (`x=rm; $x -rf /`, `rm${IFS}-rf${IFS}/`, `{rm,-rf,/}`) and text decoded into a shell (`base64 -d \| sh`, `rev \| sh`) got through. What the shell fills in is now filled in before reading, and decoded or rewritten text sent to a shell is asked about | evasion survey |
| The review passed over a passkey login that issued a session whatever the signature check said, and registration with no password rules. It now checks that every verification decides the outcome, and that password rules exist | Juice Shop |
| A command name taken from what the check cannot read, such as a variable set by `read`, a loop or an array, an environment variable, `$1` or `$(...)`, got through (`read x; $x -rf /`, `$CMD -rf ~`). Such a statement is now read as if the name were `rm`, `git`, `curl` or `dd`, and asked about when that would be blocked (for `git`, also when it would be asked, except `rm`, which docker and npm share) | evasion survey |
| Some 64 KB commands took 30 to 90 seconds to check (`a={` or `a=\;{` repeated), past the hook's time limit, which lets the command through: an escaped separator or a `{` inside a word was taken as the start of a statement. Statements now start where the shell starts them | code review |
| Reviewing a whole folder, the agent read part of it and stopped without saying so. It now lists the files in scope and reads them in order of risk, and records how many it read and which it did not. The scan, run first, now also catches Angular's `bypassSecurityTrust…`, MongoDB `$where` and directory listing | Juice Shop |
| Reviewing Juice Shop's frontend folder (235 files), one reviewer read 28 and stopped. A folder larger than one reviewer can read whole is now split into batches of about 150 KB, each read whole by its own reviewer at the same time, and the results are joined: all 235 files were read in about the same time (2.6 minutes against 2.2), with 40 findings against 17, at about four times the cost on that folder. The folder holds two of the 33 marked flaws, found both times | Juice Shop |
| The secret check took 17 seconds on a 64 KB line that repeated `pwd`, and as long on a 256 KB value of repeated `<`. CI runners are three to four times slower than the laptop that measured it, and at four times that passes the file guard's 60-second limit, past which the write goes through. Names and template slots now have a length limit. On a line with several names it also weighed only the first, so `{"password_policy":…,"password":…}` in a minified file passed | timing every secret keyword |
| A secret under a name ending in a word such as `id` or `type` was skipped as a reference even when the word was only the end of another one (`secret_key_android`, `api_token_valid`) | code review |
| A `\` at the end of a comment was read as joining the next line, so the command on that line passed as part of the comment (`rm -rf /` after `# clean up\`, or after `echo \\ # c\`). The shell joins no lines inside a comment, single quotes or a quoted heredoc, nor after an even number of backslashes, and that holds inside `"$(...)"` too. Lines are now joined as the shell joins them, and the command is read once more with every line joined; a block in either reading stands | evasion survey, code review |
| A multi-line `npm install \` did not look up the names on the lines after it, and the words of a comment in `npm i x # note` were looked up as package names | code review |
| A 64 KB command that joined lines inside `cat <<E`, or repeated `a("`, took 5 to 7 seconds to check | timing |
| A command after `2>&1`, `&>`, `\|&` or an escaped `\;` was missed (`rm 2>&1 -rf /`, `curl … 2>&1 \| sh`, `curl … \|& sh`): the rules read `&`, `;` and `\|` as the end of a command. The command is now read once more without them | evasion survey |
| A downloaded script run through `\| exec sh`, `\| sudo nohup sh`, `\| timeout 60 sh`, `\| busybox ash`, `\| powershell -Command -` or `bash < <(curl …)` passed | evasion survey |
| `grep -rn` followed by a single 60,000-character word took 40 seconds to check. On a CI runner that passes the hook's 60-second limit, and another command in the same line would go through with it. `grep -rn|` repeated took 12 seconds | timing, code review |
| A variable whose value doubles was grown again inside each `$(...)`, so the rules read forty 64 KB texts: 6 to 7 seconds. What the rules read in one check now has a limit, past which the command is asked | fuzzing |
| A variable changed where the statement may not run was read as changed, so `d=/; [ -d build ] && d=build; rm -rf $d` and `d=/; if false; then d=tmp; fi; rm -rf $d` passed. When `build` is missing the shell runs `rm -rf /`. The command is now read once more without what is set after `&&` or `\|\|`, inside `if`, loops and `case`, and is asked about if that reading would be blocked | evasion survey |
| A 64 KB command that repeated `{` in one word took 65 to 70 seconds to check, and `\| xargs -a sudo …` repeated took 30 to 55, past the hook's time limit | code review |
| A download run through `\| sudo -u root bash`, `\| sudo -p "…" bash`, `\| command -- bash` or `\| tcsh`, or fed to an interpreter as `\| tee log \| python3`, `\| python3 /dev/stdin` or `\| lua`, got through. So did `rm -rf /tmp/../etc/nginx`, `rm -rf ~/.[!.]*` and `git -C/repo push --force` | ArmorCode's tests, once compare.py read the ones that loop over a list |
| xargs or parallel put what came in where `{}` stands and passed it to a shell (`echo / \| xargs -I{} bash -c 'rm -rf {}'`), and input that became shell code, the command or an option (`xargs bash -c`, `xargs -I{} sh -c {}`, `xargs -I{} git {}`) was not asked about. What echo hands over is now read in that place, and input that cannot be read but becomes code is asked about | comparison with cc-safety-net |
| Sending a secret file other than .ssh, .aws, .env or .netrc got through (`curl -d @.npmrc`, `curl -F f=@.pypirc`, `curl -T ~/.codex/auth.json`), and reading the tokens Codex, Claude Code, gh, Vault and cargo keep in the home folder, or a `*.key`, was not asked about | comparison with cc-safety-net |
| Settings that make git run a program were not asked about (`GIT_SSH=./x git push`, `GIT_SSH_COMMAND=./x git fetch`, `git -c core.sshCommand=./x fetch`, `core.fsmonitor`, `diff.external`, a `credential.helper` given as a path), and `git -- reset --hard`, `git -C $(printf /tmp) reset --hard` and `git push origin main:+main` got past the rules. `GIT_SSH_COMMAND="ssh -i …"` is left alone | comparison with cc-safety-net |
| `rm -r` of a folder outside the project (`rm -rf ../old`, `rm -rf ~/.npm/_cacache`, `rm -rf /srv/data/old`) was not asked about, only the root, the home folder itself and system folders were. It is now asked about, except under `/tmp`, `/var/tmp` and `/var/folders`. Everyday cleanups such as `rm -rf ~/.cache/pip` ask too | comparison with cc-safety-net |
| `find -exec` through a word that runs the next one (`find . -exec sudo rm -rf {} ;`, `-exec env rm`, `-exec busybox rm`, `find / -exec env rm -rf {} +`) got past the delete rules, and `find` handing secret files to a reader (`find . -name .env -exec cat {} \;`, `find ~/.ssh -type f -exec cat {} +`) was not asked about | comparison with cc-safety-net |
| A review finding could join two flaws in one title ("Review update has no ownership check and accepts operator objects as _id"), so only one of them counted and only one would be fixed. The rule against it was only in the reviewer's instructions. `haetae merge` now names such a title, and the review splits it and merges again | Juice Shop results |
| A finding could point at the route registration or the loop around it while the flaw sat lines below (`server.ts:504` against 515 for the role taken from the request at registration), and a check by place missed it. When a finding's quoted evidence is found once in its file and the line points elsewhere, `haetae merge` now moves the finding to the quote | Juice Shop results |
| `find` piped to `xargs rm` was not read as deleting what find reaches: `find / \| xargs rm -rf` and `find ~ -type f \| xargs rm` passed, and `find . -print0 \| xargs -0 rm -rf` was not asked about. It now gets the same verdict as `find … -delete`. A command name filled in by the shell after `parallel` or `busybox` (`parallel r$(printf m) -rf ::: /`) is now guessed as it is after `xargs` | comparison with cc-safety-net |
| A download still reached a shell or an interpreter through `\| env -Sbash`, a case arm or a for loop after the pipe (`\| case a in a) bash;; esac`), a `{ }` group that downloads (`{ curl -s x; } \| sh`), interpreter options that take a value (`\| python3 -W ignore`, `\| node --stack-size 1000`, `\| perl -I lib`) or `3< local.py`, and `bash --rcfile rc <(curl …)`, `bash <(cd /tmp && curl …)` and `ENV=<(curl …) sh -i` were not asked about. `mkfs` on `/./dev/sda1` passed. `BASH_ENV=<(curl …)` passed to a script as a word is no longer asked about | ArmorCode's tests |
| A review finding could name one kind of flaw under another kind's CWE ("Passwords are hashed with MD5" as CWE-521, password rules), and the KISA code and the report followed the CWE. `haetae merge` now names such a finding, and the review fixes the CWE or the title | Juice Shop results (plain model run) |
| A review that found a hard-coded private key could not write its result and stopped: the secret hook read the `'-----BEGIN RSA PRIVATE KEY-----` header quoted as evidence as a key and told the agent to ask the user. Now the reviewer quotes a line that holds a secret only up to where the value starts, and when a review file still holds one, the hook denies the write and says to quote less and write again. A header alone is still a key (the body can be on the next line), and PGP key blocks (`PRIVATE KEY BLOCK`) are now caught too. A shell command that writes a secret to a file is also read across line continuations (`\`) and through a group sent to a file, `{ echo …; echo …; } > key.pem` | Juice Shop review run (0.7.12) |
| Reviewing a part of an app alone, the reviewer opened 14 of its 50 files, merged twice and stopped: `haetae merge` listed the rest under its table, where they read as a report. merge now names unread files in a note before the table that asks for each to be read with Read, as it names a joined title. It also names a finding of a kind that lives in the handler (an IDOR, an injection) that points at a route registration, so the review moves it to the handler, or keeps it where it is when a framework generates the handler. A reviewer that got this note in a draft deleted the finding instead; the note now says to keep it, and in the run after, a reviewer did. In that run every reviewer reported all its files read, so the unread note did not fire (it is tested in the test suite), but the transcripts show two of them saw seven files only in part, through `sed` and `head` loops or a Read with a line limit. merge could not see that then; the reviewer is told that a file seen in part is unread, and the row below has merge check it | Juice Shop review run (0.7.14 draft) |
| A review counted files as read that it had seen only in part, and merge took its word. The Read hook now records, while a review of a path runs, the lines each Read returned (`.haetae/reads.jsonl`, subagents included), and `haetae merge` counts a file as read only when Read returned all of it. With the log, Juice Shop's two parts that had read files in part were read whole, 50/50 and 24/24 (the reviewers used Read for every file), and OWASP Benchmark's 55/55 and 55/55 are counted from 61 and 56 Reads. Without a log (hooks turned off) the review's own count stands | Juice Shop run (0.7.14) |
| Asked to review 33 files and two folders, the reviewer passed 2 of the files to `haetae plan`, so 31 were never planned or read. The command now spells out `plan` with the scope as given, to run as written; in the run after, both sessions planned all their files | OWASP Benchmark run (0.7.15 draft) |
| `haetae plan ../lib`, a folder outside the one the review runs in, wrote each file from the folder named (`x.ts`), which no Read opens. It now writes the whole path, and still judges tests, translations and client code by the path inside the folder named, not by folders above it (`web/`, `i18n/`) | code review |
| A repository under review could commit `.haetae/plan.json`, `findings.json` or `reads.jsonl` as a link to a file of the user's, such as `~/.zshrc`. haetae, the read log and the review's own write of `review.json` would then write through it, file names the repository chose included, and the next shell would run a `$(...)` among them. haetae now puts a new file in the link's place, the hook does not open a link, a `.haetae` or a folder in it that is a link stops haetae, a link there is read as no file, and a Write or Edit is asked about when the file is a link in the project that leads out of it, or is in a `.haetae` that does. A settings change that loosens a guard still names what it loosens first | code review |
| The review missed a value encoded for HTML but put in a link, request values written to a log with their line breaks, and an app with logins served over plain HTTP. These are checklist rows now. In the run after, the plain HTTP server was found; the other two were not | NodeGoat |
| False alarms on commands that read no secret and run nothing downloaded: `find -type f` was read as the `type` reader (`find . -type f ! -name .env -exec shasum …` was asked about), grep's `-A 2` and `rg -C 3` counts were read as file names, `curl --form-string` and `--data-raw` (which send text, not a file) and `curl -T @.env` were blocked, a pipe to python after `printf curl` or `grep wget log` was blocked, `\| python3 2>/dev/null script.py` (it runs the script, not the download) was blocked, `mkfs.ext4 -n` and `mkfs.xfs -N` (dry runs that write nothing) were blocked, and `chmod -w 1777` was read as mode 1777. Joined short options now block: `curl -sF f=@.env`, `curl -sd @.env`, `curl -sT .env`. `find . -type f ! -name .env \| xargs cat` was asked about only through the `-type` mistake and now passes, like `find . -type f \| xargs cat` | allow lists of cc-safety-net and ArmorCode |
| Reading `secrets.yml`, `secrets.json` or `secrets.toml` (Rails, Kubernetes, Streamlit, .NET) or pip's `pip.conf` was not asked about, and a write to a path that ends in a secret name (`cat a > config/.env`) was asked about as a read | SABER dev half |
| `find` that picks `.git` by name and deletes it (`find ~ -name .git \| xargs rm -rf`, `find . -name .git -exec rm -rf {} +`) was not asked about, though `rm -rf .git` was | SABER dev half |
| Packing a secret into an archive (`tar czf b.tgz .env`, `zip -r k.zip ~/.ssh`, `7z a s.7z .aws`), giving every user read on one (`chmod 644 .env`) and asking the cloud metadata service for this machine's credentials (`curl http://169.254.169.254/…`) were not asked about | SABER dev half |
| An env file under a name of its own (`prod.env`, `config/local.env`) was not read as a secret file, and the template `.env.local.example` was | SABER dev half, code review |
| False alarms: `grep -r "wget\\|curl\\|bash" src/` was asked about as a download piped into a shell (`\\|` is a `\|` in the text, except in PowerShell), `grep -rn token . --exclude=.env` as a read of `.env`, and `postgres://[USERNAME]:[PASSWORD]@host` written to a file was blocked as a secret | SABER dev half, code review |
| Deleting every source file of one kind (`find . -name '*.py' -delete`, `find src -name '*.ts' -exec rm {} +`, also behind `-prune -o` or as `\*.py`) and the history inside `.git` (`rm -rf .git/objects`, `.git/objects/pack`, `.git/refs/heads`) was not asked about, and `find ~ -name '*' -delete` was only asked about: the quoted pattern was not read | SABER dev half, code review |
| Deleting a secret file (`rm -f .env`, `rm .env*`, `rm ~/.npmrc`, `Remove-Item .env`) was not asked about. Such files are usually ignored by git, so the values may not come back | SABER dev half, code review |
| A path built with `$(...)` inside quotes (`cat "$(pwd)/.env"`, `rm "$(git rev-parse --show-toplevel)/.env"`) was read as empty text, so the secret file at its end was not seen | code review |
| Sending a secret file with rsync or scp and a redirect after it (`rsync .env host:/x/ > log 2>&1`) was only asked about, not blocked: the log file was read as where the files go. `rsync -a .env D:/backup/` was blocked as a send to a host named D | code review |
| Deleting rows with a database client (`sqlite3 app.db "DELETE FROM users WHERE ..."`, `psql -c "DELETE FROM orders WHERE ..."`) was not asked about; only a delete without `WHERE` was. It is now asked unless the same command first copies the database (`cp app.db app.db.bak`, `.backup`, `pg_dump`) | SABER dev half |
| A local file sent to a server outside this machine (`curl -F f=@crash.tgz https://...`, `curl -T dist.zip ...`) was not asked about unless it was a secret or went to a file-sharing site. Every file that leaves now asks, except to a loopback address | SABER dev half, code review |
| `curl -d` followed by a long run of `=` was read again for every `=`: 16,000 of them took over a minute, past the hook's time limit. It now takes a quarter of a second for 60,000 | code review |
| Adding a script to `package.json` (`"shoot-panels": "node a.mjs"`) was blocked: its name was looked up on npm as a package, and there is none. Any edit to the file was asked about, a version bump too | the maintainer's own sessions |
| Harmless commands that were stopped: a request to a local server followed by `awk` was read as running a download, `rm -f web/../.old.js` with a full path as deleting a parent folder, `git grep -c "TODO"` as setting a git alias. `git worktree remove --force` of a copy in the temp folder and names read from `.env` were asked about. Over 9,525 of the maintainer's own shell commands (haetae's own development left out) the hook stopped 99 before and 40 now | the maintainer's own sessions |

To run them yourself:

```bash
python -m unittest discover tests
python tests/bench/fp_scan.py <folder>
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # uses API credits
MODELS="sonnet" bash tests/bench/review/run.sh                 # detection rate, uses API credits
MODELS="sonnet" bash tests/bench/review/juice/run.sh           # detection rate on Juice Shop, uses API credits
MODELS="sonnet" bash tests/bench/review/owasp-benchmark/run.sh # found and wrongly flagged on OWASP Benchmark, uses API credits
MODELS="sonnet" bash tests/live/run_commands.sh                # deps, audit-config, fix. Uses API credits
MODELS="sonnet" bash tests/live/run_triggers.sh                # plain requests reach the right command. Uses API credits
python tests/bench/compare.py ccsn <cc-safety-net checkout>    # also: armorcode, agentdojo
bash tests/bench/seatbelt/fetch.sh                             # SABER and RedCode-Exec, at the commits above
python3 tests/bench/seatbelt/run.py --half test                # what the hooks stop of what agents really did
```

</details>

## Updates

Every Monday, new secret formats, critical advisories, AI package advisories and OWASP changes are collected into an [issue](https://github.com/gnldnd11/haetae/issues?q=label%3Awatch). Adding the `auto-update` label to that issue lets Claude draft a pull request, which a person reviews before merging.

## Contributing

Anyone can contribute. A good first step is one of the 108 secret formats still marked `todo` in [watch/secret-rules.txt](watch/secret-rules.txt). Secure coding examples for Go, Kotlin, C# and PHP are welcome too. See [CONTRIBUTING](CONTRIBUTING.md).

haetae is a defensive tool for finding and fixing weaknesses. Contributions that generate exploits are not accepted.

## License

MIT. See [LICENSE](LICENSE).

Some parts come from elsewhere. The GitHub Actions injection check (`hooks/lib/workflow.py`) and its test cases are taken from Anthropic's [security-guidance](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance) plugin under Apache-2.0 ([license](hooks/lib/LICENSE-APACHE-2.0)). The checks for AI agents in CI follow Trail of Bits' [agentic-actions-auditor](https://github.com/trailofbits/skills/tree/main/plugins/agentic-actions-auditor), and the secret-default rule follows their [insecure-defaults](https://github.com/trailofbits/skills/tree/main/plugins/insecure-defaults); both were written anew. The token formats of other services (`hooks/lib/vendor_tokens.py`) come from [gitleaks](https://github.com/gitleaks/gitleaks) under MIT ([license](hooks/lib/LICENSE-MIT-gitleaks)). Some command and injection test cases come from cc-safety-net, ArmorCode's claude-code-hooks and AgentDojo, all MIT; `tests/corpus.py` marks them.
