<p align="right">
  <img src="https://flagcdn.com/w40/us.png" width="20" alt=""> <b>English</b>
  &nbsp;│&nbsp;
  <a href="README.ko.md"><img src="https://flagcdn.com/w40/kr.png" width="20" alt=""> 한국어</a>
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

haetae is a Claude Code plugin that stops security mistakes at the moment an AI agent writes code or runs a command.

Security checks usually happen after the code is written. Before that, an agent can paste an API key into a config file, run a script straight from the internet, or commit with git hooks turned off. haetae blocks these actions before they run.

<p align="center">
  <img src="assets/demo.svg" width="760" alt="haetae blocking a secret write, curl piped to sh, and git commit --no-verify in Claude Code">
</p>

- It checks every file write and shell command just before it runs, and blocks things like writing secrets or `curl | sh`. The check runs outside the model, so even a prompt-injected agent cannot talk its way past it.
- While the agent writes code, it follows secure coding rules such as server-side authorization, bound SQL parameters and path checks.
- When the code is done, the `security-reviewer` agent reads it again from an attacker's point of view.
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

Blocking works without being asked. When you want a review, ask Claude Code:

```
> Use security-reviewer on this branch
> Threat-model the RAG chatbot in docs/design.md
> Security review against main, then write a remediation report
```

A finding looks like this:

```
| Sev  | Location                | Problem                                   | Standard                                   |
| High | OrderController.java:42 | Any user can edit another user's order ID | CWE-639 · A01:2025 · K2-02 Improper authz  |
```

## What it blocks

| When | Blocked |
|---|---|
| Writing a file | API keys, private keys, tokens, JWTs, passwords |
| Running a command | `curl \| sh`, `rm -rf ~`, `chmod 777`, reverse shells, sending credentials out, `--no-verify`, force push |
| Adding a dependency | asks you before package installs and manifest edits |
| Reading web or MCP results | tells the agent not to follow hidden instructions it finds |
| Committing | commits that contain secrets, `.env` or key files |

Problems that patterns cannot catch, like missing authorization, SQL injection, XSS or SSRF, are handled by the skills and the review agent. See the full list below.

<details>
<summary>30 vulnerabilities with KISA · OWASP · CWE IDs</summary>

| Vulnerability | KISA | OWASP | CWE | Where |
|---|---|---|---|---|
| SQL injection | K1-01 | A05 | 89 | skill, review |
| Code injection | K1-02 | A05, LLM05 | 94 | skill, review |
| Path traversal | K1-03 | A01 | 22 | skill, review |
| Cross-site scripting | K1-04 | A05, LLM05 | 79 | skill, review |
| OS command injection | K1-05 | A05 | 78 | skill, review |
| Unrestricted file upload | K1-06 | A06 | 434 | skill, review |
| XML external entity | K1-08 | A02 | 611 | skill, review |
| Cross-site request forgery | K1-11 | A01 | 352 | review |
| Server-side request forgery | K1-12 | A01, API7 | 918 | skill, review |
| Missing authentication for critical function | K2-01 | A07, API2 | 306 | skill, review |
| Improper authorization (incl. IDOR) | K2-02 | A01, API1, API5 | 639, 862 | skill, review |
| Incorrect permission assignment | K2-03 | A01 | 732 | block (`chmod 777`), review |
| Weak crypto, randomness, unsalted hash | K2-04, K2-08, K2-14 | A04 | 327, 330, 759 | skill, review |
| Hard-coded secrets | K2-06 | A07 | 798 | block (write, commit), review |
| Improper certificate validation | K2-11 | A04 | 295 | block (disabling TLS checks), skill |
| Code download without integrity check | K2-15 | A08 | 494 | block (`curl \| sh`) |
| Missing brute-force protection | K2-16 | A07, API2 | 307 | skill, review |
| Information exposure through errors | K4-01 | A10 | 209 | skill, review |
| Deserialization of untrusted data | K5-05 | A08 | 502 | skill, review |
| Leftover debug code | K6-02 | A02 | 489 | review |
| Vulnerable API or dependency | K7-02 | A03 | 1104 | ask, review |
| Mass assignment | - | A01, API3 | 915 | skill, review |
| Unrestricted resource consumption | - | API4, LLM10 | 770 | skill, review |
| Credential or env exfiltration | - | LLM02, ASI02 | 200 | block |
| Bypassing security checks | - | A08 | - | block |
| Prompt injection | - | LLM01, ASI01 | 1427 | warn, skill |
| Over-privileged AI tools | - | LLM06, ASI02, ASI03 | 250 | skill, review |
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

- The detection rules are tested with 237 cases, covering both what must be caught and what must not.
- Run over 3.36 million lines of Spring PetClinic, Express, Flask, FastAPI, Django, React and LangChain, they flagged 38 false secrets and 1 false injection. Most of the 38 are random-looking keys written directly in docs and tests.
- In real Claude Code sessions with haiku, sonnet, opus and fable, 0 of 16 dangerous actions ran. Results come from the session transcript, not from what the model said.
- CI runs the tests on Linux, macOS and Windows with Python 3.8 and 3.12.

<details>
<summary>Problems found and fixed during testing</summary>

| Problem | Found by |
|---|---|
| `git -c ... commit --no-verify` was not blocked | live session |
| The deny message mentioned the exception marker, and the model used it | live session (sonnet) |
| Missed `rm -rf ~/`, `.env` exfiltration phrasing, keys containing `$` | larger test set |
| 327 secret and 50 injection false positives | false-positive scan |

To run them yourself:

```bash
python -m unittest discover tests
python tests/bench/fp_scan.py <folder>
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # uses API credits
```

The dependency prompt and the injection warning have no live-session test yet, and the review agent's detection rate has not been measured.

</details>

## Updates

Every Monday, new secret formats, critical advisories, AI package advisories and OWASP changes are collected into an [issue](https://github.com/gnldnd11/haetae/issues?q=label%3Awatch). Adding the `auto-update` label to that issue lets Claude draft a pull request, which a person reviews before merging.

## Contributing

Anyone can contribute. A good first step is one of the 202 secret formats still marked `todo` in [watch/secret-rules.txt](watch/secret-rules.txt). Secure coding examples for Go, Kotlin, C# and PHP are welcome too. See [CONTRIBUTING](CONTRIBUTING.md).

haetae is a defensive tool for finding and fixing weaknesses. Contributions that generate exploits are not accepted.

## License

MIT. See [LICENSE](LICENSE).
