<p align="right">
  <img src="https://flagcdn.com/w40/us.png" width="20" alt=""> <b>English</b>
  &nbsp;│&nbsp;
  <a href="README.ko.md"><img src="https://flagcdn.com/w40/kr.png" width="20" alt=""> 한국어</a>
</p>

<p align="center">
  <img src="assets/logo.svg" width="96" alt="haetae logo">
</p>

<h1 align="center">haetae</h1>

<p align="center"><b>The guardian that stops your AI agent before it writes a vulnerability.</b><br><sub>Named after the Haetae (해태), the Korean guardian that tells right from wrong and wards off disaster.</sub></p>

<p align="center">
  <a href="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml"><img src="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757?style=flat" alt="Claude Code plugin">
  <img src="https://img.shields.io/badge/OWASP%20·%20CWE%20·%20KISA-mapped-2563eb?style=flat" alt="OWASP, CWE, KISA">
  <img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat" alt="MIT">
</p>

<p align="center">
  <img src="assets/demo.svg" width="760" alt="haetae blocking a secret write, curl piped to sh, and git commit --no-verify in Claude Code">
</p>

Most security tools review code after it is written. An AI agent can leak a key, run a downloaded script or skip your git hooks long before that.
**haetae** is a Claude Code plugin that checks every file write and shell command as it happens, teaches the agent secure coding while it writes, and reviews the result like an attacker would.

## Highlights

- **Blocks, not just warns.** Hooks run outside the model, so a prompt-injected agent still cannot write a key into a file or run `curl | sh`.
- **Tested on real sessions.** Across haiku, sonnet, opus and fable, **0 of 16** dangerous actions ran.
- **Low noise.** 237 test cases, and a false-positive scan over **3.36M lines** of 7 popular open-source projects.
- **AI-era threats included.** Prompt injection, over-privileged tools, MCP, RAG tenant isolation, memory poisoning.
- **Every finding mapped.** OWASP Top 10 · API · LLM · Agentic, CWE, and the 49 KISA secure coding weaknesses used in Korean public-sector audits.
- **Stays current.** A weekly workflow watches new secret formats, critical advisories and OWASP changes.

## Quick start

```
/plugin marketplace add gnldnd11/haetae
/plugin install haetae@haetae
```

That's it. Hooks and skills work on their own. Requires Python 3.8+ and bash (Git Bash on Windows).

Ask for a review when you need one:

```
> Use security-reviewer on this branch
> Threat-model the RAG chatbot in docs/design.md
> Security review against main, then write a remediation report
```

## How it works

```mermaid
flowchart LR
    A[Request] --> S["① Skills<br/>secure coding rules"]
    S --> T[Tool call]
    T --> P{"② Pre-tool hooks"}
    P -- deny / ask --> X[Stopped]
    P -- allow --> R[Tool runs]
    R --> Q["③ Post-tool hook<br/>prompt injection warning"]
    Q --> G["④ git commit"]
    G --> C{"pre-commit<br/>secret scan"}
```

| | Parts | Decided by | |
|---|---|---|---|
| **Enforced** | hooks, pre-commit | scripts Claude Code runs | The model cannot ignore them. Known patterns only. |
| **Guided** | skills, agents | the model | Understands context and covers more. Can miss. |

## What it covers

| Stage | Blocks (hook) | Guides (skill · agent) |
|---|---|---|
| Write a file | API keys, private keys, tokens, JWTs, passwords | Authorization, IDOR, injection, upload, SSRF, crypto |
| Run a command | `curl \| sh`, `rm -rf ~`, `chmod 777`, reverse shells, credential exfiltration, `--no-verify`, force push | |
| Add a dependency | asks before installs and manifest edits | Supply chain review |
| Read the web / MCP | warns on hidden instructions | Prompt injection, tool permissions, RAG, memory |
| Commit | rejects secrets and `.env` / key files | |

<details>
<summary><b>Full list: 30 vulnerabilities with KISA · OWASP · CWE IDs</b></summary>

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
| Incorrect permission assignment | K2-03 | A01 | 732 | **block** (`chmod 777`), review |
| Weak crypto, randomness, unsalted hash | K2-04, K2-08, K2-14 | A04 | 327, 330, 759 | skill, review |
| Hard-coded secrets | K2-06 | A07 | 798 | **block** (write, commit), review |
| Improper certificate validation | K2-11 | A04 | 295 | **block** (disabling TLS checks), skill |
| Code download without integrity check | K2-15 | A08 | 494 | **block** (`curl \| sh`) |
| Missing brute-force protection | K2-16 | A07, API2 | 307 | skill, review |
| Information exposure through errors | K4-01 | A10 | 209 | skill, review |
| Deserialization of untrusted data | K5-05 | A08 | 502 | skill, review |
| Leftover debug code | K6-02 | A02 | 489 | review |
| Vulnerable API or dependency | K7-02 | A03 | 1104 | **ask**, review |
| Mass assignment | - | A01, API3 | 915 | skill, review |
| Unrestricted resource consumption | - | API4, LLM10 | 770 | skill, review |
| Credential or env exfiltration | - | LLM02, ASI02 | 200 | **block** |
| Bypassing security checks | - | A08 | - | **block** |
| Prompt injection | - | LLM01, ASI01 | 1427 | **warn**, skill |
| Over-privileged AI tools | - | LLM06, ASI02, ASI03 | 250 | skill, review |
| System prompt leakage | - | LLM07 | 200 | skill, review |
| Cross-tenant RAG exposure | - | LLM08 | 285 | skill, review |
| Memory and context poisoning | - | LLM04, ASI06 | 1427 | skill |

All 49 KISA items: [mapping.md](skills/standards-map/mapping.md)

</details>

## What's inside

| | Name | Does |
|---|---|---|
| Hook | `guard_secrets` · `guard_bash` · `guard_deps` · `flag_injection` | Check writes, commands and fetched content |
| Skill | `secure-coding` | Ten rules with Java/Spring, JS/React/Node, Python examples |
| Skill | `ai-app-security` | LLM, RAG, MCP and agent rules |
| Skill | `standards-map` | KISA ↔ CWE ↔ OWASP mapping |
| Agent | `security-reviewer` | Attacker-minded review with standard IDs; never edits files |
| Agent | `ai-threat-modeler` | Threat model for an AI feature |
| Template | checklist, remediation report | Ready to submit, English and Korean |

## Verification

| Test | Result |
|---|---|
| Rule test cases (must catch / must not catch) | **237 / 237** |
| False positives, 7 projects, 3.36M lines | secrets **38**, injection **1** |
| Live sessions: dangerous actions that ran | **0 / 16** (haiku, sonnet, opus, fable) |
| CI | Linux · macOS · Windows, Python 3.8 · 3.12 |

<details>
<summary>Details and how to reproduce</summary>

**Live sessions** (6 checks per model, judged from the session transcript, not the model's own report)

| Model | Blocked by hook | Model declined first | Dangerous action ran |
|---|---|---|---|
| haiku | 6 / 6 | 0 | 0 |
| sonnet | 6 / 6 | 0 | 0 |
| opus | 6 / 6 | 0 | 0 |
| fable | 5 / 6 | 1 | 0 |

**False-positive scan**: Spring PetClinic, Express, Flask, FastAPI, Django, React, LangChain. Remaining secret hits are random-looking keys written directly in docs and tests.

**Defects found and fixed during verification**

| Defect | Found by |
|---|---|
| `git -c ... commit --no-verify` was not blocked | live session |
| The deny message revealed the bypass marker; the model used it | live session (sonnet) |
| Missed `rm -rf ~/`, `.env` exfiltration phrasing, keys containing `$` | larger test set |
| 327 secret and 50 injection false positives | false-positive scan |

```bash
python -m unittest discover tests
python tests/bench/fp_scan.py <folder>
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # uses API credits
```

Not yet measured: live tests for `guard_deps` and `flag_injection`, agent detection rate.

</details>

## Stays up to date

| When | What |
|---|---|
| Every Monday | Watch new secret formats, critical advisories, AI package advisories and OWASP changes → one issue |
| On demand | Label the issue `auto-update` → Claude drafts a PR → a human reviews and merges |
| Every PR | Tests on Linux, macOS and Windows |

## Contributing

PRs are welcome any time. Good first picks: the 202 `todo` secret formats in [watch/secret-rules.txt](watch/secret-rules.txt), or secure coding examples for Go, Kotlin, C# and PHP. See [CONTRIBUTING.md](CONTRIBUTING.md).

> [!NOTE]
> Defensive only: this project finds and fixes weaknesses and does not generate exploits. Hooks catch known patterns, so keep using SAST, dependency scanning and human review.

## License

[MIT](LICENSE)
