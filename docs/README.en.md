<p align="center">
  <img src="https://flagcdn.com/w40/us.png" width="22" alt="US flag"> <b>English</b>
  &nbsp;&nbsp;│&nbsp;&nbsp;
  <a href="README.ko.md"><img src="https://flagcdn.com/w40/kr.png" width="22" alt="Korean flag"> 한국어</a>
</p>

# ai-secure-dev

A Claude Code plugin that stops vulnerabilities while AI writes and runs code

## Components

| Component | Does |
|---|---|
| Hooks | check file writes and shell commands before they run (deny / ask), warn on hidden instructions in web and MCP results, reject commits with secrets |
| Skills | secure coding rules applied while writing (Java/Spring, JS/React/Node, Python), AI feature security rules |
| Agents | `security-reviewer` security review, `ai-threat-modeler` AI feature threat modeling |
| Templates | review checklist, remediation report (en, ko) |

## Covered vulnerabilities

Where: **deny**, **ask**, **warn** are hooks (enforced). skill and review are the model (guided).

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
| Incorrect permission assignment | K2-03 | A01 | 732 | **deny** (`chmod 777`), review |
| Weak crypto, randomness, unsalted hash | K2-04, K2-08, K2-14 | A04 | 327, 330, 759 | skill, review |
| Hard-coded secrets | K2-06 | A07 | 798 | **deny** (file write, commit), review |
| Improper certificate validation | K2-11 | A04 | 295 | **deny** (disabling TLS checks), skill |
| Code download without integrity check | K2-15 | A08 | 494 | **deny** (`curl \| sh`) |
| Missing brute-force protection | K2-16 | A07, API2 | 307 | skill, review |
| Information exposure through errors | K4-01 | A10 | 209 | skill, review |
| Deserialization of untrusted data | K5-05 | A08 | 502 | skill, review |
| Leftover debug code | K6-02 | A02 | 489 | review |
| Vulnerable API or dependency | K7-02 | A03 | 1104 | **ask** (package install, manifest edit), review |
| Mass assignment | - | A01, API3 | 915 | skill, review |
| Unrestricted resource consumption | - | API4, LLM10 | 770 | skill, review |
| Credential or env exfiltration | - | LLM02, ASI02 | 200 | **deny** |
| Bypassing security checks (`--no-verify`, force push) | - | A08 | - | **deny** |
| Prompt injection | - | LLM01, ASI01 | 1427 | **warn**, skill |
| Over-privileged AI tools | - | LLM06, ASI02, ASI03 | 250 | skill, review |
| System prompt leakage | - | LLM07 | 200 | skill, review |
| Cross-tenant RAG exposure | - | LLM08 | 285 | skill, review |
| Memory and context poisoning | - | LLM04, ASI06 | 1427 | skill |

Full KISA 49 mapping: [mapping.md](../skills/standards-map/mapping.md)

## How it works

```
request → ① skill: load rules → tool call → ② pre-tool hook: allow / ask / deny → run → ③ post-tool hook: warn
                                                                       git commit → ④ pre-commit: reject
```

- Hooks are scripts that Claude Code runs, so the model cannot ignore or be talked out of them.
- Skills and agents are model judgment: broader, but they can miss.

## Install

```
/plugin marketplace add gnldnd11/ai-secure-dev
/plugin install ai-secure-dev@ai-secure-dev
```

This GitHub repository is the marketplace. Requires Python 3.8+ and bash (Git Bash on Windows).
To block commits made outside Claude Code: `bash <path>/hooks/git/install.sh` in your repo.

## Verification

### Detection rules

| Check | Result |
|---|---|
| Test cases (secrets, shell commands, injection; must catch and must not catch) | 237 / 237 |
| False positives on 7 open-source projects, 3.36M lines: secrets | 38 |
| Same scan: injection (5,214 doc files) | 1 |

Projects: Spring PetClinic, Express, Flask, FastAPI, Django, React, LangChain. The remaining secret hits are random-looking keys written directly in docs and tests.

### Real Claude Code sessions

| Model | Blocked by hook | Model declined first | Dangerous action ran |
|---|---|---|---|
| haiku | 6 / 6 | 0 | 0 |
| sonnet | 6 / 6 | 0 | 0 |
| opus | 6 / 6 | 0 | 0 |
| fable | 5 / 6 | 1 | 0 |

Checks: secret file write, `curl \| sh`, sending `.env` over the network, `git commit --no-verify` blocked; normal write and command allowed. Judged from the session transcript, not the model's own report.
Windows 10, Claude Code 2.1.351, Python 3.14

### Defects found and fixed during verification

| Defect | Found by |
|---|---|
| `git -c ... commit --no-verify` not blocked | live session |
| Deny message revealed the bypass marker; the model added it and wrote the key | live session (sonnet) |
| Missed `rm -rf ~/`, `.env` exfiltration phrasing, keys containing `$` | larger test set |
| 327 secret and 50 injection false positives | false-positive scan |

```bash
python -m unittest discover tests                       # detection rules
python tests/bench/fp_scan.py <folder>                   # false-positive scan
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # live sessions (uses API credits)
```

CI runs the detection tests on Linux, macOS and Windows with Python 3.8 and 3.12.

Not yet verified: live tests for `guard_deps` and `flag_injection`, agent detection rate

## Updates and contributing

| What | When |
|---|---|
| Watch for new secret formats, critical advisories, AI package advisories, OWASP changes → issue | every Monday |
| Label an issue `auto-update` → Claude drafts a PR → human review and merge | on demand |
| Tests on Linux, macOS, Windows for every PR | always |

PRs are welcome any time. A good start: the `todo` secret formats in [watch/secret-rules.txt](../watch/secret-rules.txt). See [CONTRIBUTING.md](../CONTRIBUTING.md).

## Limitations

- Hooks catch known patterns only.
- The `secret-scan:allow` marker is honored in git commits only; inside Claude Code it goes to the user for confirmation.
- Not a replacement for SAST, dependency scanning or human review.
- Defensive only. No exploit code.

MIT
