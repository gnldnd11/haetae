# Contributing / 기여

PRs are welcome any time. PR 은 언제든 환영합니다.

## Good first contributions / 처음 기여하기 좋은 것

| What | Where |
|---|---|
| Secret formats not covered yet (`todo` lines) | [watch/secret-rules.txt](watch/secret-rules.txt) → `hooks/lib/vendor_tokens.py` (a token with its own prefix) or `hooks/lib/patterns.py` |
| Scan rules for more languages and frameworks (a rule, its `hint` words, and cases that must and must not match) | `scripts/rules.py` + `tests/rule_corpus.py` |
| Items from the weekly `watch` issue | Issues labeled `watch` |
| Secure coding examples for more languages (Go, Kotlin, C#, PHP, eGovFrame) | `skills/secure-coding/references/` |
| False positives or misses | Issue template "False positive or false negative" |
| Mapping corrections | `skills/standards-map/mapping.md` |

## Rules / 규칙

- Every pattern change comes with tests: cases that must match and cases that must not. 패턴을 바꾸면 잡을 것·안 잡을 것 시험을 함께 넣습니다.
- Never commit a real secret. Build fake values at runtime (`"AKIA" + "..."`) or add `secret-scan:allow`. 진짜 비밀값은 넣지 않습니다.
- Do not weaken an existing rule without an issue explaining why. 기존 규칙을 느슨하게 하려면 이슈로 먼저 이유를 적습니다.
- Defensive content only: no exploit code. 공격 코드는 받지 않습니다.
- Cite the source for standards IDs. 기준 번호는 출처를 적습니다.

## How updates flow / 업데이트 흐름

```
every Monday  security-watch workflow → one "watch" issue (new secret formats, critical advisories, AI package advisories, OWASP changes)
      ↓
maintainer    triage; add label "auto-update" to let Claude draft a PR (optional)
      ↓
PR            ci runs tests on Linux, macOS, Windows → human review → merge → new version
```

## Run tests / 시험

```bash
python -m unittest discover tests
python tests/bench/fp_scan.py <folder>   # false-positive scan on any codebase
bash tests/live/run_live.sh              # real Claude Code session (uses API credits)
```
