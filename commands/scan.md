---
description: "Fast pattern scan of the repository (no model reasoning, a few seconds). Prints a findings table and saves .haetae/findings.json. Use when the user wants a quick security check, a first pass before a deeper review, or a re-check after fixing scan findings. Not for deciding whether a hit is real; use /haetae:review."
when_to_use: "Example requests: 'scan this repo for security issues', 'quick security check', 'any hardcoded secrets?', '보안 스캔 돌려 줘', '취약점 있는지 빠르게 봐 줘', '하드코딩된 비밀값 있나 확인해 줘'. Pass --lang ko when the user writes in Korean."
argument-hint: "[path] [--lang ko|en] [--include-tests]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" scan *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" scan)
---

Run this and nothing else first:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" scan $ARGUMENTS
```

Then:

1. Show the table exactly as printed, inside a code block. Do not redraw it.
2. Add at most three short lines: which findings look most urgent and why.
3. Say that scan results are pattern matches, and that `/haetae:review` traces them through the code to confirm or drop them.

Do not open files or start fixing anything unless the user asks. Reply in the user's language.
