---
description: Fast pattern scan of the repository (no model reasoning, a few seconds). Prints a findings table and saves .haetae/findings.json.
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
