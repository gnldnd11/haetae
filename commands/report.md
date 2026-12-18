---
description: Write the findings up as a document (.haetae/report/report.md and report.html) with KISA, OWASP and CWE references, fixes and reproduction commands.
argument-hint: "[--lang ko|en]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" report *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" report)
---

If `.haetae/findings.json` does not exist, say so and suggest `/haetae:scan` or `/haetae:review` first. Stop there.

Otherwise run:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" report $ARGUMENTS
```

Tell the user the two file paths it printed and that the HTML opens in any browser and prints to PDF.
Do not paste the report into the chat. Reply in the user's language.
