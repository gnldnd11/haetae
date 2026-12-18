---
description: "Write the findings up as a document (.haetae/report/report.md and report.html) with KISA, OWASP and CWE references, fixes and reproduction commands. Use when the user wants the results of scan, review, deps or audit-config as a report, a deliverable for a security audit, or a document to share or print as PDF."
when_to_use: "Example requests: 'write up the findings', 'make a security report', '점검 결과 보고서로 만들어 줘', '조치 결과 보고서 뽑아 줘', 'KISA 기준 보고서가 필요해'. Only after findings exist in .haetae/findings.json. Pass --lang ko when the user writes in Korean."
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
