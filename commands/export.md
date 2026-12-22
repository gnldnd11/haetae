---
description: "Export the findings as a spreadsheet: .haetae/findings.csv, or .haetae/findings.xlsx with --format xlsx. One row per finding, most urgent first: ID, source, priority, severity, title, file, line, CWE, OWASP, KISA, impact, fix, how to verify and status. Use when the user wants the results as CSV or Excel, a sheet to track fixes or share with a team, or rows to import into an issue tracker. Not for a document to read or print; use /haetae:report."
when_to_use: "Example requests: 'export the findings to Excel', 'give me a CSV of the issues', 'make a spreadsheet to track the fixes', '결과를 엑셀로 뽑아 줘', '취약점 목록 CSV 로 줘', '조치 현황 표로 관리하고 싶어'. Only after findings exist in .haetae/findings.json. Pass --format xlsx when the user asks for Excel or xlsx, and --lang ko when the user writes in Korean."
argument-hint: "[--format csv|xlsx] [--lang ko|en]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" export *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" export)
---

If `.haetae/findings.json` does not exist, say so and suggest `/haetae:scan` or `/haetae:review` first. Stop there.

Otherwise run:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" export $ARGUMENTS
```

Tell the user the file path it printed and the line of open counts by priority under it. If it printed one line saying why it wrote
nothing (a `--out` that is not .csv or .xlsx, or a file already there that haetae did not write), tell the user that instead.

Do not paste the rows into the chat. Reply in the user's language.
