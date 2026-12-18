---
description: "Audit Claude Code and MCP settings (.claude/settings*.json, .mcp.json, optionally ~/.claude/settings.json) and AI agents in GitHub Actions workflows (Claude Code, Codex, Gemini CLI) for permissions, hooks, secrets, servers and triggers that give an agent too much room. Use when the user asks whether their Claude Code permissions, hooks, MCP servers or CI agent workflows are safe, or before sharing or committing those settings. Not for application code; use /haetae:scan."
when_to_use: "Example requests: 'are my Claude Code permissions too broad?', 'audit my MCP config', 'is my claude-code-action workflow safe?', '클로드 코드 설정 권한 점검해 줘', 'MCP 서버 설정 안전한지 봐 줘', 'CI 에서 도는 AI 에이전트 설정 괜찮은지 봐 줘'. Pass --user when the user asks about their global settings too, and --lang ko when the user writes in Korean."
argument-hint: "[path] [--user] [--lang ko|en]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" audit *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" audit)
---

Run this and nothing else first:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" audit $ARGUMENTS
```

Then:

1. Show the table exactly as printed, inside a code block.
2. At most three short lines on what to change first. A secret in a committed file must be revoked, not only removed.
3. Mention `--user` if it was not given: it also checks `~/.claude/settings.json`.
4. Say that `/haetae:fix C-01` (or several ids) applies the suggested change, after showing it.

Nothing is sent over the network. Do not edit any settings file in this command. Reply in the user's language.
