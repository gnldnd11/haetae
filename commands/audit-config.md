---
description: "Audit Claude Code and MCP settings (.claude/settings*.json, .mcp.json, optionally ~/.claude/settings.json) and GitHub Actions workflows: AI agents (Claude Code, Codex, Gemini CLI) with too much room, actions not pinned to a commit, write permissions for the whole workflow, and checkout tokens left on disk or uploaded. Also checks sandbox settings that let commands out, plugin marketplaces that are not pinned, plugins a repository turns on, and, when the folder is a plugin or a marketplace, its hooks, the scripts they run and the hosts those scripts reach, and its plugin sources, so a plugin can be checked before it is installed. Use when the user asks whether their Claude Code permissions, hooks, MCP servers or CI agent workflows are safe, or before sharing or committing those settings. Not for application code; use /haetae:scan."
when_to_use: "Example requests: 'are my Claude Code permissions too broad?', 'audit my MCP config', 'is my claude-code-action workflow safe?', 'are my GitHub Actions pinned?', 'is this plugin safe to install?', 'check my sandbox settings', '클로드 코드 설정 권한 점검해 줘', 'MCP 서버 설정 안전한지 봐 줘', 'CI 에서 도는 AI 에이전트 설정 괜찮은지 봐 줘', '깃허브 액션 버전 고정됐는지 봐 줘', '이 플러그인 설치해도 안전한지 봐 줘', '샌드박스 설정 점검해 줘'. Pass --user when the user asks about their global settings too, and --lang ko when the user writes in Korean."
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
