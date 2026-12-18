---
description: Audit Claude Code and MCP settings (.claude/settings*.json, .mcp.json, optionally ~/.claude/settings.json) for permissions, hooks, secrets and MCP servers that give an agent too much room.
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
