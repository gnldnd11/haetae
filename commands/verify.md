---
description: Re-run the curl scenarios after a fix and mark each finding vulnerable or fixed.
argument-hint: "[--lang ko|en]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" verify *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" verify), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" show *)
---

If `.haetae/repro/run.sh` does not exist, suggest `/haetae:repro` first and stop.

Run:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" verify $ARGUMENTS
```

Show the printed table in a code block, exactly as printed. Then one line per finding that is not fixed:

- vulnerable: the fix is not in effect yet (check that the server was restarted).
- skipped: read the reason printed above the table (missing token, write request, non-local target).
- no connection: the server is not running at the base URL.
- unexpected: the status matched neither list; look at the endpoint by hand.

Do not change `.haetae/repro/env` or set `HAETAE_ALLOW_REMOTE` / `HAETAE_ALLOW_WRITE` yourself. Those are the user's decisions. Reply in the user's language.
