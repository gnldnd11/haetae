---
description: "Re-run the curl scenarios after a fix and mark each finding vulnerable or fixed. Sends requests only to the server the user runs locally. Use when the user says a finding is fixed and wants to confirm the hole is closed, or asks which findings are still open against the running app."
when_to_use: "Example requests: 'I fixed F-01, check it', 'is it still vulnerable?', 'verify the fixes', '고쳤는데 막혔는지 확인해 줘', '아직 뚫리는지 다시 확인해 줘'. Needs the scenarios from /haetae:repro and a running local server. Pass --lang ko when the user writes in Korean."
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
