---
description: Generate curl scenarios the user can run themselves for each finding (.haetae/repro/F-xx.sh and .md). Local targets only by default.
argument-hint: "[--lang ko|en]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" repro *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" repro)
---

Run:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" repro $ARGUMENTS
```

Show the printed table in a code block. Then explain in a few lines:

- Each `F-xx.md` has the curl command, what each HTTP status means, and the fix.
- Copy `.haetae/repro/env.example` to `.haetae/repro/env` and fill in the base URL and test tokens there. Do not paste tokens into the chat.
- Scenarios run only against localhost unless `HAETAE_ALLOW_REMOTE=1`, and write requests (POST, PUT, PATCH, DELETE) run only with `HAETAE_ALLOW_WRITE=1`. Use test data.
- `bash .haetae/repro/run.sh` runs all of them; `/haetae:verify` does the same and updates the findings.

If it says no finding has repro data, suggest `/haetae:review`: pattern scan results do not include HTTP requests.
Do not run the scenarios yourself here. Reply in the user's language.
