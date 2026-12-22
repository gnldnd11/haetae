---
description: "Write a work order (.haetae/handoff.md) that another model or a person can follow with no other context to fix the findings: short rules first, then one section per finding, most urgent first, with where it is, the evidence, why it is a flaw, the fix, what not to change, how to verify (with the curl line when there is one) and a checkbox. Secret values are masked. Use when the user wants to hand the fixing to a cheaper model, another tool or vendor (Codex, Gemini, a local model), a teammate, or a ticket. Not for fixing here; use /haetae:fix."
when_to_use: "Example requests: 'write a handoff so another model can fix these', 'make a task file for Codex', 'hand F-01 and F-02 to a cheaper model', '다른 모델이 고치게 작업 지시서 만들어 줘', '수정 작업을 문서로 넘겨 줘', 'F-01 만 넘길 지시서 써 줘'. Only after findings exist in .haetae/findings.json. Pass the ids the user names as arguments, and --lang ko when the user writes in Korean."
argument-hint: "[ids...] [--lang ko|en]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" handoff *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" handoff)
---

If `.haetae/findings.json` does not exist, say so and suggest `/haetae:scan` or `/haetae:review` first. Stop there.

Otherwise run:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" handoff $ARGUMENTS
```

With no ids it takes every open finding that has no recorded fix yet. If it says there is nothing to hand off, say so and stop. If
it names ids that are not open, tell the user they are in the file anyway because they were asked for.

Show the printed table in a code block, exactly as printed. Then in a few lines:

- Give `.haetae/handoff.md` to the other model as its whole prompt, or attach it. It needs nothing else.
- The fixing model records each fix with the `mark` command written in the file, or, where it cannot run it, in the table the file
  asks for at the end. `mark` needs this project's `.haetae/findings.json`, so a model given only the file uses the table. Afterwards `/haetae:repro` and `/haetae:verify` check the findings that have a curl scenario, and `/haetae:scan`, `/haetae:deps` or `/haetae:audit-config` show whether the others are gone.
- Scan hits in the file are leads: the file tells the fixing model to check them before changing anything.
- A finding with a `breaking_fix` has that step under "For the user to decide" at the end of the file, and the file tells the
  fixing model not to make it. Name those findings to the user: the step changes what users see and waits for their decision.

Do not paste the file into the chat and do not fix anything here. Reply in the user's language.
