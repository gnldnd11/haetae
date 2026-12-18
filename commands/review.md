---
description: Deep security review by the security-reviewer agent. Traces request values through the code, confirms or drops scan hits, and saves the findings with curl reproduction data.
argument-hint: "[path | branch | PR number] (default: uncommitted changes, else whole repo)"
context: fork
agent: haetae:security-reviewer
background: false
allowed-tools: Read, Grep, Glob, Edit(./.haetae/**), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" *), Bash(git diff *), Bash(git log *), Bash(git status *), Bash(git show *)
---

This review was started by `/haetae:review`.

Scope: `$ARGUMENTS` (empty means uncommitted changes; if there are none, or this is not a git repository, the whole repository).

1. If `.haetae/findings.json` exists, run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" show --source scan`. Those are pattern leads: trace each one and keep it only if it is real.
2. Review the scope as your instructions describe.
3. Write the result to `.haetae/review.json` with the Write tool, in the shape described under "Output for /haetae:review". Use file paths relative to the current directory.
4. Run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" merge .haetae/review.json`.
   If it prints validation errors, fix only the fields it names and run merge again.
5. Your final answer, in the user's language:
   - the table merge printed, inside a code block, exactly as printed;
   - two or three lines: the most serious confirmed problem and why;
   - next steps: `/haetae:report` for a document, `/haetae:repro` for curl scenarios, `/haetae:verify` after fixing.

Do not edit any file outside `.haetae/`.
