---
description: "Deep security review by the security-reviewer agent. Traces request values through the code, confirms or drops scan hits, and saves the findings with CWE, OWASP and KISA IDs and curl reproduction data. Use when the user asks for a security review of a change, branch, pull request or the whole repository, or asks whether code that touches auth, permissions, files, payments, personal data or outbound calls is safe. Not for a quick pattern pass; use /haetae:scan."
when_to_use: "Example requests: 'security review my changes', 'is this endpoint safe?', 'check for IDOR or missing authorization', '보안 리뷰해 줘', '이 API 권한 검사 빠진 데 없는지 봐 줘', '이 PR 보안 관점에서 봐 줘', 'KISA 기준으로 점검해 줘'. Pass the path, branch or PR number the user names as the argument."
argument-hint: "[path | branch | PR number] (default: uncommitted changes, else whole repo)"
context: fork
agent: haetae:security-reviewer
background: false
allowed-tools: Read, Grep, Glob, Edit(./.haetae/**), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" *), Bash(git diff *), Bash(git log *), Bash(git status *), Bash(git show *)
---

This review was started by `/haetae:review`.

Scope: `$ARGUMENTS` (empty means uncommitted changes; if there are none, or this is not a git repository, the whole repository).

1. If the scope is a path or the whole repository and `.haetae/findings.json` does not exist, run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" scan` (a few seconds).
   Otherwise, if `.haetae/findings.json` exists, run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" show --source scan`.
   Either way the hits are pattern leads: trace each one in your scope and keep it only if it is real.
2. Review the scope as your instructions describe.
3. Write the result to `.haetae/review.json` with the Write tool, in the shape described under "Output for /haetae:review". Use file paths relative to the current directory.
4. Run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" merge .haetae/review.json`.
   If it prints validation errors, fix only the fields it names and run merge again.
   If it prints files that were not read, read them now, add what they show to `.haetae/review.json`, update `coverage`, and merge again.
   Do this at most twice; whatever is still unread stays listed.
5. Your final answer, in the user's language:
   - the table merge printed, inside a code block, exactly as printed;
   - two or three lines: the most serious confirmed problem and why;
   - next steps: `/haetae:report` for a document, `/haetae:repro` for curl scenarios, `/haetae:verify` after fixing.

Do not edit any file outside `.haetae/`.
