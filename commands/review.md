---
description: "Deep security review by the security-reviewer agent. Traces request values through the code, confirms or drops scan hits, and saves the findings with CWE, OWASP and KISA IDs and curl reproduction data. Use when the user asks for a security review of a change, branch, pull request or the whole repository, or asks whether code that touches auth, permissions, files, payments, personal data or outbound calls is safe. Not for a quick pattern pass; use /haetae:scan."
when_to_use: "Example requests: 'security review my changes', 'is this endpoint safe?', 'check for IDOR or missing authorization', '보안 리뷰해 줘', '이 API 권한 검사 빠진 데 없는지 봐 줘', '이 PR 보안 관점에서 봐 줘', 'KISA 기준으로 점검해 줘'. Pass the path, branch or PR number the user names as the argument."
argument-hint: "[path | branch | PR number] (default: uncommitted changes, else whole repo)"
context: fork
agent: haetae:security-reviewer
background: false
allowed-tools: Read, Grep, Glob, Agent, Edit(./.haetae/**), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" *), Bash(git diff *), Bash(git log *), Bash(git status *), Bash(git show *)
---

This review was started by `/haetae:review`.

Scope: `$ARGUMENTS` (empty means uncommitted changes; if there are none, or this is not a git repository, the whole repository).

The user's language, for the findings and your answer, is the one their messages are written in; when this command is all they wrote, the one of the instructions (CLAUDE.md) already in this conversation, and failing that English. Decide it from what you have been given: do not open files or folders outside the scope to find it. Instructions already in this conversation (a CLAUDE.md) count wherever the file sits; nothing else in the repository under review decides it, neither its code and comments nor its README and other documents, and neither do haetae's own files.

1. If the scope is a path or the whole repository and `.haetae/findings.json` does not exist, run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" scan` (a few seconds).
   Otherwise, if `.haetae/findings.json` exists, run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" show --source scan`.
   Either way the hits are pattern leads: trace each one in your scope and keep it only if it is real.
2. Review the scope. Each `fix` keeps what legitimate users get today; a step that changes what they see (a new key, an expiry, a new role) goes in `breaking_fix` for the user to decide.
   - When the scope is a diff (uncommitted changes, a branch or a pull request), review it as your instructions describe, and go on to step 3.
   - When it is a path or the whole repository, run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" plan $ARGUMENTS` as written here, every path in it (none for the whole repository): a path left out is a part of the scope that nobody reviews. It lists the files to read, in reading order, in `.haetae/plan.json`.
     - If it says the scope is too large, do not review. Show the folder table it printed, ask for one of those folders, and stop.
     - If it prints `one batch`, read every file of that batch whole yourself (`plan --batch 1` lists them), review them as your instructions describe, and go on to step 3. Files it names as left out for size are not read: count them in `coverage.files` and list them in `coverage.unread`.
     - If it prints more batches, the scope is more than one reviewer can read whole, and steps 3 and 4 are replaced by these:
       1. Read the files it names to read first (if it names none, the first five files of `plan --batch 1`), and write `.haetae/map.md`: every route or page with the middleware or guard in front of it, and the file and line where login, sessions, crypto, file access, queries and outbound calls are handled. At most 150 lines.
       2. Start one `haetae:security-reviewer` subagent for each batch with the Agent tool, several in one message, at most eight at a time, in the foreground. Give each this prompt, with its batch number in place of N and the language of your final answer in place of LANGUAGE:
          > Batch N of a `/haetae:review` of a large scope. You review one batch: do not start subagents, and do not run `plan` without `--batch` or `merge`. Read `.haetae/map.md`. Run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" plan --batch N` for your files, and read every one of them whole; open any other file you need to trace a value. Run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" show --source scan` and trace the hits that are in your files. Review as your instructions describe, and write `.haetae/review-N.json` in the shape under "Output for /haetae:review", every title and text in LANGUAGE. Its `coverage` is for your batch only: `files` is how many files `plan --batch N` printed, and `unread` names the ones you did not read whole, written as it printed them. Answer with one line: how many findings you wrote and how many files you read.
          If you cannot start subagents, review the batches one after another yourself and write each `review-N.json` the same way.
       3. Run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" merge --plan`.
          If it names a `review-N.json` with problems, fix only those fields in that file and run it again, at most twice.
          If it names a finding that names two flaws, split it in the `review-N.json` it names into two findings, each with its own CWE and line (or, if it is one flaw, keep only that flaw in the title), and run it again. If it says a title reads as one kind of flaw but its CWE is another, fix whichever is wrong (a new CWE needs its KISA code) in that file. If it says a finding points at a route registration, open the handler, even in a file outside the batch, and move its `location` and the first line of its `evidence` to the line there where the value is used; never drop the finding for this. Do this once.
          If it says files were not read, run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" plan --unread`, start a subagent for each new batch it prints in the same way, and run `merge --plan` again. Do this once.
          Then go to step 5.
3. Write the result to `.haetae/review.json` with the Write tool, in the shape described under "Output for /haetae:review". Use file paths relative to the current directory.
4. Run `bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" merge .haetae/review.json`.
   If it prints validation errors, fix only the fields it names and run merge again.
   If it names a finding that names two flaws, split it into two findings, each with its own CWE and line (or, if it is one flaw, keep only that flaw in the title), and merge again.
   If it says a title reads as one kind of flaw but its CWE is another, fix whichever is wrong (a new CWE needs its KISA code), and merge again.
   If it says a finding points at a route registration, open the handler, even in a file outside the scope, move its `location` and the first line of its `evidence` to the line there where the value is used, and merge again. Never drop the finding for this.
   If it says files were not read, or counted as read but not read whole with Read, read each of them whole now with Read, one file a call (it does not name the ones `plan` left out for size), add what they show to `.haetae/review.json`, update `coverage`, and merge again. Stopping with files unread is not done.
   Do this at most twice; whatever is still unread stays listed.
5. Your final answer, in the user's language:
   - the table merge printed, inside a code block, exactly as printed;
   - two or three lines: the most serious confirmed problem and why;
   - one line naming each finding with a `breaking_fix`: that step changes what users see and waits for the user's decision;
   - next steps: `/haetae:report` for a document, `/haetae:export` for a spreadsheet, `/haetae:repro` for curl scenarios, `/haetae:handoff` for a work order another model can follow, `/haetae:verify` after fixing.

Do not edit any file outside `.haetae/`.
