---
description: "Fix findings from scan, review, deps or audit-config, record what changed, and re-check. Give ids (F-01 S-03 D-02 C-01) or nothing for all open high findings. Use when the user asks to fix, patch or remediate findings that haetae reported. Not for code haetae has not reported on; scan or review it first."
when_to_use: "Example requests: 'fix F-01 and F-02', 'patch the high findings', 'apply the suggested fix for D-01', 'F-01 고쳐 줘', '높음 등급 취약점 다 조치해 줘', '찾은 거 고쳐 줘'. Pass the ids the user names as arguments, and --lang ko when the user writes in Korean."
argument-hint: "[ids...] [--lang ko|en]"
allowed-tools: Read, Grep, Glob, Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" show *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" mark *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" scan *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" audit *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" audit)
---

Load the findings:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" show --json $ARGUMENTS
```

If the list is empty, say there is nothing open and suggest `/haetae:scan`, `/haetae:review`, `/haetae:deps` or `/haetae:audit-config`. Stop.
With no ids, take only open **high** findings, at most five, and list the rest as next candidates.

For each finding, in order:

1. Read the code at `location` and enough around it to fix the cause, not the symptom. Follow the `fix` field and the secure-coding skill.
   - F / S (code): smallest change that closes the hole. Authorization checks on the server, bound parameters, allow-lists for paths and URLs. Keep the behaviour for legitimate users.
   - D (dependency): change the version in the manifest at `location` to the version in `fix`. Do not run the package manager; tell the user which install command updates the lockfile. A malicious package is removed, not upgraded.
   - C (config): edit the setting at `location`. For a secret, replace the value with an environment reference such as `${OPENAI_API_KEY}` and tell the user to revoke the old key.
2. Do not add dependencies, weaken or delete tests, or touch unrelated code. If the fix needs a design decision (who may see what, a new role), stop and ask.
   A finding's `breaking_fix` changes what users see (a new key that ends links already shared, an expiry, a new role): do not apply it without asking the user, and list it in the table as waiting for the user.
3. Record it:

   ```bash
   bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" mark <ID> --patched "<one line: what changed>"
   ```

Do not start the application, send requests to it, or write throwaway check scripts. `/haetae:verify` does that against the server the user runs. The project's own tests may be run.

Run every haetae command exactly in the form shown, one per Bash call. Do not join commands with `&&` or put the path in a variable: the permission rules match the literal form, and anything else interrupts the user with a prompt.

Then re-check:

- C findings: run `audit` again with the same path. They should be gone.
- S findings: run `scan` again on the same scope. They should be gone.
- F findings with a `repro` block: the running server must load the new code. Ask the user to restart it, then run `/haetae:verify`. Do not restart servers yourself.
- D findings: after the user's install, `/haetae:deps` again.

End with a short table: id, file changed, what changed, how it was checked (gone / verify pending / install pending). Reply in the user's language.
