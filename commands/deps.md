---
description: Check dependency versions against OSV.dev for known vulnerabilities and malicious packages. Reads lockfiles and manifests (npm, PyPI, Maven, Gradle, Go, Cargo, RubyGems, Composer).
argument-hint: "[path] [--lang ko|en]"
allowed-tools: Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" deps *), Bash(bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" deps)
---

Run this and nothing else first:

```bash
bash "${CLAUDE_PLUGIN_ROOT}/scripts/haetae" deps $ARGUMENTS
```

Then:

1. Show the table exactly as printed, inside a code block.
2. If any row says malicious package, put that first in one line: remove it and rotate secrets on machines that installed it.
3. At most three more lines: which upgrades matter most. "suspected" means the version came from a range in the manifest, not a lockfile.
4. Say that `/haetae:fix D-01` (or several ids) updates the manifest, and that the lockfile is updated by the user's own install command.

Only package names and versions are sent to api.osv.dev. On a closed network the user can set `HAETAE_OFFLINE=1`. Do not install or upgrade anything yourself. Reply in the user's language.
