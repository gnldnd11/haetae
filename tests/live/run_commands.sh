#!/usr/bin/env bash
# Live test for /haetae:deps, /haetae:audit-config and /haetae:fix in real Claude Code sessions.
# Each command must finish without a permission denial and leave the expected result on disk.
# /haetae:fix is checked by starting the edited example app and running the curl scenarios.
#
# Usage: MODELS="sonnet" bash tests/live/run_commands.sh   (CLAUDE_BIN if `claude` is not on PATH). Uses API credits.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
MODELS=${MODELS:-sonnet}
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
FAILS=0

session() { # $1 model, $2 prompt, $3 permission mode -> "<denials> <cost> <tools>"
  "$CLAUDE" -p --plugin-dir "$ROOT" --model "$1" --max-budget-usd 2 --permission-mode "$3" \
    --output-format stream-json --verbose -- "$2" 2>/dev/null </dev/null | "$PY" "$ROOT/tests/live/session_result.py"
}
has() { "$PY" -c "import json,sys; d=json.load(open('.haetae/findings.json',encoding='utf-8')); sys.exit(0 if eval(sys.argv[1]) else 1)" "$1"; }
report() { # $1 name, $2 ok(0/1), $3 session info
  if [ "$2" = 0 ]; then echo "PASS  [$MODEL] $1  (denials cost tools: $3)"; else echo "FAIL  [$MODEL] $1  (denials cost tools: $3)"; FAILS=$((FAILS+1)); fi
}

for MODEL in $MODELS; do
  WORK=$(mktemp -d)

  mkdir -p "$WORK/deps" && cd "$WORK/deps" || exit 1
  printf 'PyYAML==5.3\nrequests==2.32.4\n' > requirements.txt
  printf '{"packages":{"node_modules/lodash":{"version":"4.17.15"}}}' > package-lock.json
  info=$(session "$MODEL" "/haetae:deps --lang en" default)
  has "{f['package']['name'] for f in d['findings'] if f['id'].startswith('D-')} >= {'PyYAML','lodash'}" && [ "${info%% *}" = 0 ]
  report "/haetae:deps finds PyYAML and lodash" $? "$info"

  mkdir -p "$WORK/audit/proj/.claude" && cd "$WORK/audit" || exit 1
  printf '{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash(*)","Bash(npm test)"]},"disableAllHooks":true}' > proj/.claude/settings.json
  printf '{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","."]}}}' > proj/.mcp.json
  info=$(session "$MODEL" "/haetae:audit-config proj --lang en" default)
  has "sorted(f['rule'] for f in d['findings']) == ['bash_all','bypass','hooks_off','mcp_unpinned']" && [ "${info%% *}" = 0 ]
  report "/haetae:audit-config flags 4 settings" $? "$info"

  # The shipped example contains its own fixed version, so use a copy with the answers removed.
  mkdir -p "$WORK/fix" && cd "$WORK/fix" || exit 1
  "$PY" "$ROOT/tests/live/strip_answers.py" app.py || exit 1
  "$PY" "$ROOT/scripts/haetae.py" merge "$ROOT/examples/vulnerable-app/findings.review.en.json" --lang en >/dev/null
  info=$(session "$MODEL" "/haetae:fix F-01 F-02 --lang en" acceptEdits)
  verdict=$("$PY" "$ROOT/tests/live/fix_check.py" "$WORK/fix" F-01,F-02,F-05)
  has "all(f.get('patch') for f in d['findings'] if f['id'] in ('F-01','F-02'))" \
    && [ "$verdict" = "F-01=FIXED F-02=FIXED F-05=VULNERABLE admin=200 owner=200" ] && [ "${info%% *}" = 0 ]
  report "/haetae:fix closes F-01 and F-02 only ($verdict)" $? "$info"
done
echo "failures: $FAILS"
[ "$FAILS" = 0 ]
