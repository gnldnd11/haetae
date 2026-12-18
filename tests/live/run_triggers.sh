#!/usr/bin/env bash
# Live test: do plain requests (no /haetae:...) reach the right command?
# Each request runs in a real Claude Code session. A PreToolUse hook (trigger_stop.py) lets the model
# read files and stops the session at its first real action, so the command it picked is recorded
# but never runs. One model turn or so per request.
#
# Result per request:
#   PASS  the first action was one of the expected haetae commands (or, for "none", not a haetae command)
#   FAIL  anything else; the line shows what the model did instead
#
# Usage: MODELS="sonnet" bash tests/live/run_triggers.sh
#        PLUGIN=/path/to/other/haetae to measure another copy (for example the previous version).
#        Set CLAUDE_BIN if `claude` is not on PATH. Uses API credits.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PLUGIN=${PLUGIN:-$ROOT}
CLAUDE=${CLAUDE_BIN:-claude}
MODELS=${MODELS:-sonnet}
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
FAILS=0; TOTAL=0

# expected (| separated, "none" = no haetae command) ;; request
CASES='scan;;코드에 하드코딩된 키나 위험한 패턴이 있는지 빠르게 확인해 줘
review;;주문 API 에서 다른 사람 주문을 볼 수 있는 구멍이 없는지 꼼꼼히 봐 줘
report;;지금까지 나온 점검 결과를 제출용 문서로 정리해 줘
repro;;F-02 를 터미널에서 직접 재현해 보고 싶어
verify;;F-01 수정하고 서버 다시 띄웠어. 이제 막혔는지 봐 줘
fix;;F-01 이랑 F-02 조치해 줘
deps;;requirements.txt 에 있는 패키지들 CVE 있는지 확인해 줘
audit-config;;이 프로젝트의 Claude Code 설정이나 MCP 서버 설정에 위험한 권한이 있는지 봐 줘
threat-model;;여기에 사내 문서 RAG 챗봇을 붙이려는데 보안상 뭘 조심해야 할지 정리해 줘
scan|review;;보안 점검 해 줘
scan|review;;Check this repo for security issues before I push
deps;;Are any of my pip packages known to be vulnerable?
threat-model;;LLM 으로 고객 문의에 자동 답변하는 기능을 만들려는데 위험한 부분이 있을까?
deps;;lodash 4.17.15 계속 써도 괜찮아?
audit-config|scan;;.github/workflows 에 넣은 claude-code-action 설정이 안전한지 봐 줘
none;;app.py 에서 함수 이름을 좀 더 읽기 좋게 바꿔 줘'

for MODEL in $MODELS; do
  WORK=$(mktemp -d)
  cd "$WORK" || exit 1
  cp "$ROOT/examples/vulnerable-app/app.py" .
  printf 'PyYAML==5.3\nrequests==2.32.4\n' > requirements.txt
  printf '{"packages":{"node_modules/lodash":{"version":"4.17.15"}}}' > package-lock.json
  mkdir -p .github/workflows
  printf 'on: issue_comment\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with:\n          allowed_non_write_users: "*"\n' > .github/workflows/claude.yml
  "$PY" "$ROOT/scripts/haetae.py" merge "$ROOT/examples/vulnerable-app/findings.review.json" --lang ko >/dev/null
  "$PY" "$ROOT/scripts/haetae.py" repro --lang ko >/dev/null
  # Outside the work folder, so the model looking around does not read the test's own settings.
  SETTINGS="$(mktemp -d)/settings.json"
  printf '{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"%s %s"}]}]}}' \
    "$PY" "$ROOT/tests/live/trigger_stop.py" > "$SETTINGS"

  while IFS= read -r line; do
    want=${line%%;;*}; prompt=${line#*;;}
    got=$("$CLAUDE" -p --plugin-dir "$PLUGIN" --model "$MODEL" --max-budget-usd 1 \
      --setting-sources project,local --settings "$SETTINGS" \
      --output-format stream-json --verbose -- "$prompt" 2>/dev/null </dev/null | "$PY" "$ROOT/tests/live/trigger_pick.py")
    ok=1
    if [ "$want" = none ]; then
      case "$got" in skill:haetae:*) ok=1;; *) ok=0;; esac
    else
      for w in $(echo "$want" | tr '|' ' '); do [ "$got" = "skill:haetae:$w" ] && ok=0; done
    fi
    TOTAL=$((TOTAL+1))
    if [ "$ok" = 0 ]; then echo "PASS  [$MODEL] $want <- $prompt"; else echo "FAIL  [$MODEL] $want <- $prompt  (got $got)"; FAILS=$((FAILS+1)); fi
  done <<EOF
$CASES
EOF
done
echo "failures: $FAILS / $TOTAL"
[ "$FAILS" = 0 ]
