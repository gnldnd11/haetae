#!/usr/bin/env bash
# Measure how well /haetae:review finds planted flaws and avoids look-alike safe code.
# Usage: MODELS="sonnet opus" bash tests/bench/review/run.sh   (set CLAUDE_BIN if needed; uses API credits)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
MODELS=${MODELS:-sonnet}
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
OUT=${OUT:-$(mktemp -d)}

for MODEL in $MODELS; do
  RUN="$OUT/$MODEL"
  mkdir -p "$RUN"
  for APP in spring-shop express-notes flask-billing; do
    rm -rf "${RUN:?}/$APP"
    cp -r "$HERE/$APP" "$RUN/$APP"
    (cd "$RUN/$APP" && "$CLAUDE" -p --plugin-dir "$ROOT" --model "$MODEL" --max-budget-usd 3 \
      --output-format stream-json --verbose "/haetae:review" </dev/null >"$RUN/$APP.jsonl" 2>/dev/null)
  done
  "$PY" "$HERE/score.py" "$RUN" "$MODEL"
done
echo "transcripts: $OUT"
