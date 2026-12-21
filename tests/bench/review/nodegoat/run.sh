#!/usr/bin/env bash
# Measure /haetae:review on OWASP NodeGoat, a second app with known flaws whose code haetae's checklist was never
# tuned on. The source is fetched at a fixed commit, the fix comments and the tutorial are taken out (prep.py), one
# session reviews the whole copy, and ../juice/score.py counts the marked lines a finding lands on.
# Usage: MODELS=sonnet bash tests/bench/review/nodegoat/run.sh   (needs git and network; uses API credits)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
MODELS=${MODELS:-sonnet}
COMMIT=c5cb68a7084e4ae7dcc60e6a98768720a81841e8
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
OUT=${OUT:-$(mktemp -d)}

if [ ! -d "$OUT/src" ]; then
  git init -q "$OUT/src" &&
    git -C "$OUT/src" fetch -q --depth 1 https://github.com/OWASP/NodeGoat.git "$COMMIT" &&
    git -C "$OUT/src" checkout -q FETCH_HEAD || { echo "could not fetch NodeGoat $COMMIT"; exit 1; }
fi
"$PY" -I "$HERE/prep.py" "$OUT/src" "$OUT/clean" "$OUT/truth.json" || exit 1

for MODEL in $MODELS; do
  RUN="$OUT/$MODEL"
  rm -rf "$RUN"
  cp -R "$OUT/clean" "$RUN"
  (cd "$RUN" && "$CLAUDE" -p --plugin-dir "$ROOT" --model "$MODEL" --max-budget-usd 8 \
    --output-format stream-json --verbose "/haetae:review" </dev/null >"$RUN.jsonl" 2>"$RUN.err")
  echo "== $MODEL"
  # what merge saved (lines moved to the quoted evidence), or the review file when merge did not take it
  if grep -q '"source": "review"' "$RUN/.haetae/findings.json" 2>/dev/null; then RESULT="$RUN/.haetae/findings.json"
  else RESULT="$RUN/.haetae/review.json"; fi
  "$PY" -I "$HERE/../juice/score.py" "$OUT/truth.json" "$RESULT" --out "$OUT/$MODEL-score.json"
done
echo "transcripts: $OUT"
