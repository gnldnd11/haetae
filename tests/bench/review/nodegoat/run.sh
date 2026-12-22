#!/usr/bin/env bash
# Measure /haetae:review on OWASP NodeGoat, a second app with known flaws whose code haetae's checklist was never
# tuned on. The source is fetched at a fixed commit, the fix comments and the tutorial are taken out (prep.py), one
# session reviews the whole copy, and ../juice/score.py counts the marked lines a finding lands on.
# Usage: MODELS=sonnet bash tests/bench/review/nodegoat/run.sh   (needs git and network; uses API credits)
# BUDGET=8 dollars a session. The session runs with no web tools and no MCP servers in an empty temporary folder.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
. "$HERE/../../provider.sh"  # PROVIDER=<name> runs another provider's models (see provider.sh)
MODELS=${MODELS:-sonnet}
COMMIT=c5cb68a7084e4ae7dcc60e6a98768720a81841e8
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
OUT=${OUT:-$(mktemp -d)}
BUDGET=${BUDGET:-8}
NO_LOOKUP=(--disallowedTools "WebSearch,WebFetch" --strict-mcp-config)
# Sessions load a copy of the plugin taken now, without tests/ and the READMEs (which hold results of this set) and
# without the local .claude folder (agent notes that name its flaws), so an edit made while the run goes on reaches no
# session.
PLUGIN_COPY=$(mktemp -d) || exit 1
trap 'rm -rf "$PLUGIN_COPY"' EXIT
cp -R "$ROOT" "$PLUGIN_COPY/haetae" && rm -rf "$PLUGIN_COPY/haetae/tests" "$PLUGIN_COPY/haetae/.haetae" "$PLUGIN_COPY/haetae/.claude" \
  "$PLUGIN_COPY/haetae"/README*.md || exit 1

if [ ! -d "$OUT/src" ]; then
  git init -q "$OUT/src" &&
    git -C "$OUT/src" fetch -q --depth 1 https://github.com/OWASP/NodeGoat.git "$COMMIT" &&
    git -C "$OUT/src" checkout -q FETCH_HEAD || { echo "could not fetch NodeGoat $COMMIT"; exit 1; }
fi
"$PY" -I "$HERE/prep.py" "$OUT/src" "$OUT/clean" "$OUT/truth.json" || exit 1

for MODEL in $MODELS; do
  use_model "$MODEL"
  RUN="$OUT/$MODEL"
  rm -rf "$RUN"
  HOME_DIR=$(mktemp -d) && WORK="$HOME_DIR/app" && cp -R "$OUT/clean" "$WORK" || exit 1
  (cd "$WORK" && "$CLAUDE" -p --plugin-dir "$PLUGIN_COPY/haetae" --model "$MODEL" --max-budget-usd "$BUDGET" "${NO_LOOKUP[@]}" \
    --output-format stream-json --verbose "/haetae:review" </dev/null >"$RUN.jsonl" 2>"$RUN.err")
  mv "$WORK" "$RUN" && rmdir "$HOME_DIR"
  echo "== $MODEL"
  # what merge saved (lines moved to the quoted evidence), or the review file when merge did not take it
  if grep -q '"source": "review"' "$RUN/.haetae/findings.json" 2>/dev/null; then RESULT="$RUN/.haetae/findings.json"
  else RESULT="$RUN/.haetae/review.json"; fi
  "$PY" -I "$HERE/../juice/score.py" "$OUT/truth.json" "$RESULT" --out "$OUT/$MODEL-score.json"
done
echo "transcripts: $OUT"
