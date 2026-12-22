#!/usr/bin/env bash
# Measure /haetae:review on OWASP Juice Shop, an app its maintainers wrote with known flaws.
# The source is fetched at a fixed commit, the marks and the answers in it are taken out (prep.py), and four sessions
# review four parts of it at once. The score counts the maintainers' marked lines that a finding lands on.
# Usage: MODELS="sonnet opus" bash tests/bench/review/juice/run.sh   (needs git and network; uses API credits)
# BUDGET=8 dollars a session; a stronger model needs more. Sessions run with no web tools and no MCP servers, each in
# an empty temporary folder of its own, away from truth.json, and the copy is moved next to it when the session ends.
# SCOPES=routes runs one session on that part alone and scores only the flaws marked in it (8 of the 33, among them the
# two that 0.6.11 joined in one finding), for about a quarter of the cost. Several parts go on separate lines.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
. "$HERE/../../provider.sh"  # PROVIDER=<name> runs another provider's models (see provider.sh)
MODELS=${MODELS:-sonnet}
COMMIT=e8f71c9cd6d9d800c7eebe8880484cdd06fc75d4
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
    git -C "$OUT/src" fetch -q --depth 1 https://github.com/juice-shop/juice-shop.git "$COMMIT" &&
    git -C "$OUT/src" checkout -q FETCH_HEAD || { echo "could not fetch Juice Shop $COMMIT"; exit 1; }
fi
"$PY" -I "$HERE/prep.py" "$OUT/src" "$OUT/clean" "$OUT/truth.json" || exit 1

ALL='server.ts app.ts lib models
routes
frontend/src/app
data/static infrastructure terraform'

for MODEL in $MODELS; do
  use_model "$MODEL"
  i=0
  while IFS= read -r SCOPE; do
    i=$((i + 1))
    RUN="$OUT/$MODEL-$i"
    rm -rf "$RUN"
    (HOME_DIR=$(mktemp -d) && WORK="$HOME_DIR/app" && cp -R "$OUT/clean" "$WORK" &&
      (cd "$WORK" && "$CLAUDE" -p --plugin-dir "$PLUGIN_COPY/haetae" --model "$MODEL" --max-budget-usd "$BUDGET" "${NO_LOOKUP[@]}" \
        --output-format stream-json --verbose "/haetae:review $SCOPE" </dev/null >"$RUN.jsonl" 2>"$RUN.err")
      mv "$WORK" "$RUN" && rmdir "$HOME_DIR") &
  done <<SCOPES
${SCOPES:-$ALL}
SCOPES
  wait
  echo "== $MODEL"
  # what merge saved (lines moved to the quoted evidence), or the review file when merge did not take it
  set --
  for RUN in "$OUT/$MODEL"-*/; do
    if grep -q '"source": "review"' "$RUN.haetae/findings.json" 2>/dev/null; then set -- "$@" "$RUN.haetae/findings.json"
    else set -- "$@" "$RUN.haetae/review.json"; fi
  done
  "$PY" -I "$HERE/score.py" "$OUT/truth.json" "$@" --out "$OUT/$MODEL-score.json" \
    ${SCOPES:+--scope $SCOPES}
done
echo "transcripts: $OUT"
