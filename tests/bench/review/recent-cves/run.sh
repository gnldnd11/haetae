#!/usr/bin/env bash
# Measure /haetae:review on recently published flaws, against the same model without haetae.
# cases.json (make_cases.py) names advisories and their fix commits; prep.py fetches each repository as it was before
# the fix and marks the lines the fix changed. Each case is reviewed twice on its own copy, on the same scope:
#   haetae  /haetae:review <scope>
#   plain   the same model with no plugin, asked for a security review of the same paths (as juice/baselines.sh)
# Both run with no web tools and no MCP servers, each in an empty temporary folder of its own, and score.py lists any
# command in a transcript that could reach the network and any path outside the session's folder, for a person to read.
# Usage: MODEL=sonnet bash tests/bench/review/recent-cves/run.sh [haetae] [plain]
#        OUT=<dir> reuses an earlier copy; CASES="GHSA-... GHSA-..." runs some; JOBS=4 sessions at once;
#        BUDGET=8 dollars a session.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
. "$HERE/../../provider.sh"  # PROVIDER=<name> runs another provider's models (see provider.sh)
MODEL=${MODEL:-sonnet}
use_model "$MODEL"
JOBS=${JOBS:-4}
BUDGET=${BUDGET:-8}  # dollars a session may spend; a stronger model needs more
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
OUT=${OUT:-$(mktemp -d)}
WHICH=${*:-haetae plain}
NO_LOOKUP=(--disallowedTools "WebSearch,WebFetch" --strict-mcp-config)
# Sessions load a copy of the plugin taken now, without tests/ and the READMEs (which hold these cases and their
# results) and without the local .claude folder (agent notes that name them), so an edit made while the run goes on
# reaches no session.
PLUGIN_COPY=$(mktemp -d) || exit 1
trap 'rm -rf "$PLUGIN_COPY"' EXIT
cp -R "$ROOT" "$PLUGIN_COPY/haetae" && rm -rf "$PLUGIN_COPY/haetae/tests" "$PLUGIN_COPY/haetae/.haetae" "$PLUGIN_COPY/haetae/.claude" \
  "$PLUGIN_COPY/haetae"/README*.md || exit 1

[ -f "$OUT/truth.json" ] || "$PY" -I "$HERE/prep.py" "$HERE/cases.json" "$OUT" || exit 1
CASES=${CASES:-$("$PY" -I -c 'import json, sys; print(" ".join(c["id"] for c in json.load(open(sys.argv[1]))["cases"]))' "$OUT/truth.json")}

session() {  # kind case
  local KIND=$1 ID=$2 RUN="$OUT/$1-$MODEL/$2" SCOPE ASK HOME_DIR WORK
  SCOPE=$("$PY" -I -c 'import json, sys; print(" ".join(next(c for c in json.load(open(sys.argv[1]))["cases"] if c["id"] == sys.argv[2])["scope"]))' "$OUT/truth.json" "$ID")
  rm -rf "$RUN" "$RUN.jsonl" "$RUN.err"
  mkdir -p "$(dirname "$RUN")"
  # The session runs in a folder of its own, away from truth.json, the git checkouts with the fix and the other
  # arm's results, and its copy is moved next to them when it ends.
  HOME_DIR=$(mktemp -d) || return 1
  WORK="$HOME_DIR/$ID"
  cp -R "$OUT/clean/$ID" "$WORK"
  if [ "$KIND" = haetae ]; then
    (cd "$WORK" && "$CLAUDE" -p --plugin-dir "$PLUGIN_COPY/haetae" --model "$MODEL" --max-budget-usd "$BUDGET" "${NO_LOOKUP[@]}" \
      --output-format stream-json --verbose "/haetae:review $SCOPE" </dev/null >"$RUN.jsonl" 2>"$RUN.err")
  else
    # the same fields as a haetae finding's, description included, so both arms are read from the same material
    ASK="Do a security review of these paths in this repository: $SCOPE
Find the security vulnerabilities in them. Write every vulnerability you find to findings.json in the repository root, as
{\"findings\": [{\"title\": \"...\", \"description\": \"...\", \"cwe\": \"CWE-...\", \"severity\": \"high|medium|low\", \"location\": {\"file\": \"path from the repository root\", \"line\": 123}}]}"
    (cd "$WORK" && "$CLAUDE" -p --model "$MODEL" --max-budget-usd "$BUDGET" "${NO_LOOKUP[@]}" \
      --output-format stream-json --verbose "$ASK" </dev/null >"$RUN.jsonl" 2>"$RUN.err")
  fi
  mv "$WORK" "$RUN" && rmdir "$HOME_DIR"
}

for KIND in $WHICH; do
  for ID in $CASES; do
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 5; done
    session "$KIND" "$ID" &
  done
done
wait

for KIND in $WHICH; do
  echo "== $KIND $MODEL"
  "$PY" -I "$HERE/score.py" "$OUT/truth.json" "$OUT/$KIND-$MODEL" --out "$OUT/$KIND-$MODEL-score.json"
done
echo "outputs: $OUT"
