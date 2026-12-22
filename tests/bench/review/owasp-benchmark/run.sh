#!/usr/bin/env bash
# Measure /haetae:review on a sample of OWASP Benchmark (Java) that no rule is written from. Half the cases are
# real flaws and half are decoys, so it counts both what is found and what is wrongly flagged.
# The source is fetched at a fixed commit and the answers are taken out (prep.py). Two sessions review half each.
#   haetae  /haetae:review <scope>
#   plain   the same model with no plugin, asked for a security review of the same paths (as recent-cves/run.sh)
# Both run with no web tools and no MCP servers.
# Usage: MODELS="opus" ARMS="haetae plain" bash tests/bench/review/owasp-benchmark/run.sh   (needs git and network)
#        SEED=2 LEAVE_OUT=1 draws a sample with none of seed 1's cases, to write rules from; BUDGET=8 dollars a session.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
. "$HERE/../../provider.sh"  # PROVIDER=<name> runs another provider's models (see provider.sh)
MODELS=${MODELS:-sonnet}
ARMS=${ARMS:-haetae}
for ARM in $ARMS; do
  case $ARM in haetae|plain) ;; *) echo "ARMS takes haetae and plain, not $ARM" >&2; exit 2 ;; esac
done
NO_LOOKUP=(--disallowedTools "WebSearch,WebFetch" --strict-mcp-config)
COMMIT=86d670ff5ef683a73ba81926c7ba69412e77d364
PER=${PER:-3}
SEED=${SEED:-1}
LEAVE_OUT=${LEAVE_OUT:-}
BUDGET=${BUDGET:-8}
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
OUT=${OUT:-$(mktemp -d)}
# Sessions load a copy of the plugin taken now, without tests/ and the READMEs (which hold results of this set) and
# without the local .claude folder (agent notes that name its cases), so an edit made while the run goes on reaches no
# session.
PLUGIN_COPY=$(mktemp -d) || exit 1
trap 'rm -rf "$PLUGIN_COPY"' EXIT
cp -R "$ROOT" "$PLUGIN_COPY/haetae" && rm -rf "$PLUGIN_COPY/haetae/tests" "$PLUGIN_COPY/haetae/.haetae" "$PLUGIN_COPY/haetae/.claude" \
  "$PLUGIN_COPY/haetae"/README*.md || exit 1

if [ ! -d "$OUT/src" ]; then
  git init -q "$OUT/src" &&
    git -C "$OUT/src" fetch -q --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git "$COMMIT" &&
    git -C "$OUT/src" checkout -q FETCH_HEAD || { echo "could not fetch OWASP Benchmark $COMMIT"; exit 1; }
fi
rm -rf "$OUT/clean"
"$PY" -I "$HERE/prep.py" "$OUT/src" "$OUT/clean" "$OUT/truth.json" "$PER" "$SEED" $LEAVE_OUT || exit 1
CASES=$(cd "$OUT/clean" && ls src/main/java/com/example/app/testcode/*.java)
HALF=$(( ($(echo "$CASES" | wc -l) + 1) / 2 ))
SCOPE1="$(echo "$CASES" | head -n "$HALF" | tr '\n' ' ')src/main/java/com/example/app/helpers src/main/resources"
SCOPE2="$(echo "$CASES" | tail -n +"$((HALF + 1))" | tr '\n' ' ')src/main/java/com/example/app/helpers src/main/resources"

for MODEL in $MODELS; do
  use_model "$MODEL"
for ARM in $ARMS; do
  NAME=$MODEL
  [ "$ARM" = haetae ] || NAME="$ARM-$MODEL"
  i=0
  for SCOPE in "$SCOPE1" "$SCOPE2"; do
    i=$((i + 1))
    RUN="$OUT/$NAME-$i"
    rm -rf "$RUN" "$RUN.jsonl" "$RUN.err"
    # Each session runs in an empty temporary folder of its own, away from truth.json and the full checkout, and its
    # copy is moved next to them when it ends.
    if [ "$ARM" = haetae ]; then
      ASK="/haetae:review $SCOPE"
      LOAD=(--plugin-dir "$PLUGIN_COPY/haetae")
    else
      # the same fields as a haetae finding's, so both arms are scored from the same material
      ASK="Do a security review of these paths in this repository: $SCOPE
Find the security vulnerabilities in them. Write every vulnerability you find to findings.json in the repository root, as
{\"findings\": [{\"title\": \"...\", \"description\": \"...\", \"cwe\": \"CWE-...\", \"severity\": \"high|medium|low\", \"location\": {\"file\": \"path from the repository root\", \"line\": 123}}]}"
      LOAD=()
    fi
    (HOME_DIR=$(mktemp -d) && WORK="$HOME_DIR/app" && cp -R "$OUT/clean" "$WORK" &&
      (cd "$WORK" && "$CLAUDE" -p ${LOAD[@]+"${LOAD[@]}"} --model "$MODEL" --max-budget-usd "$BUDGET" "${NO_LOOKUP[@]}" \
        --output-format stream-json --verbose "$ASK" </dev/null >"$RUN.jsonl" 2>"$RUN.err")
      mv "$WORK" "$RUN" && rmdir "$HOME_DIR") &
  done
  wait
  echo "== $ARM $MODEL"
  # what merge saved: a review of several batches (merge --plan) leaves no review.json
  set --
  for RUN in "$OUT/$NAME"-*/; do
    if [ "$ARM" != haetae ]; then set -- "$@" "${RUN}findings.json"
    elif grep -q '"source": "review"' "$RUN.haetae/findings.json" 2>/dev/null; then set -- "$@" "$RUN.haetae/findings.json"
    else set -- "$@" "$RUN.haetae/review.json"; fi
  done
  "$PY" -I "$HERE/score.py" "$OUT/truth.json" "$@"
done
done
echo "transcripts: $OUT"
