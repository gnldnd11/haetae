#!/usr/bin/env bash
# Measure /haetae:review on a sample of OWASP Benchmark (Java), a set haetae was not tuned on. Half the cases are
# real flaws and half are decoys, so it counts both what is found and what is wrongly flagged.
# The source is fetched at a fixed commit and the answers are taken out (prep.py). Two sessions review half each.
# Usage: MODELS="sonnet" bash tests/bench/review/owasp-benchmark/run.sh   (needs git and network; uses API credits)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
MODELS=${MODELS:-sonnet}
COMMIT=86d670ff5ef683a73ba81926c7ba69412e77d364
PER=${PER:-3}
SEED=${SEED:-1}
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
OUT=${OUT:-$(mktemp -d)}

if [ ! -d "$OUT/src" ]; then
  git init -q "$OUT/src" &&
    git -C "$OUT/src" fetch -q --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git "$COMMIT" &&
    git -C "$OUT/src" checkout -q FETCH_HEAD || { echo "could not fetch OWASP Benchmark $COMMIT"; exit 1; }
fi
rm -rf "$OUT/clean"
"$PY" -I "$HERE/prep.py" "$OUT/src" "$OUT/clean" "$OUT/truth.json" "$PER" "$SEED" || exit 1
CASES=$(cd "$OUT/clean" && ls src/main/java/com/example/app/testcode/*.java)
HALF=$(( ($(echo "$CASES" | wc -l) + 1) / 2 ))
SCOPE1="$(echo "$CASES" | head -n "$HALF" | tr '\n' ' ')src/main/java/com/example/app/helpers src/main/resources"
SCOPE2="$(echo "$CASES" | tail -n +"$((HALF + 1))" | tr '\n' ' ')src/main/java/com/example/app/helpers src/main/resources"

for MODEL in $MODELS; do
  i=0
  for SCOPE in "$SCOPE1" "$SCOPE2"; do
    i=$((i + 1))
    RUN="$OUT/$MODEL-$i"
    rm -rf "$RUN"
    cp -R "$OUT/clean" "$RUN"
    (cd "$RUN" && "$CLAUDE" -p --plugin-dir "$ROOT" --model "$MODEL" --max-budget-usd 8 \
      --output-format stream-json --verbose "/haetae:review $SCOPE" </dev/null >"$RUN.jsonl" 2>"$RUN.err") &
  done
  wait
  echo "== $MODEL"
  # what merge saved: a review of several batches (merge --plan) leaves no review.json
  set --
  for RUN in "$OUT/$MODEL"-*/; do
    if grep -q '"source": "review"' "$RUN.haetae/findings.json" 2>/dev/null; then set -- "$@" "$RUN.haetae/findings.json"
    else set -- "$@" "$RUN.haetae/review.json"; fi
  done
  "$PY" -I "$HERE/score.py" "$OUT/truth.json" "$@"
done
echo "transcripts: $OUT"
