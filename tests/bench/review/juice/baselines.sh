#!/usr/bin/env bash
# What /haetae:review adds on Juice Shop, against what one gets without it, on the same copy and the same truth:
#   semgrep    Semgrep's free registry rules (no model)
#   plain      the same model with no plugin, asked for a security review of the same four scopes
#   secreview  Claude Code's own /security-review. It reviews the diff of a branch, so each part of the four scopes
#              is put on a branch of its own over the rest of the app. The diff goes into its prompt only when it
#              is under the Bash output limit, so the sessions run with bashOutputMaxChars at its top (128,000) and
#              the parts are cut under it; a part whose diff still went to a file instead counts as failed
# Usage: MODEL=sonnet bash tests/bench/review/juice/baselines.sh [semgrep] [plain] [secreview]
#        OUT=<a run.sh output dir> reuses its copy. plain and secreview use model credits; semgrep needs uvx.
#        BUDGET=8 dollars a session. plain runs with no web tools and no MCP servers in an empty temporary folder.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
CLAUDE=${CLAUDE_BIN:-claude}
. "$HERE/../../provider.sh"  # PROVIDER=<name> runs another provider's models (see provider.sh)
MODEL=${MODEL:-sonnet}
use_model "$MODEL"
COMMIT=e8f71c9cd6d9d800c7eebe8880484cdd06fc75d4
PY=$(for p in python3 python py; do "$p" -c 'import sys' >/dev/null 2>&1 && { echo "$p"; break; }; done)
OUT=${OUT:-$(mktemp -d)}
WHICH=${*:-semgrep plain secreview}
BUDGET=${BUDGET:-8}
NO_LOOKUP=(--disallowedTools "WebSearch,WebFetch" --strict-mcp-config)
# one scope a line; SCOPES=. with OUT set to a nodegoat/run.sh output reviews that copy whole
SCOPES=${SCOPES:-"server.ts app.ts lib models
routes
frontend/src/app
data/static infrastructure terraform"}
GIT="git -c user.name=bench -c user.email=bench@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null"
INLINE=128000

if [ ! -f "$OUT/truth.json" ]; then
  if [ ! -d "$OUT/src" ]; then
    git init -q "$OUT/src" &&
      git -C "$OUT/src" fetch -q --depth 1 https://github.com/juice-shop/juice-shop.git "$COMMIT" &&
      git -C "$OUT/src" checkout -q FETCH_HEAD || { echo "could not fetch Juice Shop $COMMIT"; exit 1; }
  fi
  "$PY" -I "$HERE/prep.py" "$OUT/src" "$OUT/clean" "$OUT/truth.json" || exit 1
fi

for KIND in $WHICH; do
  case $KIND in
  semgrep)
    uvx --from semgrep==1.190.0 semgrep scan --metrics off --disable-version-check --quiet \
      --config p/default --config p/owasp-top-ten --config p/javascript --config p/typescript --config p/nodejs \
      --config p/expressjs --config p/secrets --config p/sql-injection --config p/xss --config p/jwt \
      --config p/terraform --config p/docker-compose --json -o "$OUT/semgrep.json" "$OUT/clean"
    "$PY" -I "$HERE/baselines.py" semgrep "$OUT/semgrep.json" "$OUT/clean" >"$OUT/semgrep-findings.json"
    echo "== semgrep"
    "$PY" -I "$HERE/score.py" "$OUT/truth.json" "$OUT/semgrep-findings.json" --out "$OUT/semgrep-score.json"
    ;;
  plain)
    i=0
    while IFS= read -r SCOPE; do
      i=$((i + 1))
      RUN="$OUT/plain-$MODEL-$i"
      rm -rf "$RUN"
      ASK="Do a security review of these paths in this repository: $SCOPE
Find the security vulnerabilities in them. Write every vulnerability you find to findings.json in the repository root, as
{\"findings\": [{\"title\": \"...\", \"description\": \"...\", \"cwe\": \"CWE-...\", \"severity\": \"high|medium|low\", \"location\": {\"file\": \"path from the repository root\", \"line\": 123}}]}"
      (HOME_DIR=$(mktemp -d) && WORK="$HOME_DIR/app" && cp -R "$OUT/clean" "$WORK" &&
        (cd "$WORK" && "$CLAUDE" -p --model "$MODEL" --max-budget-usd "$BUDGET" "${NO_LOOKUP[@]}" --output-format stream-json \
          --verbose "$ASK" </dev/null >"$RUN.jsonl" 2>"$RUN.err")
        mv "$WORK" "$RUN" && rmdir "$HOME_DIR") &
    done <<EOF
$SCOPES
EOF
    wait
    echo "== plain $MODEL"
    "$PY" -I "$HERE/score.py" "$OUT/truth.json" "$OUT/plain-$MODEL"-*/findings.json --out "$OUT/plain-$MODEL-score.json"
    ;;
  secreview)
    rm -rf "$OUT/secreview-$MODEL"-*  # results of an earlier run must not join this one
    # shellcheck disable=SC2086
    N=$("$PY" -I "$HERE/baselines.py" chunks "$OUT/clean" "${CHUNK_CHARS:-115000}" "$OUT/secreview-$MODEL" $(echo "$SCOPES" | tr '\n' ' '))
    for i in $(seq 1 "$N"); do
      RUN="$OUT/secreview-$MODEL-$i"
      rm -rf "$RUN" "$RUN.part"
      cp -R "$OUT/clean" "$RUN"
      mkdir -p "$RUN.part"
      (cd "$RUN" && while IFS= read -r REL; do mkdir -p "../$(basename "$RUN").part/$(dirname "$REL")" && mv "$REL" "../$(basename "$RUN").part/$REL"; done <"$OUT/secreview-$MODEL-$i.list" &&
        git init -q && $GIT add -A -f && $GIT commit -q -m base &&
        git update-ref refs/remotes/origin/main HEAD && git symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/main &&
        git checkout -q -b review &&
        (cd "../$(basename "$RUN").part" && tar cf - .) | tar xf - &&
        $GIT add -A -f && $GIT commit -q -m "add part $i") || { echo "setup" >"$RUN.status"; continue; }
      rm -rf "$RUN.part"
      SIZE=$(git -C "$RUN" -c diff.noprefix=false diff --no-color --no-ext-diff origin/HEAD... | "$PY" -I -c 'import sys; print(len(sys.stdin.read()))')
      if [ "$SIZE" -gt "$INLINE" ]; then echo "diff $SIZE chars" >"$RUN.status"; continue; fi
      (cd "$RUN" && "$CLAUDE" -p --model "$MODEL" --max-budget-usd 8 --settings "{\"bashOutputMaxChars\": $INLINE}" \
        --output-format stream-json --verbose "/security-review" </dev/null >"$RUN.jsonl" 2>"$RUN.err"
        "$PY" -I "$HERE/baselines.py" secreview "$RUN.jsonl" "$RUN" >"$RUN.findings.json"
        case $? in 0) echo ok ;; 3) echo "diff not in prompt" ;; *) echo "no answer" ;; esac >"$RUN.status") &
    done
    wait
    OK=$(cat "$OUT/secreview-$MODEL"-*.status | grep -c '^ok$')
    echo "== /security-review $MODEL: $OK of $N parts reviewed their diff"
    grep -v '^ok$' "$OUT/secreview-$MODEL"-*.status
    "$PY" -I "$HERE/score.py" "$OUT/truth.json" "$OUT/secreview-$MODEL"-*.findings.json --out "$OUT/secreview-$MODEL-score.json"
    "$PY" -I -c 'import json, sys; n = sum(len(json.load(open(p)).get("unlocated", [])) for p in sys.argv[1:]); print(f"unlocated findings (not scored): {n}")' "$OUT/secreview-$MODEL"-*.findings.json
    [ "$OK" -eq "$N" ] || FAILED=1
    ;;
  esac
done
echo "outputs: $OUT"
exit "${FAILED:-0}"
