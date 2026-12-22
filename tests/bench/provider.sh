# shellcheck shell=bash
# Sourced by the bench runners. With PROVIDER unset nothing changes: sessions use Claude Code's own login.
#
# PROVIDER=<name> sends every session to another model provider through an Anthropic-compatible endpoint. It reads
# ~/.config/haetae-bench/<name>.env (outside the repository; HAETAE_BENCH_CONFIG moves the folder), which must set
# ANTHROPIC_BASE_URL and ANTHROPIC_AUTH_TOKEN and may set ANTHROPIC_CUSTOM_HEADERS. MODELS (or MODEL) then holds that
# provider's model ids:
#   PROVIDER=deepseek MODELS=deepseek-v4-flash bash tests/bench/review/juice/run.sh
# use_model points the opus, sonnet, haiku and fable aliases, the background model and every subagent at the model
# under test, so no request of a session goes to another model. ANTHROPIC_API_KEY is cleared, so an Anthropic key is
# never sent to the other endpoint. The dollar cost claude -p reports is priced for Claude models only: read the token
# counts, and which model answered, with tests/bench/usage.py.

if [ -n "${PROVIDER:-}" ]; then
  PROVIDER_ENV="${HAETAE_BENCH_CONFIG:-$HOME/.config/haetae-bench}/$PROVIDER.env"
  if [ ! -f "$PROVIDER_ENV" ]; then
    echo "provider $PROVIDER: $PROVIDER_ENV not found" >&2
    exit 1
  fi
  if [ -n "$(find "$PROVIDER_ENV" \( -perm -002 -o -perm -020 \) -print 2>/dev/null)" ]; then
    echo "provider $PROVIDER: $PROVIDER_ENV can be written by other users, so it is not sourced; chmod 600 it" >&2
    exit 1
  fi
  if [ -n "$(find "$PROVIDER_ENV" \( -perm -004 -o -perm -040 \) -print 2>/dev/null)" ]; then
    echo "provider $PROVIDER: $PROVIDER_ENV can be read by other users; chmod 600 it" >&2
  fi
  # Claude Code's other ways in (an OAuth token, a cloud provider) would take precedence or send elsewhere
  unset ANTHROPIC_API_KEY ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_CUSTOM_HEADERS CLAUDE_CODE_OAUTH_TOKEN \
    CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY
  set -a
  # shellcheck disable=SC1090
  . "$PROVIDER_ENV"
  set +a
  unset ANTHROPIC_API_KEY
  if [ -z "${ANTHROPIC_BASE_URL:-}" ] || [ -z "${ANTHROPIC_AUTH_TOKEN:-}" ]; then
    echo "provider $PROVIDER: $PROVIDER_ENV must set ANTHROPIC_BASE_URL and ANTHROPIC_AUTH_TOKEN" >&2
    exit 1
  fi
  export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
fi

use_model() {  # <model id>: sessions started after this send every request to it (only with PROVIDER set)
  [ -n "${PROVIDER:-}" ] || return 0
  export ANTHROPIC_MODEL="$1" ANTHROPIC_DEFAULT_OPUS_MODEL="$1" ANTHROPIC_DEFAULT_SONNET_MODEL="$1" \
    ANTHROPIC_DEFAULT_HAIKU_MODEL="$1" ANTHROPIC_DEFAULT_FABLE_MODEL="$1" ANTHROPIC_SMALL_FAST_MODEL="$1" \
    CLAUDE_CODE_SUBAGENT_MODEL="$1" CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1
}
