#!/usr/bin/env bash
# Install the secret-scanning git pre-commit hook into the current repository.
# Usage (inside your repo): bash /path/to/ai-secure-dev/hooks/git/install.sh
# An existing pre-commit hook is kept and renamed to pre-commit.local, and still runs first.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
HOOKS=$(git rev-parse --git-path hooks)
mkdir -p "$HOOKS"

if [ -f "$HOOKS/pre-commit" ] && ! grep -q 'ai-secure-dev' "$HOOKS/pre-commit"; then
  mv "$HOOKS/pre-commit" "$HOOKS/pre-commit.local"
  echo "Kept your existing hook as $HOOKS/pre-commit.local"
fi

cat > "$HOOKS/pre-commit" <<EOF
#!/usr/bin/env bash
# ai-secure-dev secret scan
set -e
HOOKS_DIR=\$(cd "\$(dirname "\$0")" && pwd)
[ -x "\$HOOKS_DIR/pre-commit.local" ] && "\$HOOKS_DIR/pre-commit.local"
for py in python3 python py; do
  if "\$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    exec "\$py" "$HERE/secret_scan.py"
  fi
done
echo "ai-secure-dev: Python 3 not found, secret scan skipped." >&2
EOF
chmod +x "$HOOKS/pre-commit"
echo "Installed: $HOOKS/pre-commit"
