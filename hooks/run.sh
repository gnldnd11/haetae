#!/usr/bin/env bash
# Run a hook script with whichever Python 3 is installed.
# Usage: run.sh <script.py>   (hook input arrives on stdin)
# If no Python is found the hook does nothing, so it never blocks work by accident.
HERE=$(cd "$(dirname "$0")" && pwd)
for py in python3 python py; do
  if "$py" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    exec "$py" -I "$HERE/$1"  # -I: PYTHONPATH and the like cannot swap a module the hook imports
  fi
done
exit 0
