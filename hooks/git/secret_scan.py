"""Scan lines added in the git index for secrets. Exit 1 when any are found. Values with Hangul, which may be
words shown to people, are printed and let through.

Used by the git pre-commit hook, so it also catches secrets written by people or other tools,
not only by Claude Code. Run by hand with: python hooks/git/secret_scan.py
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from patterns import ALLOW_MARK, ASK_ONLY, find_secrets  # noqa: E402

SKIP_SUFFIXES = (".env.example", ".env.sample", ".env.template")


def added_lines():
    """Yield (file, line number, text) for every added line in the index."""
    out = subprocess.run(
        ["git", "-c", "core.quotePath=false", "diff", "--cached", "-U0", "--no-color", "--diff-filter=ACMR"],
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8", errors="replace")
    path, line = None, 0
    for raw in out.splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
        elif raw.startswith("@@"):
            new = raw.split()[2]  # +start,count
            line = int(new[1:].split(",")[0])
        elif raw.startswith("+") and path:
            yield path, line, raw[1:]
            line += 1


def main():
    found, unsure = [], []
    for path, no, text in added_lines():
        if path.endswith(SKIP_SUFFIXES) or ALLOW_MARK in text:
            continue
        for name, _, snippet in find_secrets(text):
            # a value with Hangul may be words shown to people; a git hook cannot ask, so it shows them and goes on
            (unsure if name in ASK_ONLY else found).append(f"  {path}:{no}  [{name}]  {snippet}")
    if unsure:
        sys.stderr.write("haetae: check that these lines hold no password.\n" + "\n".join(unsure) + "\n")
    staged = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACR"], capture_output=True, check=True
    ).stdout.decode("utf-8", errors="replace").split()
    for p in staged:
        base = os.path.basename(p)
        if base == ".env" or (base.startswith(".env.") and not p.endswith(SKIP_SUFFIXES)) or base.endswith((".pem", ".p12", ".pfx", ".jks", ".keystore")) or base in ("id_rsa", "id_ed25519", "credentials.json"):
            found.append(f"  {p}  [secret file]")
    if found:
        sys.stderr.write("haetae: possible secrets in staged changes. Commit blocked.\n")
        sys.stderr.write("\n".join(found) + "\n")
        sys.stderr.write(f"Move them to environment variables or a secret store. For a fake test value, add `{ALLOW_MARK}` to the line.\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
