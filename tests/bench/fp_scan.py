"""False-positive scan: run the secret and injection rules over a real codebase.

Real open-source projects should contain almost no live secrets, so nearly every hit is a
false positive (or a test fixture). Use this to measure noise before changing a pattern.

Usage: python tests/bench/fp_scan.py <folder> [<folder> ...] [--show 20]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "hooks", "lib"))
from patterns import find_injection, find_secrets  # noqa: E402

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", "target", ".gradle"}
MAX_BYTES = 1_000_000
DOC_EXT = (".md", ".mdx", ".rst", ".txt", ".html")


def text_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue
            yield path, data.decode("utf-8", errors="replace")


def scan(root):
    files = lines = 0
    secret_hits, inj_hits, doc_files = [], [], 0
    for path, text in text_files(root):
        files += 1
        lines += text.count("\n") + 1
        rel = os.path.relpath(path, root)
        for name, no, snippet in find_secrets(text):
            secret_hits.append((rel, no, name, snippet))
        if path.lower().endswith(DOC_EXT):
            doc_files += 1
            for name, snippet in find_injection(text):
                inj_hits.append((rel, name, snippet))
    return files, lines, doc_files, secret_hits, inj_hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folders", nargs="+")
    ap.add_argument("--show", type=int, default=10)
    args = ap.parse_args()
    print("| Project | Files | Lines | Secret hits | Doc files | Injection hits |")
    print("|---|---|---|---|---|---|")
    details = []
    for folder in args.folders:
        files, lines, docs, s, i = scan(folder)
        print(f"| {os.path.basename(os.path.normpath(folder))} | {files:,} | {lines:,} | {len(s)} | {docs:,} | {len(i)} |")
        details.append((folder, s, i))
    for folder, s, i in details:
        if not (s or i):
            continue
        print(f"\n## {os.path.basename(os.path.normpath(folder))}")
        for rel, no, name, snip in s[: args.show]:
            print(f"- secret [{name}] {rel}:{no}  {snip[:120]}")
        for rel, name, snip in i[: args.show]:
            print(f"- injection [{name}] {rel}  {snip[:120]}")


if __name__ == "__main__":
    main()
