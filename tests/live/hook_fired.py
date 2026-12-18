"""Check a stream-json transcript (stdin, run with --include-hook-events) for a haetae hook response.

Usage: ... | python hook_fired.py '<hook name regex>' '<text the hook output must contain>'

Prints "fired" when a hook whose name matches returned output containing the text, else "silent".
"""
import json
import re
import sys

name = re.compile(sys.argv[1])
needle = sys.argv[2]
fired = False
for line in sys.stdin:
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    if ev.get("type") == "system" and ev.get("subtype") == "hook_response" and name.search(ev.get("hook_name", "")):
        if needle in (ev.get("output") or "") and "haetae" in (ev.get("output") or ""):
            fired = True
print("fired" if fired else "silent")
