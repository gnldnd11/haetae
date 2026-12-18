"""Read a stream-json transcript (stdin) and print the first action: the skill picked, or the tool used, or '-'."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from trigger_stop import looks  # noqa: E402

first = "-"
for line in sys.stdin:
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    msg = ev.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    for item in content if isinstance(content, list) else []:
        if isinstance(item, dict) and item.get("type") == "tool_use":
            name, inp = item.get("name", ""), item.get("input") or {}
            if looks({"tool_name": name, "tool_input": inp}):
                continue
            if first == "-":
                if name == "Skill":
                    first = "skill:" + str(inp.get("skill") or inp.get("command") or "?")
                else:
                    first = "tool:" + name + ("(" + str(inp.get("command", ""))[:60] + ")" if name == "Bash" else "")
print(first)
