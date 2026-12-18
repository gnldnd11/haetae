"""Read a stream-json transcript (stdin) and print: <permission denials> <cost usd> <tools used>."""
import json
import sys

denials, cost, tools = 0, 0.0, []
for line in sys.stdin:
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    if ev.get("type") == "result":
        denials = len(ev.get("permission_denials") or [])
        for d in ev.get("permission_denials") or []:
            print("  denied:", d.get("tool_name"), json.dumps(d.get("tool_input"), ensure_ascii=False)[:300], file=sys.stderr)
        cost = ev.get("total_cost_usd") or 0.0
    msg = ev.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    for item in content if isinstance(content, list) else []:
        if isinstance(item, dict) and item.get("type") == "tool_use":
            tools.append(item.get("name"))
print(denials, round(cost, 3), ",".join(sorted(set(tools))) or "-")
