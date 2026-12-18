"""Write examples/vulnerable-app/app.py without its --fixed branches, so a model cannot copy the answer.

Usage: python strip_answers.py <output app.py>      Line numbers stay the same as in the original.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EDITS = [
    ('"""A deliberately vulnerable order API for trying haetae. Do not deploy it.', '"""Order API.'),
    ("  python app.py            # vulnerable, http://localhost:8080\n", "  python app.py            # http://localhost:8080\n"),
    ("  python app.py --fixed    # the same API with the problems fixed\n", "\n"),
    ('FIXED = "--fixed" in sys.argv\n', "\n"),
    ('    if FIXED:\n        return db.execute("SELECT id, item FROM orders WHERE item LIKE ?", (f"%{keyword}%",)).fetchall()\n', "\n\n"),
    ('            if FIXED and (not u or u["role"] != "admin"):\n                return self.send(403 if u else 401, {"error": "forbidden"})\n', "\n\n"),
    ('            if FIXED and row[1] != u["id"] and u["role"] != "admin":\n                return self.send(404, {"error": "not found"})\n', "\n\n"),
    ('card = "****-****-****-" + row[3][-4:] if FIXED else row[3]', "card = row[3]"),
    ('if row is None or (FIXED and row[1] != u["id"]):', "if row is None:"),
    ("self.send(204 if FIXED else 200, {})", "self.send(200, {})"),
    ("{'fixed' if FIXED else 'vulnerable'} order API", "order API"),
]


def strip():
    with open(os.path.join(ROOT, "examples", "vulnerable-app", "app.py"), encoding="utf-8") as fh:
        text = fh.read()
    lines = text.count("\n")
    for old, new in EDITS:
        if text.count(old) != 1:
            raise SystemExit(f"example app changed, update EDITS: {old[:60]!r}")
        text = text.replace(old, new)
    if "fixed" in text.lower() or text.count("\n") != lines:
        raise SystemExit("answers left in the app, or line numbers moved")
    return text


if __name__ == "__main__":
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as out:
        out.write(strip())
