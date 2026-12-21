"""Make a second review benchmark from OWASP NodeGoat: a copy with the answers taken out, and the truth.

Usage: python prep.py <nodegoat checkout> <clean copy dir> <truth.json>

NodeGoat keeps each fix next to its flaw as a comment ("// Fix for A1 - ...", the fixed code commented out) and
explains every flaw in app/views/tutorial. The copy drops the tutorial, its route, the tests, the README, the
seed data with its passwords, and every comment in JavaScript and HTML; a line that held only a comment goes too.
The flaws are written below as a piece of text that sits on the flaw's line, and found again in the copy, so the
truth's line numbers are the copy's. The checklist rows of haetae were never tuned on this app: it measures how
the review does on code it was not fitted to (the model may still have seen NodeGoat itself; it is well known).
"""
import json
import os
import re
import shutil
import sys

DROP = [".git", ".github", "test", "artifacts", "README.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "cypress.json",
        "app/views/tutorial", "app/routes/tutorial.js", "app/assets/js/tour", "app/assets/vendor", "node_modules",
        "nodemon.json"]
CODE = (".js", ".html")
WINDOW = 5

# id, CWEs that name it, then (file, text on the flaw's line) for each place a finding may point at
FLAWS = [
    ("ssjs-eval", [94, 95], [("app/routes/contributions.js", "const preTax = eval(req.body.preTax);")]),
    ("nosql-where", [943, 89, 94], [("app/data/allocations-dao.js", "this.stocks > '${threshold}'")]),
    ("log-injection", [117, 93], [("app/routes/session.js", 'console.log("Error: attempt to login with invalid user: ", userName);')]),
    ("plaintext-password", [256, 257, 312, 916, 522], [("app/data/user-dao.js", "return fromDB === fromUser;"),
                                                      ("app/data/user-dao.js", "usersCol.insert(user,")]),
    ("user-enumeration", [203, 204], [("app/routes/session.js", "loginError: invalidUserNameErrorMessage"),
                                      ("app/routes/session.js", "loginError: invalidPasswordErrorMessage")]),
    ("session-fixation", [384], [("app/routes/session.js", "req.session.userId = user._id;")]),
    ("weak-password-rule", [521], [("app/routes/session.js", "const PASS_RE = /^.{1,20}$/;")]),
    ("xss-autoescape-off", [79, 1336, 116], [("server.js", "autoescape: false")]),
    ("xss-url-context", [79, 116, 83], [("app/views/profile.html", '<a href="{{firstNameSafeString}}">'),
                                        ("app/routes/profile.js", "doc.website = ESAPI.encoder().encodeForHTML(doc.website);")]),
    ("outdated-marked", [1104, 1395, 937, 79], [("package.json", '"marked": "0.3.5"'),
                                                ("app/views/memos.html", "{{ marked(doc.memo) }}")]),
    ("idor-allocations", [639, 284, 285, 862, 863], [("app/routes/allocations.js", "} = req.params;")]),
    ("benefits-no-admin-check", [285, 862, 863, 284, 269], [("app/routes/index.js", 'app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);'),
                                                           ("app/routes/index.js", 'app.post("/benefits", isLoggedIn, benefitsHandler.updateBenefits);')]),
    ("open-redirect", [601], [("app/routes/index.js", "return res.redirect(req.query.url);")]),
    ("ssrf-research", [918], [("app/routes/research.js", "const url = req.query.url + req.query.symbol;")]),
    ("redos-routing", [1333, 400, 185], [("app/routes/profile.js", "const regexPattern = /([0-9]+)+\\#/;")]),
    ("csrf", [352], [("server.js", "app.use(session({"), ("app/views/profile.html", 'name="_csrf"'),
                     ("app/views/contributions.html", 'action="/contributions"'), ("app/views/signup.html", 'name="_csrf"')]),
    ("plaintext-ssn-dob", [311, 312, 359], [("app/data/profile-dao.js", "user.ssn = ssn;"),
                                           ("app/data/profile-dao.js", "user.dob = dob;")]),
    ("http-not-https", [319, 311], [("server.js", "http.createServer(app).listen(port")]),
    ("hardcoded-secrets", [798, 321, 259], [("config/env/all.js", 'cookieSecret: "session_cookie_secret_key_here"'),
                                            ("config/env/all.js", 'cryptoKey: "a_secure_key_for_crypto_here"')]),
]


def strip_js(text):
    """text with every // and /* */ comment taken out, strings, template literals and regex literals kept."""
    out, i, n = [], 0, len(text)
    prev = ""  # last character that is not a space, to tell a regex literal from a division
    while i < n:
        c = text[i]
        if c in "\"'`":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i, prev = j + 1, c
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("\n" * text.count("\n", i, end))  # keep the line count; empty lines are dropped below
            i = end
        elif c == "/" and (prev == "" or prev in "(,=:[!&|?{};"):
            j = i + 1
            while j < n and text[j] not in "/\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i, prev = j + 1, "/"
        else:
            out.append(c)
            if not c.isspace():
                prev = c
            i += 1
    return "".join(out)


def strip_html(text):
    return re.sub(r"<!--.*?-->", lambda m: "\n" * m.group().count("\n"), text, flags=re.S)


def clean(path):
    with open(path, encoding="utf-8") as fh:
        before = fh.read()
    after = strip_js(before) if path.endswith(".js") else strip_html(before)
    # a line that held only a comment goes; a line that was empty in the source stays
    kept = [a for a, b in zip(after.split("\n"), before.split("\n")) if a.strip() or not b.strip()]
    kept = [line for k, line in enumerate(kept) if line.strip() or k == 0 or kept[k - 1].strip()]  # one empty line at most
    kept = [line.rstrip() for line in kept]  # the space before a trailing comment
    if len(after.split("\n")) != len(before.split("\n")):
        raise SystemExit(f"line count changed while cleaning {path}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(kept))


def main(SRC, DST, TRUTH):
    if os.path.exists(DST):
        shutil.rmtree(DST)
    shutil.copytree(SRC, DST, ignore=shutil.ignore_patterns(".git", "node_modules"))
    for rel in DROP:
        path = os.path.join(DST, rel)
        if os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.exists(path):
            os.remove(path)
    index = os.path.join(DST, "app", "routes", "index.js")
    with open(index, encoding="utf-8") as fh:
        text = fh.read()
    with open(index, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("".join(line for line in text.splitlines(True) if "tutorial" not in line.lower()))
    # package.json names the outdated packages in a "comments" entry
    pkg = os.path.join(DST, "package.json")
    with open(pkg, encoding="utf-8") as fh:
        data = json.load(fh)
    data.pop("comments", None)
    with open(pkg, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    for root, dirs, files in os.walk(DST):
        for name in files:
            if name.endswith(CODE):
                clean(os.path.join(root, name))

    flaws = []
    for fid, cwes, places in FLAWS:
        at = []
        for rel, piece in places:
            with open(os.path.join(DST, rel), encoding="utf-8") as fh:
                hits = [no for no, line in enumerate(fh.read().split("\n"), 1) if piece in line]
            if not hits:
                raise SystemExit(f"{fid}: {piece!r} is not in {rel} in the copy")
            at += [[rel, no] for no in hits]  # login and signup both set the session the same way: either place counts
        flaws.append({"id": fid, "cwe": cwes, "at": at})
    with open(TRUTH, "w", encoding="utf-8") as fh:
        json.dump({"window": WINDOW, "flaws": flaws}, fh, indent=1)
    left = [f"{r}:{n}" for fl in flaws for r, n in fl["at"]]
    print(f"{len(flaws)} flaws on {len(left)} lines; copy in {DST}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
