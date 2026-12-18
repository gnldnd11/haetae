"""After /haetae:fix on the stripped example app: start the edited app and verify.

Usage: python fix_check.py <workdir> <ids>
Prints the verdict per id, then the status legitimate users get: the admin listing users and
user-a reading their own order. Both must stay 200, or the fix broke the feature.
"""
import contextlib
import io
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

work, ids = sys.argv[1], sys.argv[2].split(",")
root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(root, "scripts"))
os.chdir(work)
import haetae  # noqa: E402

with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
base = f"http://127.0.0.1:{port}"


def status(path, token):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0


proc = subprocess.Popen([sys.executable, "app.py", f"--port={port}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.1)
    os.environ.update(HAETAE_BASE_URL=base, HAETAE_TOKEN_USER_A="user-a")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        haetae.main(["repro", "--lang", "en"])
        haetae.main(["verify", "--lang", "en"])
    fs = {f["id"]: f for f in haetae.load()["findings"]}
    out = [f"{i}={(fs[i].get('verified') or {}).get('result', 'none')}" for i in ids]
    out += [f"admin={status('/api/admin/users', 'admin')}", f"owner={status('/api/orders/1', 'user-a')}"]
    print(" ".join(out))
finally:
    proc.terminate()
    proc.wait(5)
