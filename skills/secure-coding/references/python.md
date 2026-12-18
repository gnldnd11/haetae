# Python

## Injection

```python
# Bad
cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
subprocess.run(f"ffmpeg -i {name} out.mp4", shell=True)

# Good
cur.execute("SELECT * FROM users WHERE id = %s AND org_id = %s", (user_id, org_id))
subprocess.run(["ffmpeg", "-i", safe_name, "out.mp4"], check=True)
```

- Never `eval`, `exec`, or `pickle.loads` on untrusted data. Use `json` or `yaml.safe_load`.
- Jinja2: keep autoescape on. Never render a template string that came from a user (`Template(user_text)`).
- ORM raw SQL (`text()`, `.raw()`, `.extra()`) needs bound parameters too.

## Paths

```python
base = Path(UPLOAD_ROOT).resolve()
target = (base / name).resolve()
if not target.is_relative_to(base):
    raise PermissionError
```

## Web frameworks

- Django: keep `DEBUG = False` in production, set `ALLOWED_HOSTS`, keep CSRF middleware on. Filter querysets by owner: `Doc.objects.get(pk=pk, owner=request.user)`.
- FastAPI / Flask: add auth as a dependency or decorator on every route, then check object ownership inside.
- Use Pydantic models with explicit fields for input. Do not `**request.json` into a model.

## Crypto and secrets

- Tokens: `secrets.token_urlsafe()`, never `random`.
- Passwords: `argon2-cffi` or `bcrypt`.
- `requests`: never `verify=False`. Always set `timeout=`.
- Read secrets from `os.environ`. Keep `.env` out of git.

## XML

- Use `defusedxml` for untrusted XML.
