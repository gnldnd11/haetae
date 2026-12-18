# JavaScript / TypeScript / React / Node

## React and the browser

- Avoid `dangerouslySetInnerHTML`. If you must render HTML (rich text, markdown, LLM output), sanitize with DOMPurify first.
- `href` and `src` from user data: allow `https:` and `mailto:` only. `javascript:` URLs run code.
- Never put tokens in `localStorage` if you can use an `HttpOnly; Secure; SameSite` cookie instead.
- Hiding a button is not authorization. The server must check again.
- No secrets in the bundle. Anything in `REACT_APP_*`, `VITE_*`, `NEXT_PUBLIC_*` is public.

## Node / Express

```js
// Bad
db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
exec(`convert ${req.query.file} out.png`);

// Good
db.query('SELECT * FROM users WHERE id = $1 AND org_id = $2', [req.params.id, req.user.orgId]);
execFile('convert', [safeName, 'out.png']);
```

- Use `helmet()` and a strict CORS allow-list. Never `origin: '*'` with credentials.
- Prototype pollution: do not deep-merge request JSON into objects. Reject `__proto__`, `constructor`, `prototype` keys.
- Path: `path.resolve(root, name)` then check `startsWith(root + path.sep)`.
- Rate-limit login, signup, password reset and any LLM endpoint.
- `JSON.parse` on large bodies: set `express.json({ limit: '1mb' })`.

## JWT

- Pin the algorithm on verify (`algorithms: ['RS256']`). Reject `none`.
- Check `exp`, `aud`, `iss`. Keep access tokens short-lived.

## Dependencies

- Commit the lockfile. Use `npm ci` in CI.
- Run `npm audit --omit=dev` and review new packages: maintainer, downloads, install scripts.
- Watch for typosquats (`reqeusts`, `lodahs`).
