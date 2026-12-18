# Security review checklist

Copy into a pull request or a review note. Tick what you checked, write "n/a" for what does not apply.

## Authorization
- [ ] Every new or changed endpoint checks the caller's role on the server (K2-02, A01, API5)
- [ ] Every object loaded by ID is scoped to the caller's user, tenant or org in the query (K2-02, API1)
- [ ] Server-owned fields (owner, org, role, status, price) are not taken from the request (API3)
- [ ] Sensitive account actions re-authenticate

## Input and output
- [ ] Queries use bound parameters; dynamic identifiers come from an allow-list (K1-01)
- [ ] No shell strings built from input; argv arrays only (K1-05)
- [ ] File paths from input are resolved and contained in the allowed root (K1-03)
- [ ] Output is encoded for its context; rich HTML is sanitized (K1-04)
- [ ] Uploads: extension allow-list, signature check, size cap, random stored name (K1-06)
- [ ] Outbound URLs: allow-list or private-range block, no automatic redirects, timeouts (K1-12)
- [ ] Server-side validation exists for every field the client validates (K1-15)

## Secrets, errors, crypto
- [ ] No secrets in code, config in git, comments, logs or responses (K2-06, K2-13)
- [ ] Error responses are generic; details go to logs only (K4-01)
- [ ] Passwords hashed with bcrypt, scrypt or Argon2; tokens from a CSPRNG (K2-08, K2-14)
- [ ] TLS verification is on (K2-11)
- [ ] Login, OTP and reset are rate-limited (K2-16)

## AI features (if any)
- [ ] Untrusted content is kept apart from instructions (LLM01)
- [ ] Model output is encoded or validated before use (LLM05)
- [ ] Tools are minimal and run with the end user's permissions (LLM06, ASI03)
- [ ] Irreversible actions need human approval
- [ ] No secrets or authorization rules in prompts (LLM07)
- [ ] Retrieval is filtered by tenant before ranking (LLM08)
- [ ] Per-user limits on tokens, calls, loop steps and spend (LLM10)

## Supply chain and config
- [ ] New dependencies reviewed: name, maintainer, pinned version, known CVEs (A03)
- [ ] No debug endpoints, verbose errors or permissive CORS left on (K6-02, A02)
- [ ] Security-relevant events are logged without secrets (A09)
