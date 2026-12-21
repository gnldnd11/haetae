---
name: secure-coding
description: Secure coding rules to apply WHILE writing code, before any review. Covers authorization at every function, object-level access checks (IDOR), injection (SQL, command, path, XSS, SSRF), file upload, secrets, crypto, error handling, logging and dependencies, with language notes for Java/Spring, JavaScript/TypeScript/React/Node and Python. Use whenever writing or changing code that handles requests, user input, files, auth, money, personal data or external calls. Aligned with OWASP Top 10 2025 and the KISA 49 weaknesses.
---

# Secure coding

Apply these while you write. A review that finds the bug later costs more than not writing it.
Load the language file you need: [Java / Spring](references/java-spring.md), [JavaScript / TypeScript / React / Node](references/javascript.md), [Python](references/python.md).
For LLM, RAG, MCP or agent features also use the `ai-app-security` skill.

## The ten rules

| # | Rule | Stops | Standard |
|---|---|---|---|
| 1 | **Check authorization on the server for every function**, not only in the menu or the UI. Create, update, delete, approve, grant, issue, export each check the role | Privilege escalation | K2-02, A01, API5 |
| 2 | **Check ownership of every object** loaded by an ID from the request. Put the caller's user, tenant or organization in the query's WHERE, not in an `if` after loading | IDOR | K2-02, A01, API1 |
| 3 | **Never build queries, commands or paths by concatenating input.** Bind parameters. Allow-list column names for sort. Pass argv arrays, never a shell string. Resolve paths and confirm they stay under the allowed root | Injection, traversal | K1-01, K1-03, K1-05, A05 |
| 4 | **Set server-owned fields on the server.** Owner, organization, role, status, price, approval state are never read from the request body | Mass assignment | A01, API3 |
| 5 | **Validate on the server** with an allow-list: type, length, range, format, enum. Client checks are UX only | Bad input | K1-15 |
| 6 | **Encode output for its context** (HTML, attribute, URL, JS, SQL, shell). Never render user or model HTML without a sanitizer | XSS | K1-04, A05 |
| 7 | **Keep secrets out of code, logs, comments, errors and responses.** Read them from the environment or a secret store. Mask tokens and personal data in logs | Leaks | K2-06, K2-13, K4-01 |
| 8 | **Use vetted crypto only.** Passwords: bcrypt, scrypt or Argon2. Random: CSPRNG. Encryption: AES-GCM, keys ≥ 128 bit (≥ 256 preferred). TLS verification stays on | Weak crypto | K2-04, K2-07, K2-08, K2-14, K2-11 |
| 9 | **Fail closed and say little.** Generic error to the client, detail to the log. No empty catch. Deny when the auth check throws | Info leak, bypass | K4-01..03, A10 |
| 10 | **Limit everything that costs**: login attempts and tries per one-time code (expire the code after a few), request rate, upload size, page size, LLM tokens, outbound calls | Brute force, DoS, cost spike | K2-16, API4, LLM10 |

## Before you finish a change, ask

- Which roles may call each new endpoint, and where in the code is that enforced?
- Can a user change an ID in the path or body and reach someone else's object?
- Does any value from the request reach SQL, a shell, a file path, a URL fetch, HTML or a template without binding, encoding or an allow-list?
- Does the response DTO contain anything the caller should not see (password hash, internal IDs of others, allowed IPs, keys)?
- Did you add a dependency? Is it maintained, pinned, and free of known CVEs?
- What gets logged? Would that log be safe to show an auditor?
- Does a dev server, debugger, admin console or local MCP server listen beyond `127.0.0.1`? `--host`, `0.0.0.0` and remote transports without auth let anyone on the network reach code that was never meant to be public. On loopback, check the Host header against DNS rebinding; beyond loopback that check is no auth.

## File upload checklist

- Allow-list extensions on the server, and check the content signature (magic bytes), not only the `Content-Type` header.
- Cap the size before reading the body, and cap what it decodes to as well: an image's pixel count, an archive's unpacked size and entry count. A small file can unpack into gigabytes.
- Store under a random name outside the web root. Keep the original name in the database only.
- On download, look the file up by ID with an ownership check. Never take a path from the request.
- Set `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.

## Outbound requests (SSRF)

- Allow-list hosts when you can. If the URL must come from a user, resolve it and reject private, loopback, link-local and metadata ranges (`10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16`, `::1`, `fc00::/7`).
- Do not follow redirects automatically. Re-check every hop if you must.
- Set connect and read timeouts.

## What this skill does not do

It does not replace a review. Use the `security-reviewer` agent for changes to auth, files, payments, permissions, AI features, and before a release.
