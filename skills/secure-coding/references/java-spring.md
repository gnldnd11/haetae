# Java / Spring Boot

## Authorization

```java
// Bad: role checked only by the menu. Anyone with a token can call it.
@PostMapping("/orgs/{orgId}/members")
public Res addMember(@PathVariable Long orgId, @RequestBody MemberReq req) { ... }

// Good: function-level check plus object-level scope.
@PreAuthorize("hasRole('ORG_ADMIN')")
@PostMapping("/orgs/{orgId}/members")
public Res addMember(@PathVariable Long orgId, @RequestBody MemberReq req, @AuthenticationPrincipal LoginUser me) {
    orgService.requireManagedBy(orgId, me.getId());   // throws 403 when not the caller's org
    ...
}
```

- Enable method security (`@EnableMethodSecurity`) and default to deny: `anyRequest().authenticated()` at the end of the filter chain, never `permitAll()`.
- Put scope in SQL: `WHERE id = #{id} AND org_id = #{loginOrgId}`. Loading first and comparing later is easy to forget on one path.

## MyBatis

- Use `#{}` always. `${}` inserts raw text.
- Dynamic sort column: map through `<choose>` with fixed values, never `${sort}` from the request.
- `LIKE`: `LIKE CONCAT('%', #{kw}, '%')` (or `'%' || #{kw} || '%'` on PostgreSQL), not `'%${kw}%'`.
- JPA: never concatenate into `createQuery`. Use parameters or the Criteria API.

## Request binding

- Bind to a request DTO that has only the fields the client may set. Never bind straight to an entity (mass assignment).
- Add `@Valid` with constraints (`@Size`, `@Pattern`, `@Positive`) on the DTO.

## Files

```java
Path base = Paths.get(uploadRoot).toRealPath();
Path target = base.resolve(storedName).normalize();
if (!target.startsWith(base)) throw new ForbiddenException();
```

## Crypto and secrets

- Passwords: `BCryptPasswordEncoder` or `Argon2PasswordEncoder`. Never `MessageDigest` SHA-256 alone.
- Random tokens: `SecureRandom`, not `Random` or `Math.random()`.
- `@Value("${app.secret}")` from env or a secret store. No literal in `application.yml` committed to git.

## Errors and logs

- A `@RestControllerAdvice` returns a generic message and an error code. Stack traces never reach the body. Set `server.error.include-stacktrace=never` and `include-message=never` in production.
- Do not log request bodies of auth endpoints. Mask tokens: show the first 4 characters only.

## XML and deserialization

- Disable DTDs: `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`.
- Never `ObjectInputStream.readObject()` on untrusted data. For Jackson, do not enable default typing.

## Actuator

- Expose only `health` and `info` publicly. `env`, `heapdump`, `configprops` leak secrets.
