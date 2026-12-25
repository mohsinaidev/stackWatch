# ADR 0001: Stateless `.env` authentication with no auth tables

- Status: Accepted
- Scope: `src/core/auth.py`, `src/web/app.py`, `src/storage/db.py`

## Context

stackWatch has one owner, running it on a laptop or a private host. Keeping accounts, password hashes, and sessions in SQLite would mean account management routes, schema migrations, and login secrets inside every database backup, none of which a single user needs.

## Decision

Login credentials live only in `.env` or the process environment.

1. `ADMIN_USERNAME` and a salted `scrypt` hash (`ADMIN_PASSWORD_HASH`, `N=16384`, `r=8`, `p=1`, `dklen=32`) are compared with `hmac.compare_digest`.
2. A session is a signed `sw_session` cookie holding a small JSON payload (`u`, `v`, `c`, `exp`), authenticated with HMAC-SHA256 using `SESSION_SECRET`.
3. Every request checks the cookie's `v` against `AUTH_CONFIG_VERSION`. Settings are loaded at startup, so changing the value and restarting invalidates every session without a session table.
4. The CSRF token (`c`) is inside the signed cookie and is required on authenticated state-changing endpoints. `Host` is always checked, and `Origin` is checked when the browser sends it.

## Consequences

- SQLite has no `users` or `sessions` tables, so a database backup does not contain login credentials.
- Rotating `SESSION_SECRET` or changing `AUTH_CONFIG_VERSION`, followed by a restart, signs out everyone at once.
- There is no way to revoke one session on the server. Logout deletes the cookie in that browser only; a copied cookie stays valid until it expires (12 hours by default) or the version changes.
- Login throttling is kept in memory, which works because there is exactly one worker, and it resets on restart.
- Multiple users and roles are out of scope.

## Enrollment extension

Automatic enrollment closure (`ENROLLMENT_AUTO_CLOSE=true`) adds one optional SQLite
policy row with a session generation. Cookie versions combine `AUTH_CONFIG_VERSION`
with that generation, so closure or explicit reopening invalidates older cookies
without a restart. There is still no per-session table; owner credentials remain in
environment configuration. Domain user/role records now exist for metadata, and are
not login principals. See [operations](../operations.md#one-device-enrollment-then-laptop-only-access-native-gunicorn).
