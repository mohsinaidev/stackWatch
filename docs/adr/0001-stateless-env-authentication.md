# ADR 0001: Stateless `.env` authentication with zero auth database tables

- Status: Accepted
- Scope: `src/stackwatch/core/auth.py`, `src/stackwatch/web/app.py`, `src/stackwatch/storage/db.py`

## Context

stackWatch is meant for one owner running a small monitor on a laptop or private host. Putting user accounts, password hashes, and session rows in SQLite adds account-management routes, schema migrations, and extra credential risk if a database backup gets copied.

## Decision

Keep `.env` (or process environment variables) as the only place where login credentials live:

1. `ADMIN_USERNAME` and a salted `scrypt` digest (`ADMIN_PASSWORD_HASH`, `N=16384`, `r=8`, `p=1`, `dklen=32`) are checked in constant time with `hmac.compare_digest`.
2. Logged-in sessions live in a signed `sw_session` cookie containing a small JSON payload (`u`, `v`, `c`, `exp`) authenticated with HMAC-SHA256 using `SESSION_SECRET`.
3. `AUTH_CONFIG_VERSION` (`v`) is verified on every request. Bumping it logs out every active session right away without needing a session table.
4. CSRF tokens (`c`) travel inside the signed cookie and are checked on every state-changing request alongside `Host` and `Origin` validation.

## Consequences

- SQLite has no `users` or `sessions` tables, so database backups never hold owner login credentials.
- Rotating `SESSION_SECRET` or bumping `AUTH_CONFIG_VERSION` revokes all active logins at once on restart.
- Browser logout clears the cookie on that device, while server-side forced revocation is global (by bumping `AUTH_CONFIG_VERSION`) and applies to all sessions together.
- Multi-user accounts and role-based access control are intentionally out of scope.
