# Architecture decision records

Major design choices in stackWatch, why we made them, and the trade-offs we accepted.

## Index

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-stateless-env-authentication.md) | Stateless `.env` authentication with signed cookies and zero auth DB tables | Accepted |
| [0002](0002-singleton-flock-supervisor-and-sqlite-outbox.md) | Single Gunicorn `gthread` worker with OS `flock` lock and SQLite WAL outbox | Accepted |
| [0003](0003-allowlisted-ssh-and-local-docker-templates.md) | Fixed read-only command templates with `shell=False` and strict host-key checks | Accepted |
| [0004](0004-data-only-fcm-and-bounded-local-ai-triage.md) | Data-only FCM payloads, honest delivery states, and post-push read-only AI triage | Accepted |

## Status definitions

- `Accepted`: active choice implemented in the codebase.
- `Deprecated`: kept for history; do not build on it.
- `Superseded`: replaced by a newer numbered ADR.
