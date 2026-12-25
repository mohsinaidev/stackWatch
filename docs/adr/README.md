# Architecture decision records

The main design choices in stackWatch, why they were made, and what they cost.

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-stateless-env-authentication.md) | Stateless `.env` login with signed cookies and no auth tables | Accepted |
| [0002](0002-singleton-flock-supervisor-and-sqlite-outbox.md) | One Gunicorn `gthread` worker with an `flock` lock and a SQLite outbox | Accepted |
| [0003](0003-allowlisted-ssh-and-local-docker-templates.md) | Fixed read-only command templates with validated, quoted arguments and strict host key checking | Accepted |
| [0004](0004-data-only-fcm-and-bounded-local-ai-triage.md) | Data-only FCM payloads, accurate delivery states, and AI triage after push | Accepted |
| [0005](0005-three-day-raw-retention-and-permanent-archives.md) | Three-day raw retention, permanent deterministic archives, and optional AI review | Accepted |

Status values:

- `Accepted`: in use in the codebase.
- `Proposed`: designed and reviewed, not yet implemented in the codebase.
- `Deprecated`: kept for history; do not build on it.
- `Superseded`: replaced by a later ADR.
