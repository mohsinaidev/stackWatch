# stackWatch documentation

stackWatch watches a few servers over read-only SSH (or local Docker) and sends crash and outage alerts to your phone. These guides explain how it works, how to configure and run it, and how to change it.

| Document | What it covers | Who it is for |
| --- | --- | --- |
| [Architecture](architecture.md) | Package layout, the single-worker lock, SQLite tables, alert rules, and uptime math | Anyone reading or changing the code |
| [Configuration reference](configuration.md) | Where settings come from, startup validation, identifier regexes, and every variable with its default | Operators setting up a monitor |
| [Operations runbook](operations.md) | systemd, restricting the SSH key on target servers, HTTPS and iPhone push, and troubleshooting | Operators running stackWatch |
| [Read-only SSH requirement](ssh-read-only.md) | Required target-side restrictions, wrapper contract and manual verification | Operators preparing remote targets |
| [SSH key isolation enhancement](ssh-isolation.md) | One selected key-file mount, explicit connection data, upgrade steps and the exact container boundary | Operators configuring SSH access |
| [RAM sizing and benchmark](ram-sizing.md) | Isolated cgroup v2 RAM measurements, OOM cap verification, and factual 24/7 sizing justification | Operators choosing host or container RAM |
| [HTTP API and CLI reference](api-and-cli.md) | Setup and enrollment CLI commands, routes, cookie, CSRF, and CSP rules, and JSON shapes | Developers working on the web or CLI code |
| [Development and testing](development.md) | Local setup, `Makefile` targets, test doubles, CI, and checklists for new rules and collectors | Contributors |
| [Releasing](releasing.md) | The release-please flow, commit prefixes, GitHub Releases, and checking build artifacts | Maintainers |
| [Architecture decision records](adr/README.md) | Why auth, concurrency, SSH templates, push delivery, AI triage, and planned retention archives are designed the way they are | Reviewers weighing the trade-offs |

Repository-level files:

- [CHANGELOG.md](../CHANGELOG.md): release history, written by release-please from Conventional Commits on `main`.
- [SECURITY.md](../SECURITY.md): supported versions, threat model, and how to report a vulnerability.
- [VERIFICATION.md](../VERIFICATION.md): automated check results and the manual checks still needed on real hardware.

- [Durable Docker lifecycle history](event-history.md): optional host recorder, manual setup, replay checkpoints and explicit history gaps.
