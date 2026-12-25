# stackWatch documentation

stackWatch is a small utility for catching server crashes and outages early over read-only SSH (or local Docker) and sending alerts to your phone, without running a full Grafana, Prometheus, or Datadog stack. Use the guides below to understand how it works, configure it, run it in production, or change the code.

## Reading guide

| Document | What it covers | Who it helps |
| --- | --- | --- |
| [Architecture](architecture.md) | Package layout, single-worker locking, SQLite tables, alert rules, and uptime math | Engineers reading or changing the codebase |
| [Configuration reference](configuration.md) | Environment variable precedence, startup checks, safe identifier regexes, and every setting with defaults | Operators setting up local or remote servers |
| [Operations runbook](operations.md) | Systemd setup, read-only remote SSH config, HTTPS and iPhone push setup, and troubleshooting playbooks | Operators deploying and maintaining stackWatch |
| [HTTP API and CLI reference](api-and-cli.md) | `stackwatch` CLI commands, public and logged-in routes, cookie/CSRF/CSP rules, and JSON schemas | Developers working with or reviewing the web and CLI surfaces |
| [Development and testing](development.md) | Local setup, `Makefile` targets, offline test doubles, CI workflows, and checklists for adding rules or collectors | Contributors extending or testing stackWatch |
| [Releasing](releasing.md) | Automated `release-please` workflow, Conventional Commits mapping, GitHub Releases, and build artifact verification | Maintainers cutting or verifying releases |
| [Architecture decision records](adr/README.md) | Why auth, concurrency, SSH templates, push delivery, and AI triage work the way they do | Reviewers evaluating design trade-offs |

## Repository-level documents

- [CHANGELOG.md](../CHANGELOG.md): Release history automatically updated by `release-please` when Conventional Commits land on `main`.
- [SECURITY.md](../SECURITY.md): Supported versions, threat model, and vulnerability reporting instructions.
