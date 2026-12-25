# RAM Sizing and 24/7 Memory Benchmark

This document records the measured RAM footprint of stackWatch in an isolated environment and establishes a factual minimum RAM specification for continuous 24/7 operation.

## Summary: Minimum RAM for 24/7 Operation

| Deployment Scope | Measured App Peak (Zero Swap) | Minimum Service / Container Limit (`MemoryMax`) | Minimum Host / VM RAM (24/7) | Notes |
| --- | --- | --- | --- | --- |
| **Core stackWatch — SSH monitoring (`LLM_ENABLED=false`)** | **54.6 MiB** normal / **109.1 MiB** 4-way concurrent login burst (+ ~7.4–15 MiB `ssh` spike) | **192 MiB** (hard floor **112 MiB** for 4-way bursts; **64 MiB** for single-user only) | **512 MiB** | Includes ~100–150 MiB Linux OS headroom + SQLite page cache + zero-swap safety margin |
| **+ Local Docker monitoring (`LOCAL_ENABLED=true`)** | **109.1 MiB** + **~33 MiB** sequential `docker` CLI spike | **256 MiB** (stackWatch service only) | **1 GiB+** | Host RAM must also cover the Docker daemon and all monitored containers |
| **+ Local AI triage (`LLM_ENABLED=true`, `agy`/`codex`)** | **109.1 MiB** + **~150–400+ MiB** transient vendor CLI spike | **512–768 MiB** | **1–2 GiB** | Disabled by default; runs sequentially on the supervisor thread (up to 45 s per incident, 20 calls/day) |

**Bottom line:** To run stackWatch reliably **24/7 without swap** on a Linux host monitoring remote servers over SSH (`LLM_ENABLED=false`), allocate at least **192–256 MiB** to the stackWatch service/container and **512 MiB total RAM** to the VM or single-board computer.

---

## Isolated Benchmark Environment

All measurements were produced using [scripts/benchmark_memory.py](../scripts/benchmark_memory.py) (`make benchmark-ram`), which runs the real production stack in a completely separate environment without touching `./.env`, `./state/`, `./certs/`, or port `8443`:

- **Process stack:** Real Gunicorn using [gunicorn.conf.py](../gunicorn.conf.py) (`workers = 1`, `worker_class = "gthread"`, `threads = 4`, TLS enabled) + `MonitoringSupervisor` background daemon thread + SQLite in WAL mode.
- **Isolation:** Dedicated ephemeral working directory with freshly generated TLS certs, isolated `.env`, isolated `state/stackwatch.sqlite3`, isolated `state/supervisor.lock`, and an ephemeral `127.0.0.1` port.
- **Kernel accounting:** Launched as a transient `systemd --user` cgroup v2 unit with `MemoryAccounting=yes`, `MemorySwapMax=0` (strictly zero swap), and `OOMPolicy=kill`. The benchmark client and local mock HTTP health target run outside the cgroup, so only Gunicorn master, worker, and any child processes are billed.
- **30-day steady-state dataset:** Seeded with **88,400** `availability_observations` (full 24 hours at 30 s intervals for yesterday across 2 environments + 28 days at 60 s intervals + 2,000 expired rows), **11,000** `normalized_events` (including 1,000 expired), **1,000** `docker_events`, and **150** `incidents` (**13.82 MiB** SQLite database on disk).
- **Host baseline:** Ubuntu Linux, kernel cgroups v2, `systemd 255.4`, Python `3.13.11`, measured on `2026-12-25`.

### Re-running the Benchmark

```bash
make benchmark-ram
# Or with custom soak time, cgroup caps, and JSON output:
uv run python scripts/benchmark_memory.py \
  --soak-seconds 60 \
  --caps 48,64,80,96,112,128,160,192,256 \
  --json-out state/ram-benchmark.json
```

---

## Phase-by-Phase Memory Profile

Measured across the complete operational lifecycle inside an unconstrained cgroup (`MemorySwapMax=0`):

| Phase | Master RSS | Worker RSS | Total PSS | Cgroup Current | Cgroup Peak | Cgroup Anon | Cgroup File | SQLite Disk |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Cold boot & idle (`/healthz` ready) | 27.08 MiB | 42.18 MiB | 45.03 MiB | 37.80 MiB | 38.69 MiB | 37.07 MiB | 0.21 MiB | 0.21 MiB |
| 2. After live HTTP monitoring cycles | 27.08 MiB | 42.23 MiB | 42.49 MiB | 38.22 MiB | 38.75 MiB | 37.12 MiB | 0.21 MiB | 0.21 MiB |
| 3. After single login (`scrypt`) & API reads | 27.08 MiB | 42.61 MiB | 42.92 MiB | 38.81 MiB | **54.59 MiB** | 37.50 MiB | 0.21 MiB | 0.21 MiB |
| 4. After 30-day DB prune & 24h daily report | 27.08 MiB | 47.02 MiB | 47.13 MiB | 42.68 MiB | **54.59 MiB** | 41.93 MiB | 0.23 MiB | 13.82 MiB |
| 5. After 4-way concurrent `scrypt` login burst | 27.08 MiB | 111.28 MiB | 111.40 MiB | 108.68 MiB | **108.68 MiB** | 106.20 MiB | 0.23 MiB | 13.82 MiB |
| 6. After 60 s sustained soak (195 HTTP reqs + live cycles) | 27.08 MiB | 111.29 MiB | 110.79 MiB | 107.22 MiB | **109.12 MiB** | 106.22 MiB | 0.23 MiB | 13.82 MiB |

### Key Findings from the Profile

1. **Idle and normal monitoring footprint is ~43–47 MiB PSS (~38–43 MiB cgroup current).** Gunicorn master + 1 worker share read-only Python/library pages (Total PSS is much lower than Master RSS + Worker RSS).
2. **Single login spikes transiently to 54.59 MiB and drops back.** [src/core/auth/password.py](../src/core/auth/password.py) uses `scrypt` with `N=16384, r=8, p=1`, which allocates `128 * N * r = 16 MiB` per verification. After a single verification, `Cgroup Current` returns to `38.81 MiB`.
3. **30-day retention pruning and 24-hour daily digest generation add only ~4 MiB.** Even with ~100,000 rows (`13.82 MiB` on disk), generating yesterday's full HTML + plain-text report and running `Database.prune_retention()` stays at `42.68 MiB` current and never exceeds the `54.59 MiB` single-login peak.
4. **The true RAM ceiling is driven by concurrent `scrypt` logins (`threads = 4`).** Firing 4 simultaneous `POST /login` requests allocates `4 × 16 MiB = 64 MiB` concurrently, pushing `Cgroup Peak` to **109.12 MiB**, after which glibc retains the worker thread arenas (~107–111 MiB steady state).
5. **Flat memory curve under sustained load (no leak).** Across the 60-second soak (195 authenticated HTTP requests plus live 10-second supervisor cycles), Total PSS moved from **111.40 MiB to 110.79 MiB** (`-0.61 MiB` delta; `Cgroup Current` stayed at `107.22 MiB`).

---

## Hard Kernel Cgroup v2 Limit Verification (`MemoryMax`, Zero Swap)

To verify the exact failure boundary rather than relying on estimates, the isolated Gunicorn service was run under progressively tighter Linux cgroup v2 `MemoryMax` limits with `MemorySwapMax=0`. Each cap was tested against two workloads:

1. **Standard 24/7 workload:** Cold boot -> live supervisor cycles -> single `scrypt` login -> 30-day SQLite dataset -> 24-hour daily report generation (`POST /api/v1/notifications/reports`) -> uptime API read.
2. **4-way concurrent login burst:** Four parallel `POST /login` requests saturating all 4 Gunicorn threads simultaneously.

| `MemoryMax` (0 Swap) | Standard 24/7 Workload | 4-Way Concurrent Login Burst | systemd `Result` | Observed Cgroup Peak | Outcome |
| ---: | :---: | :---: | --- | ---: | --- |
| **48 MiB** | FAIL | FAIL | `oom-kill` | 35.87 MiB | Kernel OOM-killed during standard workload (unusable) |
| **64 MiB** | **PASS** | FAIL | `oom-kill` | 54.78 MiB | Standard 24/7 workload passed; OOM-killed under 4x login burst |
| **80 MiB** | **PASS** | FAIL | `oom-kill` | 54.48 MiB | Standard 24/7 workload passed; OOM-killed under 4x login burst |
| **96 MiB** | **PASS** | FAIL | `oom-kill` | 54.30 MiB | Standard 24/7 workload passed; OOM-killed under 4x login burst |
| **112 MiB** | **PASS** | **PASS** | `success` | 106.71 MiB | Passed full 30-day report workload and 4-way concurrent login burst |
| **128 MiB** | **PASS** | **PASS** | `success` | 106.68 MiB | Passed with ~21 MiB headroom |
| **160 MiB** | **PASS** | **PASS** | `success` | 106.52 MiB | Passed with ~53 MiB headroom |
| **192 MiB** | **PASS** | **PASS** | `success` | 106.46 MiB | Passed with ~85 MiB headroom |
| **256 MiB** | **PASS** | **PASS** | `success` | 106.78 MiB | Passed with ~149 MiB headroom |

### Empirical Floor

- **Absolute single-owner floor (no concurrent logins, no collector subprocesses):** **64 MiB** passes boot, monitoring, login, 30-day DB, and daily report, while **48 MiB** OOM-kills.
- **Absolute full-concurrency floor (matches `gunicorn.conf.py` `threads = 4`):** **112 MiB** passes everything cleanly, while **96 MiB** OOM-kills during the 4-way `scrypt` burst.

---

## Collector Subprocess Overhead

The supervisor runs collector subprocesses sequentially (one environment/service at a time) with stdout capped at `MAX_LOG_BYTES_PER_BATCH` (256 KiB) and stderr capped at 32 KiB ([src/collectors/ssh.py](../src/collectors/ssh.py)). Measured standalone subprocess Max RSS via `/usr/bin/time -f %M`:

| Collector Subprocess | Measured Max RSS | Budgeted Spike |
| --- | ---: | ---: |
| OpenSSH client (`ssh -V`) | **7.41 MiB** (7,584 KiB) | ~10–15 MiB during active SSH session |
| Local Docker CLI (`docker ps`) | **33.00 MiB** (33,788 KiB) | ~35 MiB per sequential call |
| Local Docker stats (`docker stats --no-stream`) | **30.80 MiB** (31,544 KiB) | ~35 MiB per sequential call |
| Optional AI CLI (`LLM_ENABLED=true`: `agy` / `codex`) | Vendor-dependent | ~150–400+ MiB transient spike while running |

---

## Architectural Reasons Memory Stays Bounded 24/7

1. **Single worker:** [gunicorn.conf.py](../gunicorn.conf.py) pins `workers = 1` (`gthread`, `threads = 4`), preventing multi-worker RAM multiplication.
2. **Short-lived SQLite connections:** [src/storage/db.py](../src/storage/db.py) opens and closes SQLite connections per operation, avoiding long-lived per-connection page caches, and calls `prune_retention(RETENTION_DAYS)` every cycle.
3. **Strict I/O caps:** Incoming HTTP bodies are capped at 256 KiB ([config/app.py](../config/app.py)), and collector subprocess outputs are capped at 256 KiB stdout / 32 KiB stderr ([src/collectors/ssh.py](../src/collectors/ssh.py)).
4. **Known minor in-memory state:** `LoginThrottle._failures` ([src/core/auth/throttle.py](../src/core/auth/throttle.py)) and `RateLimiter._hits` ([config/extensions.py](../config/extensions.py)) store recent timestamps in memory. On a single-owner private/LAN deployment this stays under a few kilobytes; if exposed to the public internet under continuous distributed brute-forcing over months, `LoginThrottle._failures` can accumulate distinct source IP keys until restarted.

---

## Verified Colima + Docker Runtime Measurements

In addition to the host systemd cgroup v2 benchmark above, the containerized runtime (`make setup` / `make colima-up` using [Dockerfile](../Dockerfile), [docker-compose.yml](../docker-compose.yml), and [scripts/colima_env.sh](../scripts/colima_env.sh)) was verified end-to-end inside a dedicated Colima profile (`--profile stackwatch`):

| Component | Configuration | Verified Result |
| --- | --- | --- |
| **Colima VM (`colima-stackwatch`)** | `1` CPU, `1 GiB` RAM, `10 GiB` disk, Docker `29.5.2`, `autoActivate: false` | Boots cleanly without altering the user's `default` Colima profile |
| **Container RAM cap** | `mem_limit: 256m`, `memswap_limit: 256m` (zero swap) | `Memory=268435456`, `MemorySwap=268435456` enforced by Docker |
| **Live steady-state usage** | Gunicorn (`workers=1`, `threads=4`) + supervisor cycle + TLS | **50.95 MiB / 256 MiB** (`19.90%`), CPU `0.05%` |
| **Post-`scrypt` login usage** | `POST /login` -> `GET /` -> `GET /api/v1/monitoring/heartbeats` | **51.06 MiB / 256 MiB** (`19.94%`), `status=idle`, `Collection cycle completed.` |
| **Non-root & independent SSH** | `deploy/docker-entrypoint.sh` stages host `~/.ssh` read-only -> `/home/stackwatch/.ssh` (`0700`/`0600`) | Runs as `stackwatch` (`uid=1000`) with `OpenSSH_10.0p2` ready for any remote SSH server |

---

## Factual Sizing Formula (24/7 Justification)

For a dedicated Linux host running stackWatch 24/7 (`LLM_ENABLED=false`, remote SSH monitoring, zero swap):

```text
  109.1 MiB   Measured worst-case app peak (Gunicorn + 30-day DB + daily report + 4x concurrent scrypt)
+  15.0 MiB   Sequential OpenSSH collector subprocess spike
+  35.0 MiB   SQLite WAL / TLS / FCM / SMTP / allocator headroom
-----------
= 159.1 MiB   Worst-case stackWatch service budget  -->  Set systemd/container MemoryMax >= 192–256 MiB

+ 150.0 MiB   Minimal Linux OS (kernel, systemd, sshd, journald, networking)
+ 150.0 MiB   OS page cache, package updates, and operational safety margin
-----------
= 459.1 MiB   Total dedicated host demand            -->  Minimum 512 MiB RAM host/VM for reliable 24/7 operation
```

If running stackWatch in systemd on a shared host, you can optionally enforce a generous hard ceiling in [deploy/stackwatch.service](../deploy/stackwatch.service):

```ini
MemoryAccounting=yes
MemoryHigh=192M
MemoryMax=256M
```
