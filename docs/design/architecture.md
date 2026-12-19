# Design: telemt-panel v2, final revision after review

> English translation of [`design/architecture.ru.md`](architecture.ru.md) (the original, in Russian). Both describe the same reviewed design; if they ever disagree, fix both in the same change. Product UI strings stay in Russian on purpose.

This document is written in Russian, as the user requested. Identifiers, table names, module names and commands are left in English. The interface and messages to users are in Russian. The decisions from the "Decisions" section in `(internal planning notes)` are accepted as is and are not discussed here. Claims about telemt were checked against the v3.5.11 sources; the list of verified facts is in Appendix A.

---

## 0. Architecture invariants

1. **The single source of truth is the panel DB.** Nodes only execute. Synchronization is level-based: the desired state is compared with the observed state and brought into line. There are two safeguards:
   - the mass-change guard (§5.6);
   - safe mode after restoring from a backup (§13.2).
2. **The web process does not contact nodes and does not use SSH.** All external actions are performed by `mtpanel-worker`.
3. **Time is stored in UTC** as `INTEGER` unix seconds. The calendar is computed in `Europe/Moscow`. A new expiry is always 23:59:00 MSK of the chosen date. An import may preserve a non-standard moment, in which case the user has the `expiry_nonstandard` flag set.
4. **Every user exists on every node with the same secret.** Plus the system `_probe` user.
5. **Node config:**
   - `/etc/telemt/telemt.toml` is owned by root, is rendered by the panel, and telemt cannot write to it;
   - `/etc/telemt/access/access.toml` is written only by the telemt API.

   The panel **never** calls `PATCH /v1/config` or `POST /v1/system/reload`.
6. **Automation never deletes from a node a user who is not in the DB.** Unknown names raise an alert and require a manual decision.
7. **The data plane does not depend on the management tunnel.** telemt does not bind sockets to the AWG address, and the telemt unit does not depend on `awg-quick`.
8. **The device counter is a lower bound on the number of distinct network keys.** It is correct given correct TCP timeouts: telemt keepalive of 15 s, and on mirrors our parameters (§1.5). A polling failure produces an undercount but never inflates the number.

---

## 1. Topology

### 1.1 Diagram

```
                 Admin (OpenVPN egress IP /32)
                           │ 443/tcp  [GCP FW + nftables + Caddy remote_ip + app allowlist]
┌──────────────────────────▼──────── control VM (GCE e2-small, Debian 12, static external IP) ───────────┐
│ caddy ──unix socket──► mtpanel-web (uvicorn, /run/mtpanel-web/web.sock)               uid mtpanel       │
│ mtpanel-worker  (pollers, reconciler, expiry, outbox, alerting, jobs/SSH, admin bot)  uid mtpanel       │
│ mtpanel-ingest  (0.0.0.0:8081; nft: only awg0 from 10.66.0.200; no DB access)          uid mtpanel-ingest│
│ timers: mtpanel-backup (hourly, uid mtpanel) → mtpanel-upload (uid mtpanel-upload → GCS)                 │
│         mtpanel-hostconf (daily, root), mtpanel-hubcheck (daily+boot, root)                              │
│ SQLite WAL /var/lib/mtpanel/mtpanel.db · awg0 10.66.0.1/24 (AmneziaWG 2.0, manual)                       │
└───────┬──────────────────────────┬────────────────────────────────┬─────────────────────────────────────┘
        │AWG                       │AWG                             │AWG
  node-1 10.66.0.11          node-2 10.66.0.12                 probe-ru 10.66.0.200
  telemt :443 direct                                           mtpanel-probe.timer (30 min)
  telemt :8443 PROXY v2 ◄── mirror-1 (HAProxy/nginx; registered, not deployed)
  API 0.0.0.0:9091 (nft: lo + awg0 from 10.66.0.1; whitelist; auth_header)   mtpanel-probe-watch.timer (5 min)
  sshd (via AWG only): user mtpanel → sudo -n mtpanel-node (forced command)
  mtpanel-expire.timer (1 min, uid telemt) → 127.0.0.1:9091 POST /disable
```

### 1.2 Processes and permissions on the control VM

| Unit | uid | Launch | Notes |
|---|---|---|---|
| `mtpanel-web.service` | mtpanel | `uvicorn mtpanel.web.app:create_app --factory --uds /run/mtpanel-web/web.sock --workers 1` | No `--proxy-headers`. The client IP is taken by middleware from `X-Forwarded-For`, which Caddy overwrites (§11.1) |
| `mtpanel-worker.service` | mtpanel | `python -m mtpanel.worker` | A single instance (`fcntl` lock on `/run/mtpanel/worker.lock`), `Type=notify`, `WatchdogSec=60`. The admin bot (aiogram, long polling) runs inside it |
| `mtpanel-ingest.service` | mtpanel-ingest | `uvicorn mtpanel.ingest.app:create_app --factory --host 0.0.0.0 --port 8081` | No master key and no DB access. Exchange with the worker goes through files (§9.3). No `BindsTo=awg-quick` |
| `mtpanel-backup.timer/.service` | mtpanel | `mtpanel backup create` | Hourly, `Persistent=true`. On success: `OnSuccess=mtpanel-upload.service` |
| `mtpanel-upload.service` | mtpanel-upload | `deploy/control/upload.sh` (`gcloud storage cp`) | The only uid with access to the GCE metadata server. Only reads `*.age` |
| `mtpanel-hostconf.timer/.service` | root | tar `/etc/amnezia/amneziawg`, `/etc/mtpanel` (without `master.key`), `/etc/caddy` → zstd → age(pub) → `backups/` | Daily |
| `mtpanel-hubcheck.timer/.service` | root | `awg show awg0 allowed-ips` + `sysctl` forwarding → `/run/mtpanel-hubcheck/result.json` | Writes only boolean check results; there are no keys in the file |
| `mtpanel-notify-failure@.service` | root | `curl` to the Bot API: «юнит %i упал» (unit %i failed) | Referenced by all mtpanel units via `OnFailure=`. The token is in `/etc/mtpanel/failure-notify.env` (`0600 root`) |
| `caddy.service` | caddy | xcaddy + `caddy-dns/<провайдер>` (`<провайдер>` is the DNS provider placeholder) | `admin unix//run/caddy/admin.sock` |
| `awg-quick@awg0` | root | Configured manually | The panel does not touch the tunnel |
| `mtpanel-bot.service` (phase 2) | mtpanel-bot | `python -m mtpanel.bots.public` | No DB and no master key; works through RPC to the worker (§7.7) |
| `mtpanel-decode@.service` + `.socket` (phase 2) | DynamicUser | Re-encoding of receipts | `PrivateNetwork=yes`, `MemoryMax=512M`, `RuntimeMaxSec=20` |

**Common settings of the mtpanel units:**
- `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `UMask=0027`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallFilter=@system-service`;
- `Restart=always`, `RestartSec=5`, `StartLimitIntervalSec=0`, `OnFailure=mtpanel-notify-failure@%n.service`.

`LoadCredential=master.key:/etc/mtpanel/master.key` is given **only** to web and worker. Ingest gets `LoadCredential=probe-token:/etc/mtpanel/probe-token.sha256`.

**Memory limits (`MemoryMax`):** web 300M, worker 600M, ingest 150M.

**Directories** (`tmpfiles.d`, not `RuntimeDirectory=`):

| Path | Permissions | Contents |
|---|---|---|
| `/run/mtpanel` | `0750 mtpanel:mtpanel` | |
| `/run/mtpanel-web` | `0750 mtpanel:caddy` | web socket |
| `/var/lib/mtpanel` | `0750 mtpanel:mtpanel` | DB, `proofs/`, `releases/` |
| `/var/lib/mtpanel/backups` | `2750 mtpanel:mtpanel-upload`, files `0640` | backups |
| `/var/lib/mtpanel-ingest/inbox` | `2770 mtpanel-ingest:mtpanel` | |
| `/var/lib/mtpanel-ingest/targets` | `2750 mtpanel:mtpanel-ingest` | |

**CLI.** `/usr/local/bin/mtpanel` is a wrapper:

```
exec systemd-run --pipe --wait --quiet --collect -p User=mtpanel -p Group=mtpanel \
  -p LoadCredential=master.key:/etc/mtpanel/master.key -p ReadWritePaths=/var/lib/mtpanel \
  /opt/mtpanel/current/.venv/bin/python -m mtpanel.cli "$@"
```

The Python CLI refuses to run when `os.geteuid()==0`. This way, root-owned `-wal`/`-shm` files never appear.

### 1.3 Worker structure

A single asyncio process; supervised loops run inside a `TaskGroup`.

| Loop | Period | What it does |
|---|---|---|
| `poller.fast` | 60 s, aligned to the minute | `GET /v1/stats/users/active-ips`, `/v1/health`, `/v1/health/ready`, `/v1/system/info`. Result: devices, liveness, clock offset, `process_started_at` |
| `poller.full` | 5 min, and also on an external change of `revision` | `system/info` → `/v1/users` → `system/info` → `/v1/stats/summary`. Once an hour `/v1/security/posture` and `GET /v1/config` (read-only: `censorship.tls_domain(s)`) |
| `reconciler` | 2 s | User mutations (§5) |
| `expiry` | Until the nearest `expires_at`, but no longer than 60 s | Cut (§7.4) |
| `notify.planner` / `notify.sender` | 5 min / 5 s | Outbox (§8) |
| `alerting` | After each poll and after each probe run is parsed | Rules (§9.4) |
| `ingest.consume` | 10 s | Parses `inbox/*.json`. Once every 60 s it writes `targets.json`; its freshness serves as the heartbeat for probe-watch |
| `jobs` | Dispatcher every 2 s | Each job is a separate task. No more than 2 at a time, and one per node |
| `adminbot` | long polling | aiogram, §11.6 |
| `hostinfo` | 60 s | Free disk space, WAL size, the uploader's status file, `hubcheck/result.json`, Caddy certificate expiry |
| `deadman` | 5 min | Optional: ping `settings.monitoring.deadman_url` (`/fail` if any heartbeat is stale) |
| `daily` | 04:00 MSK (retention, rollups, `incremental_vacuum`, `wal_checkpoint(TRUNCATE)`), 10:00 MSK (digest) | The last completed day is stored in `settings['daily.last_day.<task>']`. Missed runs are caught up at startup |
| `release_watch` | once a day | A new telemt version → `release_available` notification |

- Loop heartbeats are kept in memory. `WATCHDOG=1` is sent only if all heartbeats are fresh. Once every 30 s a heartbeat is written to `settings['worker.heartbeat']`; if it is more than 2 minutes old, the web UI shows a banner.
- CPU-heavy work (sha256, tomlkit, rendering) is offloaded to `asyncio.to_thread`; otherwise `poller.fast` ticks would be skipped.
- Network `await`s are forbidden inside `write_tx()` (a runtime assert and a test).

### 1.4 Node (telemt host)

**Files and permissions:**

| Path | Owner and permissions | Written by |
|---|---|---|
| `/opt/telemt/versions/<ver>/telemt`, symlink `/opt/telemt/current` | `root 0755` | helper (3 versions are kept) |
| `/etc/telemt/` | `root:telemt 0750` | helper |
| `/etc/telemt/telemt.toml`, `telemt.toml.prev` | `root:telemt 0640` | helper (telemt only reads: `PATCH /v1/config` gets EACCES) |
| `/etc/telemt/telemt.toml.lock` | `telemt:telemt 0600`, created in advance | telemt API (flock) |
| `/etc/telemt/access/`, `access/access.toml` | `telemt:telemt 0700/0600` | telemt API (tmp + rename within that directory) |
| `/var/lib/telemt/` | `telemt:telemt 0700` | telemt (`WorkingDirectory`: tlsfront, cache, `proxy-secret`) |
| `/usr/local/sbin/mtpanel-node` | `root 0755` | bootstrap only |
| `/etc/mtpanel-node/nft.conf` | `root 0600` | helper |

**`telemt.service`:**
- `User=telemt`, `ExecStart=/opt/telemt/current/telemt /etc/telemt/telemt.toml`, `WorkingDirectory=/var/lib/telemt`;
- `Environment=RUST_LOG=info,telemt::links=off` (suppresses printing of links containing secrets on hot reload; `general.log_level` has no effect here);
- `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `LimitNOFILE=1048576`, `Restart=always`, `RestartSec=3`;
- `ProtectSystem=strict`, `ReadWritePaths=/etc/telemt/access /etc/telemt/telemt.toml.lock /var/lib/telemt`;
- `NoNewPrivileges=yes ProtectHome=yes PrivateTmp=yes PrivateDevices=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectKernelLogs=yes ProtectControlGroups=yes ProtectClock=yes RestrictNamespaces=yes RestrictRealtime=yes RestrictSUIDSGID=yes LockPersonality=yes MemoryDenyWriteExecute=yes SystemCallArchitectures=native SystemCallFilter=@system-service RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK UMask=0077`;
- **no** `After=`/`Requires=awg-quick@` whatsoever.

**Other node units:**
- `mtpanel-nft.service` (oneshot, `Before=telemt.service`): `nft -f /etc/mtpanel-node/nft.conf`. The `inet mtpanel` table starts with `table inet mtpanel {}; flush table inet mtpanel;`. We do not touch the shared `/etc/nftables.conf`.
- `mtpanel-expire.timer/.service` (`OnCalendar=*:*:05`, `User=telemt`): `mtpanel-node expire-sweep` (§7.4).
- Bootstrap installs `sudo python3-minimal nftables`, enables `systemd-timesyncd` and `journald.conf.d/mtpanel.conf` (`SystemMaxUse=1G`, `MaxRetentionSec=1month`).

**Node nftables** (input, `policy accept`). The table never filters port 22 or the AWG port, so you cannot lock yourself out:

```
tcp dport 9091 iifname != { "lo", "awg0" } drop
tcp dport 9091 iifname "awg0" ip saddr != 10.66.0.1 drop
tcp dport {mirror_port} ip saddr != { <mirror_source_ips> } drop     # only if mirrors exist
```

### 1.5 Mirror

The panel does not deploy the mirror; it generates an example config with backend `node.public_ipv4:8443` and PROXY v2. Mandatory parameters, so that stale connections do not keep an IP "active":

- **HAProxy:** `mode tcp`, `send-proxy-v2`, `option clitcpka`, `clitcpka-idle 30s`, `clitcpka-intvl 15s`, `clitcpka-cnt 4`, `timeout client 10m`, `timeout server 10m`, `timeout tunnel 10m`, `check-send-proxy`.
- **nginx stream:** `listen 443 so_keepalive=30s:15s:4`, `proxy_protocol on`, `proxy_timeout 10m`, `proxy_socket_keepalive on`.

### 1.6 Probe-VPS (Russia)

- The `probe/` package (venv, `httpx`, `cryptography`).
- `mtpanel-probe.timer`: `OnCalendar=*:00/30`, `RandomizedDelaySec=60`.
- `mtpanel-probe-watch.timer`: every 5 minutes, dead-man (§9.5).
- chrony or timesyncd is enabled: fake-TLS carries a timestamp, and telemt tolerates a skew of ±120 s.
- AWG: on the probe, `AllowedIPs = 10.66.0.1/32`. Before each target the agent checks the route (§9.2).

### 1.7 AWG requirements

This is documented in `docs/operations/` and verified by `hubcheck`/`selftest`:
- on the hub, each peer's `AllowedIPs` is exactly its own `/32`; on the nodes, the hub peer's is `10.66.0.1/32`;
- `net.ipv4.ip_forward=0` and `net.ipv6.conf.all.forwarding=0` on the hub, and no MASQUERADE;
- `MTU=1280` on all peers (AWG 2.0 padding and PMTU blackhole);
- `Endpoint` and `PersistentKeepalive=25` are set on the VM side, and the VM's external IP is reserved;
- userspace `amneziawg-go` is recommended, so that a kernel update does not bring the tunnel down. This does not affect the data plane (invariant 7).

---

## 2. Technology stack

| Task | Choice |
|---|---|
| Language | Python 3.12 via `uv`, `uv.lock` with hashes |
| Web | FastAPI ≥0.115 (`docs_url/openapi_url=None`), uvicorn, `python-multipart ≥0.0.18` |
| UI | Jinja2 (autoescape) + htmx 2.0 + Bootstrap 5.3 + uPlot 1.6, everything vendored into `static/vendor` with verified SHA hashes |
| ORM and migrations | SQLAlchemy 2.0 async + aiosqlite. Alembic with `render_as_batch=True`, **forward-only**: a pre-upgrade snapshot is taken before a migration, there is no downgrade |
| SQLite | WAL, `synchronous=NORMAL`, `busy_timeout=5000`, `foreign_keys=ON`, `trusted_schema=OFF`, `journal_size_limit=67108864`. `auto_vacuum=INCREMENTAL` is set when the DB is created. `connect_args={"isolation_level": None}` + a `begin` event → `BEGIN IMMEDIATE` in all processes |
| HTTP | httpx ≥0.27 (explicit timeouts, HTTP/1.1) |
| SSH | asyncssh ≥2.17, only `known_hosts=import_known_hosts(pinned)` |
| Bots | aiogram 3.x |
| Scheduler | Custom asyncio loop + the `jobs` table, FakeClock in tests |
| Passwords | argon2-cffi (Argon2id, t=3, m=64 MiB, p=2), hashing runs in `to_thread` under `Semaphore(1)` |
| Encryption | `cryptography` AES-256-GCM, format `v1|nonce12|ct+tag`, only for infrastructure secrets (§11.5) |
| TOML | tomlkit 0.13 (rendering, parsing legacy files) |
| Email | aiosmtplib 3 (`start_tls=True`, `validate_certs=True`), `EmailMessage(policy=SMTP)` |
| Dates | `zoneinfo` + `tzdata`, `python-dateutil` |
| Russian language | `mtpanel/i18n/ru.py` (`plural_ru`), Babel for `ru_RU` formats |
| QR | segno (SVG) |
| Backups | `VACUUM INTO` + zstandard + pyrage (age, public key). Upload via `gcloud storage cp` |
| Node helper | Python 3 stdlib, a single file |
| CLI | typer |
| Logs | stdlib logging → journald. The redaction filter is attached to the root handler |
| Quality | ruff, mypy (strict for `domain/`, `telemt/`), pytest 8, pytest-asyncio, hypothesis, time-machine, respx, pip-audit |
| Reverse proxy | Caddy ≥2.8 (xcaddy + `caddy-dns/<provider>`) |

---

## 3. Repository layout

```
telemt-panel/
├─ pyproject.toml, uv.lock, alembic.ini, README.md
├─ migrations/
├─ src/mtpanel/
│  ├─ config.py            # /etc/mtpanel/mtpanel.toml: base_url, allowed_admin_ips, awg_subnet, hub_awg_ip
│  ├─ crypto.py            # master key from CREDENTIALS_DIRECTORY, AESGCM
│  ├─ timeutil.py          # MSK, expiry_ts, expiry_date, add_period, msk_day, tick_floor
│  ├─ links.py             # build_links(secret, entry_points), parse_secret_from_tg_link
│  ├─ redact.py            # log/text redaction patterns (§11.5)
│  ├─ db/  engine.py (PRAGMAs, write_tx)  types.py  models/
│  ├─ domain/
│  │  ├─ desired.py        # desired(snapshot, now) — pure
│  │  ├─ diff.py           # plan_mutation(desired, observed) — pure
│  │  ├─ classify.py       # observed-vs-desired diff classes (expected/unexpected)
│  │  ├─ devices.py        # DeviceTracker — pure
│  │  ├─ traffic.py        # octet_delta — pure
│  │  ├─ guard.py          # mass-change guard, clock guard
│  │  ├─ users.py plans.py billing.py nodes.py entry_points.py reminders.py alerts_rules.py audit.py
│  │  └─ restore.py        # post-restore reconciliation
│  ├─ telemt/  client.py  models.py  render.py  releases.py
│  ├─ ssh/  conn.py  node_agent.py (helper source, single source of truth)  deploy.py  scripts.py
│  ├─ worker/  __main__.py supervisor.py scheduler.py poller.py reconciler.py expiry.py notifier.py
│  │           alerting.py jobs.py rollouts.py ingest_consume.py rollups.py retention.py digests.py
│  │           release_watch.py hostinfo.py adminbot.py
│  ├─ channels/  telegram.py (Bot API via httpx, plain text)  email.py
│  ├─ web/  app.py security.py deps.py forms.py routes/ templates/ static/
│  ├─ ingest/  app.py  schemas.py
│  ├─ rpc/  (phase 2) server.py (worker side, SO_PEERCRED)  client.py
│  ├─ bots/public/ (phase 2)
│  ├─ notify_templates/*.j2
│  ├─ importer/legacy.py  exporter/legacy.py
│  ├─ i18n/ru.py
│  └─ cli.py
├─ probe/  __main__.py fake_tls.py mtproto.py (optional L3) spool.py route.py watch.py
├─ deploy/
│  ├─ control/  systemd/*  tmpfiles.d/mtpanel.conf  Caddyfile  nftables.conf  upload.sh  hostconf.sh
│  │            hubcheck.sh  upgrade.sh  mtpanel.toml.example
│  ├─ node/  telemt.service.j2 telemt.toml.j2 access.toml.j2 bootstrap.sh.j2 install.sh.j2
│  │         legacy-shadow.sh.j2 cutover-node.sh.j2
│  ├─ probe/  mtpanel-probe.{service,timer} mtpanel-probe-watch.{service,timer} probe.toml.example
│  ├─ mirror/  haproxy.cfg.j2 nginx-stream.conf.j2
│  └─ telemt-releases.lock         # approved version → tar/bin sha256 for each asset
├─ tests/  unit/ integration/(fake_telemt/) contract/ docker/ e2e/ fixtures/legacy/
└─ docs/  architecture.md operations.md migration.md security.md
```

**UI screens** (the Russian label shown in the product is given in parentheses):
- Overview (Обзор) (live);
- Users (Пользователи);
- User card (Карточка пользователя): links and QR, expiry and history, payments, devices, per-node, notifications, audit;
- Plans (Тарифы);
- Payments (Платежи) (in phase 2, plus Reconciliation (Сверка));
- Servers (Серверы) and server card (карточка сервера): state, deploy, config diff, log, jobs;
- telemt updates (Обновления telemt) (rollouts);
- Entry points and mirrors (Точки входа и зеркала);
- **Reconciliation with nodes (Сверка с нодами)** — unknown users, discrepancies, post-restore reconciliation, expected cutover changes;
- Monitoring (Мониторинг): alerts, probe matrix;
- Notifications (Уведомления): outbox and log, templates, rules;
- Settings (Настройки);
- Audit log (Журнал аудита);
- Backups (Резервные копии).

---

## 4. SQLite schema

**Conventions:**
- `id INTEGER PRIMARY KEY`;
- time is `*_at INTEGER` (UTC), a day is `day TEXT 'YYYY-MM-DD'` in MSK;
- money is `*_minor INTEGER`;
- enumerations are `TEXT` + `CHECK`;
- encrypted fields are `*_enc BLOB`;
- tables with a composite key are `WITHOUT ROWID`.

### 4.1 Administration and audit

```sql
CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT, value_enc BLOB,
  updated_at INTEGER NOT NULL, updated_by TEXT);
CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
  password_changed_at INTEGER NOT NULL, last_login_at INTEGER, last_login_ip TEXT, locked_until INTEGER,
  created_at INTEGER NOT NULL);
CREATE TABLE admin_sessions (id_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id),
  csrf_token TEXT NOT NULL, ip TEXT NOT NULL, user_agent TEXT, created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE INDEX ix_admin_sessions_expires ON admin_sessions(expires_at);
CREATE TABLE login_attempts (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, ip TEXT NOT NULL, username TEXT,
  success INTEGER NOT NULL);
CREATE INDEX ix_login_attempts_ip_at ON login_attempts(ip, at);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY, at INTEGER NOT NULL,
  actor TEXT NOT NULL,            -- 'admin:1'|'worker'|'cli'|'adminbot:<tg>'|'bot:<tg>'|'node:<id>'
  ip TEXT, request_id TEXT, action TEXT NOT NULL, entity_type TEXT, entity_id INTEGER,
  summary TEXT, diff_json TEXT);  -- secrets masked; secret rotation logged as fingerprint
CREATE INDEX ix_audit_entity ON audit_log(entity_type, entity_id, at);
CREATE INDEX ix_audit_at ON audit_log(at);
```

### 4.2 Users, plans, terms, payments

```sql
CREATE TABLE plans (id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('paid','free','trial')),      -- the user's kind is derived from the plan
  devices INTEGER,                                                  -- NULL = no limit (never flagged)
  period_unit TEXT CHECK (period_unit IN ('day','month')), period_count INTEGER,  -- NULL for 'Импорт (не назначен)' (Import, unassigned)
  price_minor INTEGER NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'RUB',
  is_active INTEGER NOT NULL DEFAULT 1, bot_visible INTEGER NOT NULL DEFAULT 0, sort_order INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);

CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,                 -- ^[A-Za-z0-9_.-]{1,64}$, immutable, never reused
  display_name TEXT NOT NULL,
  is_system INTEGER NOT NULL DEFAULT 0,          -- _probe
  status TEXT NOT NULL CHECK (status IN ('active','disabled','deleted')),
  disabled_reason TEXT CHECK (disabled_reason IN ('admin','payment_rejected','abuse')),
  category TEXT,
  plan_id INTEGER REFERENCES plans(id),          -- NULL only when is_system=1
  devices_override INTEGER,
  secret TEXT NOT NULL,                          -- 32 hex; DB file 0640, backups age-encrypted (§11.5)
  secret_rotated_at INTEGER,
  expires_at INTEGER,                            -- NULL = no expiry
  expiry_nonstandard INTEGER NOT NULL DEFAULT 0, -- imported moment ≠ 23:59 MSK; normalized only explicitly
  expiry_applied_at INTEGER,                     -- expires_at for which the cut was done
  rev INTEGER NOT NULL DEFAULT 1,
  email TEXT, notify_email INTEGER NOT NULL DEFAULT 1, notify_telegram INTEGER NOT NULL DEFAULT 1,
  notes TEXT, legacy_peak_ips INTEGER, legacy_peak_at INTEGER,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER,
  telegram_user_id INTEGER,                      -- the user's Telegram account (migration 0004); NULL = none
  telegram_linked_at INTEGER, telegram_seen_at INTEGER,
  telegram_state TEXT);                          -- NULL | 'linked' | 'started' | 'blocked' (validated in the domain)
CREATE INDEX ix_users_status_expires ON users(status, expires_at);
CREATE INDEX ix_users_plan ON users(plan_id);
CREATE UNIQUE INDEX ux_users_telegram_user_id ON users(telegram_user_id) WHERE telegram_user_id IS NOT NULL AND status != 'deleted';

CREATE TABLE telegram_link_codes (                -- one-time e-mail codes that link a Telegram account to a user
  id INTEGER PRIMARY KEY, telegram_user_id INTEGER NOT NULL,
  user_id INTEGER REFERENCES users(id),          -- NULL: a request that got no code (counted by the rate limits)
  code_hash TEXT NOT NULL,                       -- HMAC-SHA256 of the 6-digit code, key derived from the master key
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, used_at INTEGER);
CREATE INDEX ix_tg_link_codes_tg ON telegram_link_codes(telegram_user_id, created_at);

CREATE TABLE trials (                             -- free trials (migration 0007, T16); one row per address that had a trial
  id INTEGER PRIMARY KEY,
  email_hash TEXT UNIQUE,                        -- HMAC-SHA256(derive("trial-email"), strip+lower(e-mail)); kept for good
  legacy_hash TEXT,                              -- the old telemt-trial service's hash (imported rows)
  email TEXT,                                    -- plain address, only while unpaid and not deleted
  user_id INTEGER REFERENCES users(id), telegram_user_id INTEGER UNIQUE,   -- one trial per Telegram account
  source TEXT NOT NULL CHECK (source IN ('web','bot','legacy')),
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  ended_mail_at INTEGER, converted_at INTEGER, deleted_at INTEGER);
CREATE INDEX ix_trials_user ON trials(user_id);
CREATE INDEX ix_trials_legacy_hash ON trials(legacy_hash);
CREATE INDEX ix_trials_created ON trials(created_at);

CREATE TABLE trial_codes (                        -- one-time e-mail codes of the trial flow; every request leaves a row
  id INTEGER PRIMARY KEY, email_hash TEXT NOT NULL,
  code_hash TEXT NOT NULL,                       -- 'h1$' + HMAC-SHA256 of "<email_hash>:<code>"; '' = a request that got no code
  source TEXT NOT NULL CHECK (source IN ('web','bot','legacy')),
  telegram_user_id INTEGER,                      -- the Telegram account a bot request came from (the code works only for it)
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, used_at INTEGER);
CREATE INDEX ix_trial_codes_email ON trial_codes(email_hash, created_at);
CREATE INDEX ix_trial_codes_created ON trial_codes(created_at);
CREATE INDEX ix_trial_codes_tg ON trial_codes(telegram_user_id, created_at);

CREATE TABLE announcements (                      -- broadcasts to users (migration 0008); one row per send
  id INTEGER PRIMARY KEY,
  token TEXT NOT NULL UNIQUE,                    -- one-time form token: a repeated submit creates nothing
  subject TEXT NOT NULL, body TEXT NOT NULL,     -- the template text of this one send (links are rendered at send time, never stored)
  include_expired INTEGER NOT NULL DEFAULT 0, include_telegram INTEGER NOT NULL DEFAULT 0,
  email_count INTEGER NOT NULL DEFAULT 0, telegram_count INTEGER NOT NULL DEFAULT 0,   -- outbox rows queued per channel
  actor TEXT NOT NULL, created_at INTEGER NOT NULL);
-- the messages are ordinary notifications rows: template_key 'user.announcement',
-- dedup_key 'announce:<announcement id>:<user id>:<channel>'

CREATE TABLE subscription_periods (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  prev_plan_id INTEGER, new_plan_id INTEGER,
  prev_expires_at INTEGER, new_expires_at INTEGER,
  base_date TEXT,                                -- date the period was counted from (old date or "today")
  source TEXT NOT NULL CHECK (source IN ('admin','admin_edit','bot','trial','import','rollback','restore','node_accept')),
  payment_id INTEGER REFERENCES payments(id), comment TEXT,
  created_at INTEGER NOT NULL, created_by TEXT NOT NULL,
  rolled_back_at INTEGER, rolled_back_by TEXT, rollback_reason TEXT);
CREATE INDEX ix_subperiods_user ON subscription_periods(user_id, created_at);
CREATE INDEX ix_subperiods_payment ON subscription_periods(payment_id);

CREATE TABLE payments (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  amount_minor INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'RUB',
  method TEXT NOT NULL CHECK (method IN ('cash','transfer','sbp','card','other')),
  paid_on TEXT NOT NULL, source TEXT NOT NULL CHECK (source IN ('admin','bot','import')),
  status TEXT NOT NULL CHECK (status IN ('verified','unverified','rejected','void')),
  plan_id INTEGER REFERENCES plans(id),
  verified_at INTEGER, verified_by TEXT, rejected_at INTEGER, rejected_by TEXT, reject_reason TEXT,
  payer_note TEXT, comment TEXT, created_at INTEGER NOT NULL, created_by TEXT NOT NULL);
CREATE INDEX ix_payments_user ON payments(user_id, created_at);
CREATE INDEX ix_payments_status ON payments(status, paid_on);
```

### 4.3 Nodes, entry points, synchronization, deployment

```sql
CREATE TABLE ssh_keys (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL,
  private_key_enc BLOB NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER);

CREATE TABLE nodes (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('new','provisioning','active','paused','error','removed')),
  mode TEXT NOT NULL DEFAULT 'observe' CHECK (mode IN ('observe','managed')),
  layout TEXT NOT NULL DEFAULT 'managed' CHECK (layout IN ('legacy','managed')),  -- legacy = binary/unit not ours
  public_ipv4 TEXT NOT NULL, public_ipv6 TEXT, awg_ip TEXT NOT NULL,
  api_port INTEGER NOT NULL DEFAULT 9091, api_auth_enc BLOB, api_auth_prev_enc BLOB,
  ssh_port INTEGER NOT NULL DEFAULT 22, ssh_user TEXT NOT NULL DEFAULT 'mtpanel',
  ssh_key_id INTEGER REFERENCES ssh_keys(id), ssh_host_key TEXT,   -- pasted from bootstrap output, never TOFU
  listen_port INTEGER NOT NULL DEFAULT 443, mirror_listen_port INTEGER NOT NULL DEFAULT 8443,
  tls_domain TEXT NOT NULL, client_mss TEXT, use_middle_proxy INTEGER NOT NULL DEFAULT 1,
  max_connections INTEGER NOT NULL DEFAULT 50000,
  facts_json TEXT, helper_version TEXT, telemt_version TEXT,         -- observed
  rendered_config_sha TEXT, rendered_at INTEGER,
  process_started_at INTEGER, api_revision TEXT, last_own_revision TEXT,
  traffic_proc_started_at INTEGER,               -- process generation for which traffic baseline exists
  clock_skew_s REAL,
  last_fast_poll_ok_at INTEGER, last_full_poll_ok_at INTEGER, fast_fail_streak INTEGER NOT NULL DEFAULT 0,
  last_poll_error TEXT,                          -- redacted
  maintenance_until INTEGER,
  sync_paused INTEGER NOT NULL DEFAULT 0, sync_paused_reason TEXT,
  paused_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, notes TEXT,
  panel_ip TEXT);                                -- panel-side tunnel address on this node; NULL = net.hub_awg_ip
CREATE UNIQUE INDEX ux_nodes_name_live ON nodes(name) WHERE status != 'removed';       -- name and AWG address are unique among live nodes:
CREATE UNIQUE INDEX ux_nodes_awg_ip_live ON nodes(awg_ip) WHERE status != 'removed';  -- a retired node (mtpanel node retire) frees both

CREATE TABLE entry_points (
  id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL REFERENCES nodes(id),
  kind TEXT NOT NULL CHECK (kind IN ('direct','mirror')), label TEXT NOT NULL,
  host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 443, tls_domain TEXT NOT NULL,
  mirror_source_ip TEXT,                         -- normalized (IPv4-mapped → IPv4)
  sort_order INTEGER NOT NULL DEFAULT 0, in_links INTEGER NOT NULL DEFAULT 1, probe_enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, retired_at INTEGER,
  backend_host TEXT, backend_port INTEGER,      -- mirrors only: where a mirror forwards to; NULL = node public_ipv4 / mirror_listen_port
  ru_blocked INTEGER NOT NULL DEFAULT 0);        -- admin mark "not for Russia": users see these links last, with a note
CREATE UNIQUE INDEX ux_entry_host_port_tls ON entry_points(host, port, lower(tls_domain)) WHERE retired_at IS NULL;  -- one front address may serve several FakeTLS names (SNI)

CREATE TABLE node_user_state (
  node_id INTEGER NOT NULL REFERENCES nodes(id), user_id INTEGER NOT NULL REFERENCES users(id),
  applied_rev INTEGER NOT NULL DEFAULT 0,
  applied_hash TEXT,                             -- hash of the canonical desired tuple last applied
  obs_present INTEGER, obs_enabled INTEGER, obs_expires_at INTEGER, obs_secret_fp TEXT,  -- fp NULL = unknown
  obs_limits_hash TEXT, obs_in_runtime INTEGER, obs_at INTEGER, not_in_runtime_since INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER, last_attempt_at INTEGER, last_applied_at INTEGER,
  last_error TEXT, last_error_class TEXT,
  PRIMARY KEY (node_id, user_id)) WITHOUT ROWID;
CREATE INDEX ix_nus_user ON node_user_state(user_id);
CREATE INDEX ix_nus_retry ON node_user_state(node_id, next_attempt_at);

CREATE TABLE telemt_releases (version TEXT NOT NULL, asset TEXT NOT NULL,
  tar_sha256 TEXT NOT NULL, bin_sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL, local_path TEXT NOT NULL,
  in_repo_lock INTEGER NOT NULL,                 -- hash matched deploy/telemt-releases.lock
  downloaded_at INTEGER NOT NULL, PRIMARY KEY (version, asset)) WITHOUT ROWID;

CREATE TABLE rollouts (id INTEGER PRIMARY KEY, from_version TEXT NOT NULL, to_version TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('running','halted','succeeded','cancelled','rolled_back')),
  node_ids_json TEXT NOT NULL, current_idx INTEGER NOT NULL DEFAULT 0, halted_reason TEXT,
  not_before INTEGER, created_at INTEGER NOT NULL, created_by TEXT NOT NULL, finished_at INTEGER);
CREATE UNIQUE INDEX ux_rollout_active ON rollouts((1)) WHERE state IN ('running','halted');

CREATE TABLE jobs (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,   -- node.check|node.install|node.upgrade|node.config|node.firewall|node.pause|node.resume|
                        -- node.remove|node.rotate_auth|release.fetch
  payload_json TEXT NOT NULL,                   -- incl. snapshot rev map, config_sha, rollout_id
  dedup_key TEXT, node_id INTEGER,
  status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
  step TEXT,                                    -- last completed idempotent step
  run_after INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,
  locked_by TEXT, locked_until INTEGER, last_error TEXT, log TEXT,   -- redacted, tail 256 KB
  created_at INTEGER NOT NULL, created_by TEXT NOT NULL, started_at INTEGER, finished_at INTEGER);
CREATE UNIQUE INDEX ux_jobs_dedup_active ON jobs(dedup_key) WHERE status IN ('queued','running');
CREATE INDEX ix_jobs_ready ON jobs(status, run_after);
CREATE INDEX ix_jobs_node ON jobs(node_id, created_at);
```

### 4.4 Statistics and devices

```sql
CREATE TABLE ip_presence (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, node_id INTEGER NOT NULL,
  ip TEXT NOT NULL, ip_key TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  ticks INTEGER NOT NULL DEFAULT 1);                                    -- 30 days
CREATE INDEX ix_ipp_user_last ON ip_presence(user_id, last_seen);
CREATE INDEX ix_ipp_ipkey_last ON ip_presence(ip_key, last_seen);
CREATE INDEX ix_ipp_last ON ip_presence(last_seen);
CREATE TABLE device_runs (user_id INTEGER NOT NULL, start_ts INTEGER NOT NULL, end_ts INTEGER NOT NULL,
  count INTEGER NOT NULL, partial INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, start_ts)) WITHOUT ROWID;                      -- 30 days, charts
CREATE TABLE user_live (user_id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip_count INTEGER NOT NULL,
  sustained INTEGER, ips_json TEXT NOT NULL, per_node_json TEXT NOT NULL, connections INTEGER);
CREATE TABLE traffic_cursor (node_id INTEGER NOT NULL, user_id INTEGER NOT NULL, last_octets INTEGER NOT NULL,
  process_started_at INTEGER NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY (node_id, user_id)) WITHOUT ROWID;
CREATE TABLE user_node_daily (user_id INTEGER NOT NULL, node_id INTEGER NOT NULL, day TEXT NOT NULL,
  bytes INTEGER NOT NULL DEFAULT 0, active_minutes INTEGER NOT NULL DEFAULT 0,
  max_ips INTEGER NOT NULL DEFAULT 0, max_connections INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, node_id, day)) WITHOUT ROWID;                  -- forever
CREATE INDEX ix_und_node_day ON user_node_daily(node_id, day);
CREATE TABLE user_daily (user_id INTEGER NOT NULL, day TEXT NOT NULL,
  bytes INTEGER NOT NULL DEFAULT 0, active_minutes INTEGER NOT NULL DEFAULT 0,
  max_instant INTEGER NOT NULL DEFAULT 0, max_sustained INTEGER NOT NULL DEFAULT 0,
  sustained_at INTEGER, sustained_ips_json TEXT,   -- {ip_key: ticks_present_in_window} at the max moment
  allowed_devices INTEGER, minutes_over INTEGER NOT NULL DEFAULT 0,
  distinct_ips INTEGER, partial_minutes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, day)) WITHOUT ROWID;                           -- forever
CREATE INDEX ix_ud_day ON user_daily(day);
CREATE TABLE node_daily (node_id INTEGER NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0,
  max_users_online INTEGER, max_ips_online INTEGER, max_connections INTEGER,
  polls_ok INTEGER NOT NULL DEFAULT 0, polls_failed INTEGER NOT NULL DEFAULT 0, restarts INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (node_id, day)) WITHOUT ROWID;
CREATE TABLE device_overages (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, started_at INTEGER NOT NULL,
  ended_at INTEGER, allowed INTEGER NOT NULL, max_sustained INTEGER NOT NULL, alerted_max INTEGER,
  below_since INTEGER, acknowledged_at INTEGER, note TEXT);
CREATE UNIQUE INDEX ux_overage_open ON device_overages(user_id) WHERE ended_at IS NULL;
```

### 4.5 Alerts, notifications, probe, backups

```sql
CREATE TABLE alerts (id INTEGER PRIMARY KEY, rule TEXT NOT NULL, subject_key TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
  state TEXT NOT NULL CHECK (state IN ('pending','firing','resolved')),
  title TEXT NOT NULL, details_json TEXT, first_at INTEGER NOT NULL, last_at INTEGER NOT NULL,
  fired_at INTEGER, resolved_at INTEGER, ok_streak INTEGER NOT NULL DEFAULT 0,
  transitions INTEGER NOT NULL DEFAULT 0, last_notified_at INTEGER, notify_count INTEGER NOT NULL DEFAULT 0,
  acked_at INTEGER, muted_until INTEGER, tg_message_id TEXT);
CREATE UNIQUE INDEX ux_alert_open ON alerts(rule, subject_key) WHERE state IN ('pending','firing');
CREATE INDEX ix_alerts_subject ON alerts(rule, subject_key, resolved_at);

CREATE TABLE notification_templates (key TEXT NOT NULL, channel TEXT NOT NULL CHECK (channel IN ('email','telegram')),
  subject TEXT, body TEXT NOT NULL, is_default INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL,
  PRIMARY KEY (key, channel)) WITHOUT ROWID;
CREATE TABLE reminder_rules (id INTEGER PRIMARY KEY, offset_days INTEGER NOT NULL,
  send_at_local TEXT NOT NULL DEFAULT '12:00', audience TEXT NOT NULL CHECK (audience IN ('user','admin')),
  template_key TEXT NOT NULL, plan_kinds TEXT NOT NULL DEFAULT 'paid,trial,free', enabled INTEGER NOT NULL DEFAULT 1);

CREATE TABLE notifications (
  id INTEGER PRIMARY KEY,
  channel TEXT NOT NULL CHECK (channel IN ('tg_admin','email_admin','email_user','tg_user')),
  recipient TEXT NOT NULL, user_id INTEGER, alert_id INTEGER,
  template_key TEXT NOT NULL, context_json TEXT NOT NULL,   -- no secrets; links rendered at send time
  include_links INTEGER NOT NULL DEFAULT 0,
  ref_expires_at INTEGER,                                    -- validity check at send time
  subject TEXT, body TEXT NOT NULL,                          -- stored with secrets masked
  dedup_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('pending','sending','sent','failed','cancelled','suppressed','unknown')),
  priority INTEGER NOT NULL DEFAULT 5, not_before INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER, claimed_at INTEGER, last_error TEXT,
  sent_at INTEGER, provider_msg_id TEXT, reply_to_msg_id TEXT,
  fallback_for INTEGER REFERENCES notifications(id), created_at INTEGER NOT NULL);
CREATE INDEX ix_notif_due ON notifications(status, not_before, priority);
CREATE INDEX ix_notif_user ON notifications(user_id, created_at);

CREATE TABLE probe_agents (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, awg_ip TEXT NOT NULL,
  agent_version TEXT, last_seen_at INTEGER, created_at INTEGER NOT NULL, disabled_at INTEGER);
CREATE TABLE probe_runs (id INTEGER PRIMARY KEY, agent_id INTEGER NOT NULL, run_uuid TEXT NOT NULL UNIQUE,
  targets_version INTEGER NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL, control_ok INTEGER NOT NULL, route_ok INTEGER NOT NULL, n_targets INTEGER NOT NULL);
CREATE TABLE probe_results (id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, entry_point_id INTEGER NOT NULL,
  at INTEGER NOT NULL, outcome TEXT NOT NULL,   -- ok|tcp_timeout|tcp_refused|tcp_reset|tls_timeout|tls_reset|
                                                -- tls_bad_digest|mtproto_timeout|mtproto_bad|skipped
  level_reached INTEGER NOT NULL, tcp_ms INTEGER, tls_ms INTEGER, mtproto_ms INTEGER, detail TEXT);
CREATE INDEX ix_probe_entry_at ON probe_results(entry_point_id, at);

CREATE TABLE backups (id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('hourly','daily','pre_upgrade','hostconf')),
  started_at INTEGER NOT NULL, finished_at INTEGER, local_path TEXT, size_bytes INTEGER, sha256 TEXT,
  integrity_ok INTEGER, row_counts_json TEXT, uploaded_at INTEGER, gcs_uri TEXT,
  status TEXT NOT NULL CHECK (status IN ('running','ok','failed')), error TEXT);
```

### 4.6 Phase 2 (migration in M8)

```sql
CREATE TABLE tg_accounts (id INTEGER PRIMARY KEY, telegram_id INTEGER NOT NULL UNIQUE, username TEXT, first_name TEXT,
  user_id INTEGER UNIQUE REFERENCES users(id), trial_used_at INTEGER, blocked_bot_at INTEGER, banned_at INTEGER,
  created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL);
CREATE TABLE invite_tokens (id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  used_at INTEGER, used_by_tg INTEGER, created_by TEXT NOT NULL);
CREATE TABLE bot_fsm (telegram_id INTEGER PRIMARY KEY, state TEXT, data_json TEXT, updated_at INTEGER NOT NULL);
CREATE TABLE bot_events (id INTEGER PRIMARY KEY, telegram_id INTEGER NOT NULL, at INTEGER NOT NULL,
  kind TEXT NOT NULL, details_json TEXT);
CREATE INDEX ix_bot_events_tg ON bot_events(telegram_id, at);
CREATE TABLE payment_proofs (id INTEGER PRIMARY KEY, payment_id INTEGER NOT NULL REFERENCES payments(id),
  storage_key TEXT NOT NULL UNIQUE, preview_key TEXT,  -- sanitized image / PNG rendering of a PDF
  mime TEXT NOT NULL CHECK (mime IN ('image/jpeg','image/png','image/webp','application/pdf')),
  size_bytes INTEGER NOT NULL, sha256_original TEXT NOT NULL, sha256_stored TEXT NOT NULL,
  tg_file_unique_id TEXT, uploaded_via TEXT NOT NULL CHECK (uploaded_via IN ('bot','admin')), uploaded_at INTEGER NOT NULL);
CREATE INDEX ix_proofs_payment ON payment_proofs(payment_id);
CREATE INDEX ix_proofs_sha ON payment_proofs(sha256_original);
```

**Volume.** `user_daily` over a year is about 365 thousand rows, `user_node_daily` about 1.1 million, and the 30-day tables on the order of 10⁵ rows. In total, a few hundred MB.

---

## 5. Node synchronization

### 5.1 Desired state (`domain/desired.py`, pure function)

```python
def desired(snap, now) -> Desired:            # snap = one consistent SELECT (user + plan + node)
    if snap.user_status == "deleted" or snap.node_status == "removed":
        return Absent()
    enabled = snap.user_status == "active" and (snap.expires_at is None or now < snap.expires_at)
    limits = SYSTEM_LIMITS if snap.is_system else NULL_LIMITS
    # SYSTEM_LIMITS = {max_tcp_conns:16, max_unique_ips:2}; others are null
    # NULL_LIMITS: user_ad_tag, max_tcp_conns, data_quota_bytes, rate_limit_up_bps,
    #              rate_limit_down_bps, max_unique_ips all = null (connections are never limited)
    return Present(secret=snap.secret, enabled=enabled, expiration=snap.expires_at, limits=limits)
```

- Any change to the input data is made in the same transaction as `users.rev = rev + 1`.
- `node_user_state` rows are created when a user is created and when a node is added, with `applied_rev = 0`.
- `applied_hash = sha256(canonical(desired without computing enabled from now))`, or more precisely, computed over the canonical form of the payload actually sent.

### 5.2 Selecting "dirty" rows

```sql
SELECT s.node_id, s.user_id FROM node_user_state s
JOIN users u ON u.id = s.user_id JOIN nodes n ON n.id = s.node_id
WHERE n.status IN ('active','error') AND n.mode = 'managed' AND n.sync_paused = 0
  AND :global_sync_paused = 0
  AND s.applied_rev < u.rev
  AND (s.next_attempt_at IS NULL OR s.next_attempt_at <= :now)
ORDER BY (u.status <> 'active' OR (u.expires_at IS NOT NULL AND u.expires_at <= :now)) DESC, s.user_id
LIMIT 200;
```

**When a node is skipped entirely:**
- the last fast poll was unsuccessful;
- `status='error'` (401/403) and less than 10 minutes have passed since the last attempt;
- `maintenance_until` is active. Exception: mutations with `enabled=false` still go through if the node API responds.

The Reconciler keeps an in-flight set of `(node, user)` pairs, so the same pair is never picked up twice.

### 5.3 Applying a single pair

```
snap = SELECT u.rev, u.status, u.expires_at, u.secret, u.is_system, n.status, s.obs_* , s.obs_at
       FROM users u, nodes n, node_user_state s WHERE ...        -- ONE snapshot
rev0 = snap.rev; d = desired(snap, now)
if d is Absent:
    DELETE /v1/users/{u}                → 200/202/404 = ok
else:
    obs = snap.obs if snap.obs_at >= now-600 else GET /v1/users/{u}   (404 → obs = None)
    if obs is None / not present:
        POST /v1/users {username, secret, enabled, expiration_rfc3339?, limits…}
            201/202 → ok;  409 user_exists → GET → patch branch
    else:
        patch = plan_mutation(d, obs)      # only differing fields; secret only if obs_secret_fp is known and ≠
        if patch == {enabled:false}:  POST /v1/users/{u}/disable
        elif patch == {enabled:true}: POST /v1/users/{u}/enable
        elif patch:                   PATCH /v1/users/{u} patch
        response UserInfo → new obs; if it still differs from d → repeat once immediately
on success (one write_tx):
    UPDATE node_user_state SET applied_rev=:rev0, applied_hash=:h(d), obs_*=…, attempts=0, last_error=NULL,
           last_applied_at=:now WHERE node_id=? AND user_id=? AND applied_rev < :rev0
    nodes.last_own_revision = envelope.revision
```

Details:
- **The secret is not sent if it has not changed.** Changing the secret or setting `enabled=false` drops sessions. A PATCH with the same secret does not touch sessions (`stage_user_credential`), but we still do not send anything superfluous.
- **A 202 response** (`in_runtime=false`) is treated as success. If the state persists for two full polls, the alert `node_runtime_lag` is raised.
- **`expiration` is compared as a point in time.** telemt returns `+00:00`, and we send `Z`.
- **The node-side secret** is taken from `links.tls[*]`: `ee<secret32><hex(domain)>`. If `links.tls` is empty, then `obs_secret_fp=NULL`. This means "unknown": no secret PATCH is made, and the alert `secret_unobservable` is raised.
- **We do not use If-Match for user mutations.** The revision is global, and PATCH has merge semantics and is idempotent.
- **Authorization:** `Authorization: <api_auth>`. If a 401 arrives during a rotation, we retry with `api_auth_prev`.
- **Mutations to a single node are serialized** by a semaphore (1); different nodes are processed in parallel.

### 5.4 Errors and retries

| Class | Examples | Reaction |
|---|---|---|
| transport | timeout (connect 5 s, read 15 s), connection refused | backoff `min(600, 5·2^(n-1))·(1±0.2)` |
| server | 5xx, `reload_in_progress` | backoff |
| auth | 401/403 (with the current and the previous header) | node → `error`, alert `node_api_auth` (critical), attempts every 10 min. A successful authorized poll returns the node to `active` |
| bad_request | 400 | retry every 10 min, alert `sync_error` (the error text is redacted) |
| conflict | 409 `revision_conflict` / `config_patch_not_atomic` | up to 3 immediate retries, then backoff and an alert |

- **Node unavailable or paused:** the rows stay "dirty". The level-based model collapses a "renewal → cancellation → renewal" chain into a single mutation.
- **Deleted users** are kept as tombstones until `obs_present=0` on all nodes. The name is never used again.

### 5.5 Drift, unknown names, observe mode

The check runs in `poller.full`. An out-of-schedule full poll is triggered if the `revision` in the envelope ≠ `last_own_revision` and there are no mutations to the node in flight.

1. **Drift.** Conditions: `applied_rev == rev`, `obs_at > last_applied_at + 5 s`, `hash(obs) ≠ applied_hash` **and** `obs ≠ desired(now)`. The last condition excludes a cut made by the local `expire-sweep` (§7.4). Reaction: `applied_rev = 0`, audit `node.drift`, aggregated alert `node_drift` (info).
2. **Unknown names** (not in the DB and not `_probe`): the alert `node_unknown_users` and an entry on the Node reconciliation screen ("Сверка с нодами"). Options:
   - "Принять в панель" (Accept into the panel): the secret from `links.tls`, the expiry and `enabled` from the node, the plan "Импорт (не назначен)" (Import, unassigned), `subscription_periods.source='node_accept'`; from then on it is propagated to all nodes;
   - "Удалить с ноды" (Delete from the node): manual only, with confirmation and audit.

   There is no automatic deletion.
3. **`in_runtime=false`** for two consecutive full polls → `node_runtime_lag`.
4. **`observe` mode:** everything is computed, nothing is written. `domain/classify.py` divides discrepancies into classes:

   | Class | Expected? |
   |---|---|
   | `expire_disable` (expired per the DB, but `enabled` on the node) | yes |
   | `probe_create` | yes |
   | `limits_clear` (non-empty limits that need to be cleared) | yes |
   | `missing_user` | no |
   | `unknown_user` | no |
   | `secret_mismatch` | no |
   | `expiry_mismatch` | no |
   | `enabled_mismatch` | no |

   A node can be switched to `managed` only when there are 0 unexpected discrepancies and the admin has confirmed the expected ones from a list. The confirmed set becomes the permission for the mass-change guard (§5.6).
5. **SNI check:** every `entry_points.tls_domain` must be included in its node's `censorship.tls_domain/tls_domains` (`GET /v1/config`, once an hour). By default `unknown_sni_action=drop`. A violation raises the alert `entry_sni_missing` (critical).

### 5.6 Mass-change guard and clock-shift protection (`domain/guard.py`)

- **Sliding windows per node** (10 minutes, in memory):
  - DELETEs exceeding `max(3, 1 % of users)`;
  - `enabled true→false` transitions for users with `expires_at > now` exceeding `max(20, 10 % of active users)`.

  Cuts at expiry are not counted here.
- **When exceeded:** `nodes.sync_paused=1` with a reason, the alert `sync_paused_mass_change` (critical), and a "Разрешить" (Allow) button (valid for 30 minutes, written to the audit). If it triggers on ≥2 nodes, the global pause `settings.sync.global_paused` is set.
- **Mass operations by the admin in the UI** (bulk deletion and the like) grant a permission for their own set in advance.
- **Clock protection:** if the panel clock is ahead of the median of the node clocks by more than 60 s (estimated from `system/info`, §6.1), the `expiry` cycle is suspended and the alert `panel_clock_skew` (critical) is raised.

---

## 6. Statistics and devices

### 6.1 Polling

| Cycle | Endpoint | Fields |
|---|---|---|
| fast, tick `t = floor(now/60)·60` | `GET /v1/stats/users/active-ips` | `username`, `active_ips[]` |
| fast | `/v1/health`, `/v1/health/ready`, `/v1/system/info` | `ready`/`reason`, `version`, `process_started_at_epoch_secs`, `uptime_seconds`. Clock skew: `skew = process_started_at + uptime − now_panel` (±RTT/2) |
| full, 5 min | `system/info` → `GET /v1/users` → `system/info` | `enabled`, `expiration_rfc3339`, `links.tls`, limits, `in_runtime`, `current_connections`, `total_octets` |
| full | `/v1/stats/summary` | `connections_total`, `connections_bad_total`, `handshake_timeouts_total` |
| once an hour | `/v1/security/posture`, `GET /v1/config` | posture flags; `censorship` domains |

Polling `/v1/users` once a minute for 1000 users is about 1 MB per node per minute, so the fast cycle uses a lightweight endpoint.

### 6.2 IP normalization

- IPv4-mapped IPv6 is converted to IPv4 **in the panel**.
- `ip_key` = IPv4 (`/32`, setting `devices.ipv4_prefix=32`) or IPv6/64 (`devices.ipv6_prefix=64`).
- The `mirror_source_ip` of registered mirrors and the probe IPs are excluded. If a mirror's IP appears among the active ones, PROXY protocol is not working → alert `proxy_protocol_misconfig`.
- Known limitations (documented): CGNAT undercounts; a single dual-stack device yields 2 keys once an IPv6 listener appears.

### 6.3 `DeviceTracker` (`domain/devices.py`)

Parameters:
- `P = 60 s`;
- `W = devices.sustain_minutes = 10`;
- **`K = W·60/P + 1 = 11` ticks**: the window covers a full W minutes.

For each tick `t`:

1. **Nodes included in the computation:** `status IN ('active','error')`, any mode. Nodes in `paused`, `provisioning` and `removed` are excluded.
   - Poll succeeded → `A_n(t) = {user → set(ip_key)}`.
   - Poll failed → `A_n(t) = ∅`, and the tick is marked `partial=1`. Data is never carried forward.
2. `c_u(t) = |⋃_n A_n(t)[u]|`.
3. `S_u(t) = min(c_u(τ))` over the last K ticks. The value is defined only if all K ticks have been processed (the worker was running). After a worker restart, the window is refilled over 10 minutes; there is no recovery from `device_runs`.
4. **Lower bound.** `c_partial ≤ c_true` pointwise, hence `S_partial ≤ S_true`. A missed poll cannot create a false flag. Stale connections are bounded by the telemt keepalive (15 s × 9 probes ≈ 2.5 min) and by the mirror parameters (§1.5). Contract test #10 measures the actual time. If it exceeds `W − 2` min, a warning is shown on the settings page.
5. **Daily values** (MSK day):
   - `max_instant = max c`;
   - `max_sustained = max S`; on update, `sustained_at` and `sustained_ips_json = {ip_key: number of window ticks in which the key was present}` are written;
   - `active_minutes += (c>0)`, `partial_minutes += partial`, `minutes_over += (S > allowed)`.

   `allowed = devices_override ?? plans.devices`; `NULL` means no limit, and the `_probe` user is skipped.
6. **Overage episode:**
   - `S > allowed` and no open episode → `device_overages` + notification `devover:{id}`;
   - growth above `alerted_max` → escalation `devover:{id}:max:{S}`;
   - closing: `S ≤ allowed` holds for ≥ `devices.episode_close_minutes (60)`; `below_since` advances only on valid ticks without `partial`;
   - when `allowed` grows (plan change or override) to a value ≥ the current `S`, the episode closes immediately.

   Connections are never limited.

**Implementation:** `deque(maxlen=K)` per user.

**Criteria:** IPs present for ≥11 minutes trigger a flag; IPs present for <10 minutes do not.

### 6.4 Writing (one transaction per tick)

1. `ip_presence`: if an interval is open and `t − last_seen ≤ 2P`, extend it; otherwise insert a new row.
2. `device_runs`: RLE over `(count, partial)`.
3. `user_live`: upsert and deletion of those that have left.
4. `user_daily` and `user_node_daily` (`max_*`, `active_minutes`, `minutes_over`).
5. `node_daily`: `polls_ok/failed`, maxima.

Every 5 minutes: traffic (§6.5). At night: `distinct_ips` from `ip_presence`.

### 6.5 Traffic deltas (`domain/traffic.py`)

The `total_octets` counters are reset only:
- on a process restart (a change of `process_started_at`);
- after 24 hours of user idleness;
- on a generational reload, which the panel never triggers.

API mutations (hot reload, growth of `config_reload_count`) do **not** reset them.

```python
def octet_delta(cur, cursor, proc_started, node_traffic_proc_started):
    if cursor is None:                       # no history for this (node, user)
        return cur if node_traffic_proc_started == proc_started else 0   # new user in a known generation
    if proc_started != cursor.process_started_at:
        return cur                           # new process — counting from zero
    return cur - cursor.last_octets if cur >= cursor.last_octets else cur   # idle reset
```

- If `process_started_at` differs between the two `system/info` calls (before and after `/v1/users`), the sample is discarded.
- After the first successful sample, `nodes.traffic_proc_started_at = proc_started`.
- The loss on a reset is at most one interval (5 min). This is a documented lower bound.

### 6.6 Presentation

- **Live:** online users, IPs and connections per node and in total.
- **Capacity:** `connections / max_connections > 80 %` → alert `node_conn_capacity`.
- **By day:** traffic (total and broken down by node), sustained devices against allowed.
- **Nodes:** availability from `node_daily`.
- **uPlot charts:** devices over 24 hours and 7 days (`device_runs`), traffic over 30 and 365 days (`user_daily`).
- **User card:** IPs over 30 days by node and interval; "этот IP встречался у пользователей …" (this IP has been seen for users …).

### 6.7 SQLite retention and maintenance

At night, at 04:00 MSK, the following are deleted:
- `ip_presence` and `device_runs` older than 30 days;
- `probe_results` older than 90 days;
- `jobs` in status `succeeded` older than 30 days;
- `login_attempts` older than 90 days;
- expired sessions.

Then `PRAGMA incremental_vacuum(2000)` and `wal_checkpoint(TRUNCATE)`, and once a week `PRAGMA optimize`. A full `VACUUM` is done only in a panel update window, with the services stopped. If the WAL is larger than 256 MB, the alert `db_wal_large` is raised.

---

## 7. Expiry and billing

### 7.1 Expiry semantics

```python
MSK = ZoneInfo("Europe/Moscow")
def expiry_ts(d): return int(datetime.combine(d, time(23, 59), MSK).timestamp())   # = d T20:59:00Z
def expiry_date(ts): return datetime.fromtimestamp(ts, MSK).date()
def add_period(d, unit, n): return d + (relativedelta(months=n) if unit == "month" else timedelta(days=n))
```

- In the UI and messages: "действует до 05.10.2026 (23:59 МСК)" (valid until 05.10.2026, 23:59 MSK).
- In telemt: `expiration_rfc3339 = "2026-10-05T20:59:00Z"`.
- A user with `expiry_nonstandard=1` (import) stores the exact moment, and the UI shows the time. The "Нормализовать до 23:59" (Normalize to 23:59) button is an explicit action; it is written to the history and the audit.

### 7.2 Plans, free users, the system user

- **The user type** is taken from `plans.kind`.
- **Free users:** the plan "Бесплатный" (Free) (`kind='free'`); `expires_at` may be `NULL`. By default, reminders go to `paid,trial,free`.
- **`_probe`:**
  - `is_system=1`, no plan, no expiry;
  - limits `max_tcp_conns=16` and `max_unique_ips=2`;
  - hidden from lists, billing and device counting;
  - its secret is rotated automatically once a month, immediately after a probe run is accepted (§9.2).

### 7.3 Renewal by the admin (`domain/billing.renew`)

**Form prefill:**
- plan: the current one (for "Импорт (не назначен)", choosing a plan is mandatory);
- **new date = `add_period(expiry_date(old), plan)`**;
- amount = the plan price;
- method: "наличные" (cash);
- `paid_on`: today.

All fields can be edited. If the old date is in the past, a hint button "считать от сегодня" (count from today) is shown. If the new date is ≤ today, explicit confirmation is required.

**Disabled user.** If `status='disabled'`, the form has a checkbox "Включить доступ" (Enable access). For `payment_rejected` it is checked by default; for `admin` and `abuse` it is unchecked.

**One transaction:**
1. `payments` (`verified`, `admin`), or the "без оплаты/подарок" (no payment / gift) variant.
2. `subscription_periods`: `prev`/`new`, `prev_plan_id`/`new_plan_id`, `base_date`, `payment_id`, `source='admin'`.
3. `users`: `expires_at`, `plan_id`, `expiry_nonstandard=0`; if the checkbox is ticked, `status='active'`, `disabled_reason=NULL`; `rev += 1`.
4. Cancellation of pending notifications with `ref_expires_at = old` (reminders and `exp:`).
5. The notification `user.renewed`.
6. An audit entry.

"Изменить срок" (Change expiry) without a renewal creates `subscription_periods.source='admin_edit'`. A payment without a renewal (prepayment) is also allowed.

### 7.4 Hard cut at 23:59 MSK

**Panel (`worker/expiry.py`):**

```sql
-- one BEGIN IMMEDIATE; skipped while the clock guard or global pause is active
UPDATE users SET rev = rev + 1, expiry_applied_at = expires_at, updated_at = :now
WHERE status = 'active' AND is_system = 0 AND expires_at IS NOT NULL AND expires_at <= :now
  AND (expiry_applied_at IS NULL OR expiry_applied_at <> expires_at)
RETURNING id, expires_at;
-- same tx: audit 'user.expired'; notification user.expired with dedup exp:{id}:{expires_at},
-- ref_expires_at = expires_at, not_before = next 10:00 MSK; entry in the admin digest
```

Then the loop sleeps until `min(next expires_at, now + 60 s)`. The `<>` is needed for the case where the date was edited backwards.

The **Reconciler** processes these rows first (§5.2) and calls `POST /v1/users/{u}/disable`, per the user decision "/disable on every node". As a result, telemt drops the user's sessions.

**Cut confirmation:** the response contains `enabled=false`, and in the next fast poll the user has no active IPs. If 5 minutes after `expires_at` an active node still shows `obs_enabled=1` or there are active IPs, the alert `expiry_not_enforced` (critical) is raised, and it keeps repeating.

**Node-side safety net** (`mtpanel-expire.timer`, every minute, `User=telemt`): `mtpanel-node expire-sweep`
- reads `auth_header` from `/etc/telemt/telemt.toml` (`root:telemt 0640`) and `user_expirations`/`user_enabled` from `access/access.toml`;
- for each user (except `_probe`) whose expiry has passed and who does not have `enabled=false`, calls `POST http://127.0.0.1:9091/v1/users/{u}/disable`;
- writes only a counter to the log.

This does not conflict with the desired state: for expired users it is also `enabled=false`, and a renewal moves the expiry into the future. This way the cut happens even if the panel, the VM or AWG is unavailable. telemt itself also rejects new handshakes based on `user_expirations`.

**Maintenance windows.** Deploy, upgrade, config-change and pause tasks do not start between 23:30 and 00:30 MSK, except those marked "экстренно" (emergency). By default they are scheduled for 04:00–06:00 MSK.

### 7.5 Payment ledger

- A list with filters: period, status, method, user, source.
- A payment card.
- Voiding (`void`, with a comment and audit).
- There are no revenue reports (user decision).

### 7.6 Phase 2: "trust first" self-renewal and reconciliation

**Scenario:** "Продлить" (Renew) → plan (`bot_visible`) → payment details → receipt (photo or PDF). One transaction (via RPC to the worker):
- `payments(unverified, bot)`;
- `payment_proofs`;
- `subscription_periods(source='bot', base_date=…)`;
- `users.expires_at`, `rev += 1`;
- a notification to the admin with a "Подтвердить" (Confirm) button (rejection only in the panel);
- a reply to the user "Доступ продлён до …" (Access extended until …).

The base for the new date: see open question 2. By default, `max(expiry_date(old), today_msk)` is proposed.

**Self-renewal is forbidden** if:
- `status='disabled'` (any reason);
- `is_system=1` or the plan has `kind='free'`;
- there are already ≥ `bot.max_unverified_per_user (1)` unverified renewals.

A repeated receipt (the same `sha256_original`) gets a flag in the reconciliation queue. If more unverified payments accumulate than `bot.unverified_alert_threshold`, an alert is raised.

**Reconciliation ("Сверка"):** unverified payments are grouped by `paid_on` with the total for the day; bulk "Подтвердить" and "Отклонить" (Reject) with a reason.

**Rejection (`billing.reject_payment`):**

```
S = period(payment_id = P.id, not rolled back); later = non-rolled-back periods after S
if any(p.source == 'admin_edit' for p in later): no automatic computation — admin enters the date
elif not later: new_exp = S.prev_expires_at; new_plan = S.prev_plan_id
else: new_exp = expiry_ts(expiry_date(user.expires_at) − (expiry_date(S.new_expires_at) − S.base_date))
→ preview "the term will become <date>" (editable) → one tx:
  P.status='rejected'; S.rolled_back_*; period(source='rollback'); users.expires_at=new_exp, plan_id=new_plan;
  status='disabled', disabled_reason='payment_rejected'; rev += 1; cancel reminders;
  notify 'user.payment_rejected'; audit
```

User decision: on rejection the user is always disabled.

**Trial period:** 3 days (`bot.trial_days`), once per Telegram account, the plan "Пробный" (Trial). Abuse protection:
- `bot.trials_enabled` is an emergency kill switch;
- `bot.max_trials_per_day` with an alert;
- an "только по инвайту" (invite only) mode.

**Binding:** a one-time link `https://t.me/<bot>?start=inv_<token>`; the DB stores the sha256 of the token, TTL 7 days.

### 7.7 Phase 2: public bot isolation

- `mtpanel-bot` (uid `mtpanel-bot`) does not open SQLite and does not know the master key. It has a single credential: the bot token.
- Communication with the worker is over the Unix socket `/run/mtpanel/rpc.sock`. The worker checks `SO_PEERCRED`: the uid must be `mtpanel-bot`. The methods are fixed: `bind_invite`, `start_trial`, `get_my_status(tg_id)`, `get_my_links(tg_id)`, `submit_renewal(tg_id, plan_id, proof_ref)`, `confirm_payment` (admin bot only).
- **Receipts:**
  - the size is checked (`file_size ≤ 10 MB`) before downloading;
  - the bytes are passed to `mtpanel-decode@.service` over a socket (socket activation, `Accept=yes`, `DynamicUser=yes`, `PrivateNetwork=yes`, `MemoryMax=512M`, `RuntimeMaxSec=20`);
  - images: `Image.open(f, formats=["JPEG","PNG","WEBP"])`, `DecompressionBombWarning` → error, `MAX_IMAGE_PIXELS=40e6`, first frame, re-encoding without EXIF;
  - PDF: magic bytes, `pdftoppm -r 100 -l 3` → PNG previews;
  - the bot passes the sanitized preview and the original to the worker, and the worker stores both in `proofs/` (`0640`).
- **Serving the original** is done with a separate button with a warning, with the headers `Content-Disposition: attachment; filename*=UTF-8''<generated name>`, `Content-Security-Policy: sandbox`, and `nosniff`.

---

## 8. Notifications

### 8.1 Channels

| Recipient | Primary channel | Fallback |
|---|---|---|
| Admin | `tg_admin` (Bot API via httpx, plain text without `parse_mode`) | `email_admin`: after 3 failures or if Telegram has been unavailable for more than 10 minutes. Key `fb:{orig_id}`, field `fallback_for` |
| User | Every enabled channel: `tg_user` if the account is linked and `notify_telegram=1`, and `email_user` if an email is set and `notify_email=1` (one outbox row per channel) | `email_user` copy (`fb:{orig_id}`) after a final `tg_user` failure, unless the message already has its `:email` sibling row. No usable channel: one `suppressed` row with a reason |

The row of the first channel (Telegram when deliverable, else e-mail) keeps the plain `dedup_key` of the event in 8.2; the e-mail row next to a Telegram row uses `<key>:email` and is created only when the plain row was created in the same call, so an existing plain row (earlier pass, or queued before both channels were used) adds nothing. The welcome message with links goes once per channel (`welcome:{user}`, `welcome:{user}:email`).

### 8.2 Events and deduplication keys

| Event | Template | `dedup_key` | `ref_expires_at` |
|---|---|---|---|
| Reminder | `user.reminder` | `rem:{rule}:{user}:{expires_at}` | yes |
| Expired | `user.expired` | `exp:{user}:{expires_at}` | yes |
| Renewed | `user.renewed` | `ren:{period_id}` | — |
| Links | `user.links` (`include_links=1`) | `links:{user}:{now_minute}` | — |
| Alert: fired / resolved / reminder | `admin.alert_*` | `alert:{id}:fire`, `alert:{id}:resolve`, `alert:{id}:repeat:{n}` | — |
| Device overage | `admin.device_over` | `devover:{id}`, `devover:{id}:max:{n}` | — |
| Digest (10:00) | `admin.digest` | `digest:{day}` | — |
| Phase 2: payments | `user.payment_*`, `admin.payment_unverified` | `pay:{id}:{event}` | — |

### 8.3 Reminder scheduler (every 5 minutes, idempotent)

- **Default rule:** `offset_days=-1`, `12:00`, `audience=user`, types `paid,trial,free`.
- **Admin digest at 10:00:** who expires today and tomorrow, who expired yesterday, device overages, unverified payments, nodes, mass pauses.
- **Candidates:** `status='active'`, expiry set, type matches, `expiry_date + offset == today_msk`, `now ≥ send_at`. `INSERT OR IGNORE` is applied to them.
- **A missed window** is sent late on the same day; if the day has passed, it is skipped.
- **Quiet hours** for users: 22:00–09:00 MSK.

### 8.4 Sender

- Every 5 s it claims up to 20 records: `pending → sending`.
- **Pre-send check:** if `ref_expires_at` is set and `users.expires_at ≠ ref_expires_at` or `status ≠ 'active'` → `cancelled`. For `user.expired`, `expires_at ≤ now` is additionally required.
- **Links** are rendered at send time. `body` stores the text with the mask `ee3f…***`.
- **Retries:** 1 min, 5 min, 15 min, 1 h, 3 h; after 6 attempts → `failed` and the `notify_failed` alert.
- **`sending` records stuck for more than 5 minutes at restart:**
  - admin channels → back to `pending` (at-least-once);
  - user channels → `unknown` with no resend, visible in the log.
- **Rate:** email — 1 message per 2 s, Telegram — no more than 20 messages per second.
- The «Восстановлено» ("Resolved") message for an alert is sent as a reply to the original message.

### 8.5 Templates

- Jinja2 `SandboxedEnvironment` + `StrictUndefined`.
- Editor: preview, validation on save, «вернуть по умолчанию» ("reset to default").
- **Telegram:** plain text. **Email:** `EmailMessage(policy=SMTP)` — CR/LF in a header causes an error.
- **Variables:** `name`, `username`, `expires_date`, `expires_human`, `days_left`, `days_word`, `plan_name`, `plan_price`, `links[{label,url,https_url}]`, `admin_contact`, `bot_link`, `amount`, `reason`.
- Default texts are as in the original draft.

---

## 9. Monitoring

### 9.1 Sources

- telemt over AWG (§6.1).
- TCP connect to `awg_ip:ssh_port` — only when the API does not respond. It makes it possible to tell "telemt is down" apart from "no host or tunnel".
- The probe VPS.
- `hostinfo`: disk, WAL, backups, `hubcheck`, the admin domain's certificate (a TLS handshake to our own domain — the `abort` in Caddy fires only after the handshake).

### 9.2 Probe agent (`probe/`)

1. `GET http://10.66.0.1:8081/probe/v1/targets` (`Authorization: Bearer <token>`). The response contains: `targets_version`, `[{entry_point_id, host, port, tls_domain, kind, node}]`, the `_probe` secret, and a control target. The cache is used only if the panel is unavailable.
2. **Route check:** for each target, `ip route get <ip>` must not go through `awg*`. Otherwise the probe run gets `route_ok=0`, `detail='route_via_tunnel'`, and the `probe_misrouted` alert is raised.
3. **Checks** run in parallel, with a 10 s timeout per level:
   - **L1 TCP:** connect, timing.
   - **L2 fake-TLS.** ClientHello with SNI = `tls_domain`, `client_random` = HMAC(secret, hello with zeroed random)[0:28] ‖ (digest[28:32] XOR LE-time). We verify the `server_random` of the ServerHello. Success proves that our telemt with our secret is responding, including through a mirror.
   - **L3 MTProto — optional** (`probe.l3_enabled=false`). Upstream readiness is already visible through `/v1/health/ready`.
   - **Control:** if the control target is unreachable, the probe run gets `control_ok=0`.
4. `POST /probe/v1/results` with `run_uuid`. On error the result goes to a spool (7 days) and is re-sent from oldest to newest, one probe run per request.

Rotation of the `_probe` secret is performed immediately after a probe run is accepted. `tls_bad_digest` outcomes within 60 minutes after rotation are not alerted.

### 9.3 Probe receiver (`mtpanel-ingest`, separate uid, no DB)

- Listens on `0.0.0.0:8081`. On the VM: `iifname "awg0" ip saddr 10.66.0.200 tcp dport 8081 accept`; everything else from awg0 is dropped (§11.1).
- **Authentication:** a static Bearer token, compared with `hmac.compare_digest(sha256(token), credential)`. The peer is already authenticated by AWG, and the address is restricted by nft.
- Body ≤ 1 MB, strict pydantic schema.
- **Endpoints:**
  - `GET /targets` — serves `targets/targets.json`, which the worker refreshes every 60 s;
  - `POST /results` — writes `inbox/<run_uuid>.json` atomically (tmp + rename; if the file already exists — 200 with no changes);
  - `GET /health` → `{"worker_ok": mtime(targets.json) > now−180}`.
- **Worker** (`ingest.consume`): re-validates, accepts `entry_point_id` only from the issued `targets_version`, inserts idempotently (`run_uuid UNIQUE`), deletes the file.
- Only probe runs with `started_at > now − 75 min` go to the alert rules. Older ones (re-sent from the spool) go only to the history.
- **If AWG is blocked from Russia:** spool and `probe_stale`. There is no public fallback path in phase 1.

### 9.4 Alert rules (`domain/alerts_rules.py`, thresholds in `settings`)

| Rule | Condition | Severity | Clearing |
|---|---|---|---|
| `node_api_down` | 3 consecutive failed fast polls | critical | 2 successful |
| `node_unreachable` | API and TCP:22 over AWG both unavailable | critical | any response |
| `node_not_ready` | `ready=false` for more than 5 min | warning | ready for 2 min |
| `node_restarted` | `process_started_at` changed without a job of ours | info | — |
| `version_drift` | version ≠ pinned for more than 10 min outside a rollout | warning | match |
| `node_api_auth` / `posture` | 401/403; `auth_header` or whitelist disabled | critical | fixed |
| `node_clock_skew` | \|skew\| > 10 s (warning), > 60 s (critical) | — | < 5 s |
| `panel_clock_skew` | §5.6 | critical | < 30 s |
| `sync_stuck` | "dirty" rows for more than 10 min while the node is alive | warning | cleared |
| `sync_error` | 400/409 after retries | warning | success |
| `sync_paused_mass_change` | §5.6 | critical | «Разрешить» ("Allow") |
| `node_drift` | §5.5 | info | — |
| `node_unknown_users` | §5.5 | warning | handled |
| `secret_unobservable` | empty `links.tls` | warning | — |
| `entry_sni_missing` | §5.5 | critical | fixed |
| `node_runtime_lag` | `in_runtime=false` in 2 full polls | warning | true |
| `node_conn_capacity` | > 80 % of `max_connections` | warning | < 70 % |
| `expiry_not_enforced` | §7.4 | critical | confirmed |
| `proxy_protocol_misconfig` | a mirror IP is among the active ones | warning | 1 h without repeats |
| `probe_fail` | not ok in 2 consecutive probe runs with `control_ok=1`, `route_ok=1` | critical (direct) / warning (mirror) | 1 ok |
| `probe_blocked_suspect` | all of the node's entry points fail, the node's API is healthy | critical | 1 ok |
| `probe_stale` | no probe runs for > 75 min | warning | arrived |
| `probe_misrouted` | `route_ok=0` | critical | ok |
| `device_over` | §6.3 | warning | episode closed |
| `awg_misconfig` | `hubcheck`: the peer does not have exactly its own /32, or forwarding=1 | critical | ok |
| `backup_failed` / `backup_stale` | error / no uploaded backup for > 3 h | warning / critical | ok |
| `notify_failed`, `disk_low` (< 15 %), `db_wal_large`, `tls_cert_expiry` (< 14 days) | — | warning | — |
| `release_available` | a new telemt release | info | — |

**Lifecycle:**
- `pending` (condition met, time threshold not yet reached) → `firing` (notification) → `resolved` (condition false for `ok_streak` consecutive checks; 2 by default).
- **Cooldown:** a repeat firing of the same `(rule, subject)` within 30 minutes after `resolved` does not send a new message. `transitions` is incremented, and the summary goes into the digest and into an edit of the original message.
- Unacknowledged critical alerts are repeated every 2 hours (`repeat:{n}`).
- «Подтвердить» ("Acknowledge") and «Заглушить 1 ч / 24 ч» ("Mute 1 h / 24 h") are available in the UI and in the admin bot.

**Node pause:** polling, alerts, synchronization and device accounting are turned off, and the probe returns `skipped` for the node's entry points. While a job is running (`maintenance_until`), alerts for the node are suppressed.

### 9.5 Who watches the watcher

1. All units have `OnFailure=mtpanel-notify-failure@%n` (curl to the Bot API, with no involvement of the worker).
2. **`mtpanel-probe-watch.timer`** on the probe VPS, every 5 minutes: `GET /probe/v1/health`. After 3 consecutive failures or `worker_ok=false`:
   - a message to the admin via a separate "watchdog" Telegram bot (the token is in `probe.toml`; it is not the admin bot's token) and via SMTP (separate restricted credentials);
   - repeated once an hour, then a recovery message.
3. Optional: `settings.monitoring.deadman_url` (healthchecks-compatible). The worker pings it every 5 minutes.

---

## 10. Deployment over SSH

### 10.1 Access model

- SSH **only over AWG**, user `mtpanel`, ed25519 key (`ssh_keys`, the private part is encrypted).
- `~mtpanel/.ssh` and `authorized_keys` are `root:root`, `0755`/`0644`:
  ```
  restrict,from="10.66.0.1",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" ssh-ed25519 AAAA… mtpanel@control
  ```
- sudoers (`/etc/sudoers.d/mtpanel`, checked with `visudo -c`):
  ```
  Defaults!/usr/local/sbin/mtpanel-node env_keep += "SSH_ORIGINAL_COMMAND"
  mtpanel ALL=(root) NOPASSWD: /usr/local/sbin/mtpanel-node --ssh
  ```
- **Host key:** bootstrap prints it, and the admin pastes the key into the node form **before** the first connection. asyncssh works only with `known_hosts=import_known_hosts(pinned)`. A key change (OS reinstall) is an explicit action, «Перепривязать ключ» ("Re-pin key"), with an audit entry.
- No user-supplied strings (names, email) end up in commands.
- **Damage limitation:** a compromised panel can replace the telemt binary, but it runs as `telemt` without root. There are no root paths driven by data from the panel (§10.2).

### 10.2 The `mtpanel-node` helper (Python 3 stdlib, single file)

The helper parses `SSH_ORIGINAL_COMMAND` via `shlex.split`, without a shell. The verb and arguments are checked against fixed patterns:
- version `^[0-9]+\.[0-9]+\.[0-9]+$`;
- sha `^[0-9a-f]{64}$`;
- IP — via the `ipaddress` module, ports — `1..65535`.

Files are accepted only through stdin, with a size limit and sha256 verification.

**Path rule:** root works only in root-owned directories. Temporary files go in the same directory, then `rename`. Everything under telemt paths (`/etc/telemt/access`, `/var/lib/telemt`) is executed via `setpriv --reuid=telemt --regid=telemt --clear-groups --no-new-privs --inh-caps=-all`.

| Verb | Action |
|---|---|
| `facts` | JSON: arch, libc, os-release, kernel, systemd, free space, occupied ports, whether ufw/firewalld are active and their rules for 443/8443, the telemt unit (`ExecStart`, `User`), `helper_version`, sudo/python |
| `put-binary <ver> <sha>` | stdin (≤ 64 MB) → `/opt/telemt/versions/<ver>/telemt` (`root 0755`), sha check; `setpriv … timeout 10 telemt --version` |
| `put-config <sha>` | stdin (≤ 1 MB) → `/etc/telemt/telemt.toml` (old file → `.prev`), `root:telemt 0640` |
| `put-access <sha>` | Only if `telemt.service` is not active. stdin → `access/access.toml` via setpriv |
| `read-config` | The root config of the current layout (for legacy — without the `access.*` tables) |
| `install-unit` | `telemt.service` and `mtpanel-expire.{service,timer}` from the built-in template, creates the lock file in advance, `daemon-reload`, disables the old unit (`*.legacy`) |
| `activate <ver>` | `current` → the version, `systemctl restart telemt` |
| `start` / `stop` / `restart` / `enable` / `disable` / `status` | `systemctl … telemt` |
| `rollback-config` | `.prev` → `telemt.toml`, restart |
| `apply-firewall --listen-port N --mirror-port N [--mirror-ip IP]…` | Renders nft inside the helper (§1.4), `nft -c`, writes to `/etc/mtpanel-node/nft.conf`, `systemctl restart mtpanel-nft` |
| `journal <n≤500>` | The tail of the telemt journal, with masking of `(?:ee|dd)?[0-9a-f]{32,}` and `secret=\S+` |
| `expire-sweep` | The only verb allowed to run not as root (uid `telemt`, from the timer), §7.4 |

There is no deletion (`purge`). Manual cleanup is described in `docs/operations/`.

Updating the helper means re-running bootstrap as root. `facts.helper_version` < the required one → the UI shows the bootstrap command.

### 10.3 Config template (`deploy/node/telemt.toml.j2`)

```toml
include = "access/access.toml"
[general]
use_middle_proxy = {{ node.use_middle_proxy }}
[general.modes]
classic = false
secure = false
tls = true
[general.links]
show = []

[server]
port = {{ node.listen_port }}
max_connections = {{ node.max_connections }}
proxy_protocol = false
proxy_protocol_header_timeout_ms = 500
proxy_protocol_trusted_cidrs = [{% for c in mirror_cidrs %}"{{ c }}",{% endfor %}]
{% if node.client_mss %}client_mss = "{{ node.client_mss }}"{% endif %}

[server.api]
enabled = true
listen = "0.0.0.0:{{ node.api_port }}"
whitelist = ["{{ hub_awg_ip }}/32", "127.0.0.1/32"]
auth_header = "{{ api_auth }}"
read_only = false

[[server.listeners]]
ip = "0.0.0.0"
port = {{ node.listen_port }}
proxy_protocol = false
announce = "{{ node.public_ipv4 }}"
{% if mirrors %}
[[server.listeners]]
ip = "0.0.0.0"
port = {{ node.mirror_listen_port }}
proxy_protocol = true
{% endif %}

[censorship]
tls_domain = "{{ node.tls_domain }}"
tls_domains = [{% for d in mirror_domains %}"{{ d }}",{% endfor %}]
mask = true
tls_emulation = true
tls_front_dir = "/var/lib/telemt/tlsfront"
```

Template requirements:
- **The first line is exactly `include = "access/access.toml"`, with no comment.** telemt parses `include` line by line and would include the comment in the path.
- The template has no comments, `metrics_listen` or `extra_toml`.
- `proxy_protocol_trusted_cidrs` is always set explicitly: `/32` for IPv4 and `/128` for IPv6; an empty list means rejecting all PROXY headers. If the key is not specified, telemt trusts `0.0.0.0/0` and `::/0`.

`access.toml` (`put-access`) declares all 8 tables, even empty ones: `[access.users]`, `user_enabled`, `user_expirations`, `user_ad_tags`, `user_max_tcp_conns`, `user_data_quota`, `user_rate_limits`, `user_max_unique_ips`. Otherwise a mutation lands in the root file and fails (`config_patch_not_atomic` / EACCES).

**`render.py` after rendering:**
- checks with the regex `\Ainclude = "access/access\.toml"\n` and verifies there is no `include` on any other line;
- parses both files through tomlkit;
- checks that all 8 tables are present, that the root file has no `access*`, and that `trusted_cidrs` is set explicitly;
- computes the sha.

### 10.4 Flows

**`jobs` are idempotent level-based tasks ("bring it to the desired state").** Each step first checks the fact (`facts`, `system/info`), then acts and records `jobs.step`. A job in status `running` with an expired `locked_until` is returned to `queued` (`attempts+1`) when the worker starts and is executed from the beginning: the steps already completed will be checked and skipped. The 23:30–00:30 MSK window is blocked (§7.4).

**Adding a server:**
1. The admin brings up AWG.
2. In the UI the admin fills in the form: name, `public_ipv4`, `awg_ip` (within the subnet), `tls_domain`, ports, `max_connections`.
3. The panel shows a bootstrap script (root):
   - installs `sudo`, `python3-minimal`, `nftables`, timesyncd, journald limits;
   - creates the users `mtpanel` and `telemt`;
   - installs `authorized_keys`, sudoers, the helper (with sha);
   - prints the host key.
4. The admin pastes the host key → job `node.check` (`facts`). If ufw/firewalld are active and block 443/8443, the installation refuses with a clear message.

**`node.install`** (steps):
1. `release.ensure`;
2. `put-binary`;
3. `stop`, if running;
4. render, `put-config`;
5. `put-access` — a snapshot of the desired state; the `user → rev` map is saved in the job payload;
6. `install-unit`, `apply-firewall`;
7. `activate` + `enable`;
8. wait for `GET /v1/health` (up to 90 s) and `version == pinned`;
9. full poll → `applied_rev = rev` from the snapshot **only** for the rows where the observed state matched the snapshot;
10. `status=active`.

On error → `status=error`, the log goes to `jobs.log`.

**Releases** (`telemt/releases.py`):
- Only `https://github.com/telemt/telemt/releases/download/<ver>/telemt-<arch>-linux-musl.tar.gz` and `.sha256` are downloaded.
- Redirects are allowed only to `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, and each hop is checked. Size limit: 64 MB.
- The archive's sha is verified against `.sha256` and against `deploy/telemt-releases.lock`. If the version is not in the lock file, explicit confirmation is required, showing the sha and the tag's commit.
- The hash is recorded in `telemt_releases` on the first download. Downloading again with a different hash is an error and an alert.
- Changing the pinned version in the UI is itself the admin's confirmation.

**Rollout** (version update):
1. `rollouts(to_version, node_ids)` is created. `settings.telemt.pinned_version` is **not changed** for now. New installations during a rollout install the old pinned version.
2. For each node in turn:
   1. `maintenance_until = now+10m`;
   2. `put-binary`;
   3. `activate new`;
   4. check: health within 60 s, ready within 120 s, the version matches, a full poll without drift;
   5. wait `upgrade.canary_wait_min (5)`.
3. **First failure:** `activate old` on that node, `state=halted`, an alert, and the remaining nodes are not touched. After that the admin chooses «Повторить» ("Retry"), «Откатить всё» ("Roll back all") or «Отменить» ("Cancel").
4. Success on all active nodes → `pinned_version = to_version`. A node that is paused is brought up to pinned on `resume`.
5. 3 versions are kept on disk.

**Config change** (mirror, domain, port, `max_connections`):
1. Render, diff in the UI, confirmation («рестарт оборвёт соединения на ноде на несколько секунд» — "the restart will drop connections on the node for a few seconds").
2. In the maintenance window: `put-config` → `restart` → health check.
3. On error → `rollback-config`.
4. If mirrors were changed — additionally `apply-firewall`.

**Pause:** `stop` + `disable`, `status=paused`.

**Resume:**
1. While telemt is stopped — `put-access` with a fresh snapshot, so that users deleted or rejected during the pause cannot connect.
2. `enable` + `start`, health check.
3. If necessary — an upgrade to pinned.
4. Full poll, `status=active`.

**Removal:** entering the node name to confirm → `stop` + `disable`, `status=removed`. Entry points get `retired_at` and disappear from links.

**`auth_header` rotation:** the new header goes into `api_auth_enc`, the old one into `api_auth_prev_enc`; `put-config` + `restart` in the maintenance window. On a 401 the client tries the old one. After a successful poll, `prev` is cleared.

**`install.sh`** («Скачать скрипт установки» ("Download install script") and `mtpanel node install-script <name>`):
- is assembled from the same templates;
- contains the pinned version and `tar_sha256`, and downloads from GitHub with verification;
- writes files via heredoc with `<<'EOF'`, sets up the layout and permissions of §1.4, the unit, nft;
- **does not overwrite an existing `access.toml`**. By default it contains only `_probe`; the flag «включить пользователей» ("enable users") adds everyone, and the UI warns about secrets;
- is idempotent.

**Adoption of a legacy node** (after cutover) is `node.install` with the fields prefilled from `read-config`:
- the binary is installed into `/opt/telemt`, and the drop-in unit is replaced by the managed unit;
- one restart, combined with the first rollout where possible;
- afterwards — a health check, a full poll without drift, probe green.

---

## 11. Security

### 11.1 Network

**GCP firewall:**
- `tcp:443` and `tcp:22` only from the egress `/32` (22 — or from the IAP range);
- `udp:<awg_port>` only from the public IPs of the nodes and the probe;
- everything else is denied.

**nftables on the VM** (`deploy/control/nftables.conf`):

```
table inet mtpanel {
  chain input { type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ip saddr <EGRESS>/32 tcp dport { 22, 443 } accept
    udp dport <AWG_PORT> ip saddr { <node/probe public IPs> } accept
    iifname "awg0" ip saddr 10.66.0.200 tcp dport 8081 accept
    iifname "awg0" drop
    meta l4proto { icmp, ipv6-icmp } accept }
  chain forward { type filter hook forward priority 0; policy drop; }
  chain output { type filter hook output priority 0; policy accept;
    ip daddr 169.254.169.254 meta skuid { mtpanel, mtpanel-ingest, mtpanel-bot, caddy } drop }
}
```

sysctl: `ip_forward=0`, `ipv6 forwarding=0`.

**Caddy:**

```
{ admin unix//run/caddy/admin.sock }
admin.example.com {
  @deny not remote_ip <EGRESS_IP>/32
  abort @deny
  tls { dns <provider> {env.DNS_API_TOKEN} }      # token only for the zone delegated via CNAME _acme-challenge
  header { Strict-Transport-Security "max-age=63072000; includeSubDomains" -Server }
  request_body { max_size 12MB }
  reverse_proxy unix//run/mtpanel-web/web.sock
}
```

- `trusted_proxies` is not set: Caddy overwrites `X-Forwarded-For` with the address of the TCP peer.
- The Caddy env file is `0600 root`.

**Application:**
- the middleware takes the IP from `X-Forwarded-For` (exactly one value, otherwise 400) and checks it against `allowed_admin_ips` from `/etc/mtpanel/mtpanel.toml`;
- a foreign IP gets 404;
- only Caddy can connect to the socket (directory `0750 mtpanel:caddy`);
- the list of allowed IPs is stored only in the file.

`mtpanel admin set-egress <ip>` regenerates `allowed_admin_ips`, the Caddyfile and the nft rules from a single source and prints the command `gcloud compute firewall-rules update …`.

### 11.2 Sessions, CSRF, headers

**Sessions:**
- cookie `__Host-mtp_sid` (32 bytes), `Secure; HttpOnly; SameSite=Strict; Path=/`, the DB stores the sha256;
- idle timeout 8 hours, absolute timeout 72 hours;
- a new id on sign-in, binding to the IP, "Выйти везде" (Sign out everywhere);
- a password change revokes the other sessions.

**CSRF:**
- a synchronizer token in a hidden form field and `hx-headers` on `<body>`;
- requests with `Sec-Fetch-Site: cross-site` and with `Origin` ≠ base URL are rejected;
- all mutations are POST + Post/Redirect/Get.

**Headers:**
- CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`;
- `nosniff`, `no-referrer`, COOP/CORP `same-origin`, `Permissions-Policy`, `Cache-Control: no-store`.

**htmx:** `<meta name="htmx-config" content='{"includeIndicatorStyles":false,"allowEval":false,"allowScriptTags":false,"historyCacheSize":0,"refreshOnHistoryMiss":true}'>`. There are no inline scripts and no `hx-on`. `|safe` is forbidden for user data (linter test). The QR code is SVG.

### 11.3 Password and sign-in

- Argon2id in a separate thread, minimum length 12.
- 5 failures in 15 minutes from an IP → the IP is blocked for 15 minutes.
- 20 failures in an hour → the account is blocked for 1 hour, and an alert is raised.
- Rate limit on `/login`: 30 requests per minute per IP.
- Unlock: `mtpanel admin unlock`.

### 11.3a As built in M1 (web core): accepted deviations from 11.1-11.3

These were found during implementation and independent review (including a real-Chromium attack harness) and are
intentional. The tests named after them in `tests/integration/test_web_*.py` and `tests/unit/test_web_*.py` pin them.

- **Middleware order** (outermost first): request id, security headers, exception safety net, client-IP allowlist,
  Origin/Sec-Fetch-Site guard, body limit, `/login` rate limit, router. Headers sit outside the safety net so they are also on
  the 400/404/500 pages the other layers produce.
- **`Origin: null`** is accepted when `Sec-Fetch-Site` is absent or `same-origin` (and a valid CSRF token is present): with
  the mandated `Referrer-Policy: no-referrer` browsers send `Origin: null` on same-origin form posts. Any other foreign Origin
  and any `cross-site` marker is refused. `Sec-Fetch-Site` is parsed as a comma-separated list; one `cross-site` element anywhere
  refuses the request.
- **`/login` CSRF** uses a double-submit cookie (`__Host-mtp_csrf`; `mtp_csrf` in dev) because no session exists yet.
  Redirects are `303`.
- **Blocked IP** (6th failure and later within the window): `429`, audited once per block (`auth.login_blocked`), not stored in
  `login_attempts` (nothing was checked, and it must not feed the account-lockout counter). A locked account is
  indistinguishable from a wrong password for the client; the lock shows only in the audit log (`auth.lockout`) and
  `mtpanel admin list`. The attempted username is stored only for an existing admin or a short name-like string, so a
  password typed into the name field is never persisted.
- **Sessions:** background htmx polls (GET without `HX-Boosted`) do not refresh `last_seen_at`, so the 8 h idle timeout works
  on live pages. The expiry round trip answers `401` + `HX-Redirect` to the page being viewed.
- **Extras beyond the design:** `X-Frame-Options: DENY`, `X-Robots-Tag: noindex, nofollow`, HSTS when `base_url` is https,
  `POST /logout/all`, `GET/POST /account/password` (re-verifies the current password, revokes other sessions), request body
  limit (1 MiB forms, 12 MiB multipart, `413`). The request id is not sent as a response header (a stranger's 404 must be
  byte-identical to an unknown-route 404); it appears in logs, audit rows and the 500 page. `/static` and `/healthz` need
  the allowlist but no login. Static files are cacheable for 1 h.
- **uvicorn** must run with `--no-proxy-headers --no-server-header` (the app cannot remove `server: uvicorn` itself).
- **Open items for later milestones:** the nightly retention task must call `auth.purge_stale` (design 6.7); the account
  lockout raises no alert yet (M2/M4); polled fragments must be GET requests and must not use the flash-popping base context.

### 11.4 Audit

The following are recorded:
- all mutations;
- sign-in and sign-out, failed sign-in;
- settings changes;
- display and export of links;
- download of `install.sh` with secrets;
- download of a receipt;
- "Разрешить" (Allow) in the mass-change guard;
- decisions on the Reconciliation ("Сверка") screen.

### 11.5 Secrets

- **Master key:** `/etc/mtpanel/master.key` (32 bytes, `0400 root`), available only to web and worker via `LoadCredential`. It is also kept offline.
- **Encrypted with AES-GCM:** the SSH key (user decision), `api_auth`, bot tokens, the SMTP password, `deadman_url`.
- **User secrets** are stored in plaintext in `users.secret`. Rationale: §C.
- **Backups** are encrypted with the age public key; the admin keeps the private age key and the master key offline.
- **Root of trust — the GCP project:** a disk snapshot contains `master.key`. IAM access to the project belongs only to the admin, project-wide SSH keys are disabled, and OS Login is enabled. The VM service account has only `roles/storage.objectCreator` on a single bucket. The bucket has Object Versioning, a retention policy of 30 days (Bucket Lock), and lifecycle deletion on day 90.
- **Logs:**
  - level `WARNING` for `httpx`, `httpcore`, `asyncssh`, `aiosmtplib`; the uvicorn access log is disabled;
  - a filter on the root handler with the patterns `bot\d+:[A-Za-z0-9_-]{30,}`, `\d{8,10}:[A-Za-z0-9_-]{35}`, `secret=[^&\s]+`, `Authorization:\s*\S+(\s+\S+)?`, `Bearer\s+\S+`, `(?:ee|dd)?[0-9a-f]{32,}`;
  - the same filter (`redact.py`) is applied to `jobs.log`, `last_error`, `last_poll_error`;
  - telemt response bodies are not included in error texts.
- **Secrets in node journals:** `RUST_LOG=…,telemt::links=off` in the unit (§1.4). A contract test checks that after POSTing a user, that user's secret does not appear in `journalctl`.

### 11.6 Admin bot (inside the worker)

- Only updates where `from_user.id ∈ telegram.admin_user_ids` **and** `chat.type == "private"` are processed. All others are silently ignored.
- **Permissions:** `/status`, `/alerts`, `/user <search>` (status, expiry and devices only — no links or secrets), `/expiring`, "Подтвердить" (Acknowledge) and "Заглушить" (Mute) for alerts, and in phase 2 "Подтвердить платёж" (Confirm payment).
- `callback_data` (`ack:<id>`, `pay:<id>`) is checked against the DB before the action: the object exists and is still open.
- Rejecting payments, renewal and deletion are **only in the panel**.

### 11.7 SSRF, injections, supply chain

- Outgoing requests go only to the nodes' `awg_ip` (subnet check), the fixed GitHub and Telegram hosts, SMTP from the settings, and `deadman_url` (https only). URLs entered by a user are never requested.
- Node fields are validated: `public_ipv4.is_global`, ports, `tls_domain` is a hostname.
- There is no `extra_toml` in phase 1; typed fields are added if needed.
- SSH: only a forced command and `shlex`. There is no `shell=True` anywhere.
- `uv lock` with hashes, `pip-audit` in CI, monthly dependency updates, static assets are vendored with a sha.

---

## 12. Migration and cutover

### 12.1 Importer (`mtpanel import legacy`)

**Inputs:**
- `--telemt-toml` — one file per node; users are taken from the primary node, and the secondary is checked for equality of `access`;
- `--meta users_meta.json`;
- `--notify-log notification_log.jsonl`;
- `--old-config config.toml`.

**Modes:**
- `--dry-run` (the default);
- `--sync` — a repeatable upsert by `username`. While no node is in `managed`, users that have disappeared from the source are marked `deleted`;
- `--apply`.

| Source | Destination |
|---|---|
| `[access.users]` | `users(username, display_name, secret)` |
| `[access.user_expirations]` | Parsed both as a TOML datetime and as a string; compared by instant. `T20:59:00Z` is carried over as is. Any other instant is also **carried over as is**, with `expiry_nonstandard=1`, and goes into the report. With no expiry: the plan "Импорт (не назначен)" (Import (unassigned)), unlimited, the tag "проверить" (review) |
| `[access.user_enabled]=false` | `status='disabled'`, `disabled_reason='admin'` |
| Expired (`expires_at ≤ now`) | `expiry_applied_at = expires_at`; `notifications(status='suppressed', dedup_key='exp:{user}:{expires_at}')` (or `sent`, if the legacy data has the sent flag set) |
| Legacy sent flags for the current expiry | `notifications(status='sent', dedup_key='rem:<rule>:<user>:<expires_at>')` |
| `notification_log.jsonl` | `notifications(template_key='legacy.<type>', dedup_key='legacy:{sha(line)}')` |
| `users_meta` | `email`, `notify_email`, `legacy_peak_*` |
| `[[links]]` | Mapping wizard: node, `direct`/`mirror`, `mirror_source_ip`, `sort_order` |
| Non-empty limits (`user_max_*`, `data_quota`, `rate_limits`, `ad_tags`), `[access]` `*_global_each` | Report. Per-user limits will become `limits_clear`; global ones are a blocking error, fixed manually |

**Mandatory check:** for every user, `build_links()` of the new panel matches the old one byte for byte, according to `[[links]]`. Any discrepancy aborts the import.

### 12.2 Shadow mode (before cutover, milestone M2)

1. **Preparation:** control VM, Caddy, nft, AWG to both nodes and the probe (§1.7). Check whether the mirrors send PROXY and to which port.
2. **`legacy-shadow.sh`** — generated by the panel (`mtpanel node legacy-shadow-script <node>`), run on each node in the night window, **1 restart**:
   1. The old panel and its timers (on the primary), as well as `telemt-access-sync.timer` (on the secondary), are stopped for the duration of the edit.
   2. The script checks the sha256 of the current `/etc/telemt.toml` against the file the panel rendered the patch from. On mismatch it refuses.
   3. It writes a patch prepared via tomlkit that preserves everything else:
      - `[server.api]`: `enabled=true`, `listen="0.0.0.0:9091"`, `whitelist=["127.0.0.1/32","10.66.0.1/32"]`, `read_only` as it was, `auth_header` empty — the old panel keeps working;
      - if there are mirrors — a `:8443 proxy_protocol=true` listener and an explicit `proxy_protocol_trusted_cidrs`;
      - `general.links.show=[]`.
   4. A unit drop-in: `Environment=RUST_LOG=info,telemt::links=off`.
   5. The node's nft table (§1.4).
   6. With a warning in the UI: `journalctl --rotate && journalctl --vacuum-time=1s` — the legacy journals contain all the links.
   7. Restart telemt, then start the old panel and timers.
   8. Check that `[server.api]` survived the next run of `telemt-access-sync` on the secondary node.
3. **Mirrors:** backend `:8443` + `send-proxy-v2` + the parameters of §1.5, reload. The links do not change: they point to the mirror's IP, port and SNI.
4. `mtpanel import legacy --sync`; nodes are added as `layout='legacy'`, `mode='observe'`. Polling, device accounting and minimal alerts work. The `--sync` import is repeated as the old panel changes. The goal is 0 unexpected discrepancies.

At this stage the API without `auth_header` is reachable only from `127.0.0.1` and `10.66.0.1` (whitelist + nft). This is a deliberate compromise of the transition period.

### 12.3 Cutover night

The window starts no earlier than 00:30 and ends no later than 23:30 MSK: the cutover does not cross 23:59.

1. **Freeze:** `systemctl disable --now` for the old panel and `multi-telemt-panel-notify.timer` (primary node) and `telemt-access-sync.timer`/`.service` (secondary). The `telemt-access-export` key is removed from `authorized_keys`. The files are kept for rollback.
2. **Import:** fresh copies of the files → `import legacy --sync` dry-run → check the report → apply.
3. **`cutover-node.sh`** — generated by the panel, run on each node as root, **1 restart**:
   1. Check the sha of `/etc/telemt.toml` (the one that was imported).
   2. Bootstrap (§10.4: users, helper, sudoers, `authorized_keys`, timesyncd, journald).
   3. Layout of `/etc/telemt/`:
      - `telemt.toml` = the non-`access` content of the legacy file, `include` as the first line, `[server.api]` with `auth_header` and `read_only=false`, `whitelist` hub + `127.0.0.1`;
      - `access/access.toml` = all 8 tables from the legacy file (missing ones are empty);
      - lock file, permissions per §1.4, `/var/lib/telemt`.
   4. Drop-in: `ExecStart=<current binary> /etc/telemt/telemt.toml`, `User=telemt` + `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `WorkingDirectory=/var/lib/telemt`, `ReadWritePaths`, `RUST_LOG`.
   5. `mtpanel-expire.timer`.
   6. Restart, wait for health via `127.0.0.1` with the header.
   7. `/etc/telemt.toml` → `/etc/telemt.toml.legacy`.

   Listeners, ports, domains and secrets do not change, so **the links stay the same**.
4. The panel (which already knows `api_auth`) does a full poll in `observe`. There must be 0 unexpected discrepancies. The expected ones are printed as a list: `expire_disable` N, `probe_create` 1, `limits_clear` K.
5. The admin confirms the list → `mode='managed'`.
   - The first mutation is a POST `_probe`. It checks the write path (lock, rename, permissions, `read_only`). Failure → the node returns to `observe` with an alert.
   - Then the confirmed set is executed (with the mass-change guard approval). The count of mutations must match the set **exactly**.
6. **Smoke test:**
   - a test user appears on both nodes within ≤10 s;
   - a phone connects through all 4 entry points;
   - deletion removes the user from the nodes;
   - there are no mirror addresses in the active IPs;
   - L1/L2 from the probe, if it is already deployed.
7. **After the 7-day rollback window:**
   - `shred -u` for the legacy files copied to the VM;
   - remove the old panel, its uid, `/etc/sudoers.d/telemt-panel`, the Caddy site, `/etc/telemt.toml.legacy`.

### 12.4 Rollback

- **Before step 5:** on the node, restore `/etc/telemt.toml.legacy`, remove the drop-in, restart. Enable the old panel and timers.
- **After step 5:**
  1. `systemctl stop mtpanel-worker` — before enabling the old timers;
  2. `mtpanel export legacy` generates the `[access.*]` tables and `users_meta.json` from the DB;
  3. a script merges them into the `.legacy` file;
  4. then as above, plus restore the file permissions for the old panel.

### 12.5 Later

In M6 — adoption per §10.4: the binary and unit come under panel management, one restart, combined with the first rollout.

---

## 13. Operations

### 13.1 Backups

- **`mtpanel backup create`** (hourly):
  1. `VACUUM INTO` a temporary file;
  2. `PRAGMA integrity_check` and a row count (the result is written to `backups`);
  3. zstd → age(pub) → `backups/<kind>-<UTC yyyymmddThhmmssZ>.sqlite.zst.age`. *(As built in M1 the archive holds only the SQLite database; `proofs/` does not exist before M8, when the format becomes a tar.)*
- **Locally:** 48 hourly and 14 daily (user decision).
- **Uploader:** `gcloud storage cp` with unique names; it writes the result to `/var/lib/mtpanel-upload/last.json`.
- **`hostconf`** adds the hub's AWG config, `mtpanel.toml` and the Caddyfile daily.

### 13.2 Restore and safe mode

`mtpanel backup restore <file>`: the age key is passed via stdin and deleted after use.

1. The restored DB gets:
   - `settings.sync.global_paused=true`, `restore.pending=true`;
   - all nodes in `mode='observe'`;
   - `pending` and `sending` notifications with `created_at ≤ backup_at` → `cancelled`;
   - the `expiry` and `notify.planner` loops are paused.
2. The Reconciliation after restore ("Сверка после восстановления") screen. Per user and node, with default options:
   - present on the nodes, absent from the DB → "Принять с ноды" (Accept from node);
   - expiry on the nodes is later than in the DB → "Принять срок с ноды" (Accept expiry from node): the maximum across nodes is taken, `subscription_periods.source='restore'`, and "платёж восстановить вручную" (restore the payment manually) goes into the report;
   - the secret differs → take it from the node;
   - anything else is the admin's choice.
3. "Применить" (Apply) updates the DB. "Включить управление" (Enable management) lifts the pauses and switches the nodes to `managed`, only when there are 0 unresolved rows.

### 13.3 Panel upgrade (`upgrade.sh <sha>`)

Blackout window: 23:30–00:30 MSK.

1. `uv sync --frozen` in `/opt/mtpanel/releases/<sha>`.
2. `mtpanel backup create --kind pre_upgrade` (outside rotation).
3. `systemctl stop mtpanel-*`. telemt keeps enforcing expiries, `expire-sweep` runs, the probe accumulates a spool.
4. `alembic upgrade head`.
5. Switch the `/opt/mtpanel/current` symlink, start, `mtpanel selftest`.

**Rollback:** restore the pre-upgrade snapshot and the old symlink, without a downgrade.

On start, every process compares `alembic_version` with the head of its own code and, on a mismatch, exits with a clear error.

### 13.4 Resources and other

- **VM:** e2-small (2 vCPU shared, 2 GB), not Spot; pd-balanced 30 GB, 1 GB swap; a static external IP.
- **`mtpanel selftest`:**
  - DB and migrations, master key, `hubcheck`;
  - node APIs, `ping -M do -s 1252` to the nodes (MTU);
  - SMTP and Telegram test;
  - freshness of the probe and the backup, certificate expiry.
- **Emergency egress IP change:** `mtpanel admin set-egress`.
- **Drills** (M7): master key + age key → new VM → restore → safe mode → reconciliation → `managed`.

---

## 14. Milestones

### Phase 1

**M1. Foundation, data, backups**

Scope:
- repository, `mtpanel.toml`, DB and Alembic (forward-only), `crypto`, CLI wrapper;
- systemd units, tmpfiles, Caddy (UDS, admin socket), VM nft;
- login, sessions, CSRF, allowlist, headers, rate-limit, audit;
- users, plans, entry points, node registry (without SSH), links and QR, read-only UI;
- importer `--dry-run`/`--sync`;
- hourly backups, `upload`, `hostconf`, `restore` with safe mode;
- CI.

Criteria:
- From a foreign IP, Caddy drops the connection; a forged XFF on the socket yields 404.
- The 6th failed login attempt locks out login; the CSRF, cookie and header tests are green.
- `mtpanel` refuses to run as root; through the wrapper it works.
- Import of real files: 100% byte-for-byte match of links; a report on non-standard expiry dates; a repeated `--sync` is idempotent.
- A backup appears in GCS every hour; `gcloud storage rm` for an object from the VM is rejected.
- Restore on a clean VM comes up in safe mode.

**M2. Observation, devices, minimal alerts**

Scope:
- `TelemtClient`, `poller.fast/full`, clock offset, an observe report with discrepancy classes, `legacy-shadow.sh`;
- `DeviceTracker`, `ip_presence`, `device_runs`, daily aggregates, traffic deltas, live overview, charts, retention;
- outbox for admin channels (`tg_admin` + `email_admin`) and rules: `node_api_down`, `node_unreachable`, `node_clock_skew`, `device_over`, `proxy_protocol_misconfig`, `entry_sni_missing`, `backup_failed/stale`, `disk_low`;
- `OnFailure` notifications, optional `deadman_url`;
- shadow mode in production (§12.2).

Criteria:
- Both production nodes are in `observe`, with 0 unexpected discrepancies.
- A stopped telemt → a Telegram message in ≤ 4 min.
- On staging, after `awg-quick down` and a telemt restart, the proxy works.
- Devices:
  - 3 IPs for ≥ 11 min on 2 nodes with a 2-device plan → one episode and one notification;
  - 3 IPs for 9 min → no flag;
  - hypothesis: a polling failure never increases `S`.
- A user mutation on fake telemt (`config_reload_count++`) produces no traffic spike; a process restart produces no negative deltas.
- 1000 users × 3 nodes: a tick is processed in < 2 s.

**M3. Management and cutover**

Scope:
- reconciler (snapshot, `applied_hash`, `/disable` fast path), retries, handling of nodes in `error`;
- `expiry` (`UPDATE … RETURNING`), helper with `expire-sweep` + bootstrap;
- renewal (including enabling disabled users), "Изменить срок" (Change expiry), payment ledger, history;
- `_probe` (limits, rotation);
- mass-change guard and clock protection, the "Сверка с нодами" (Node reconciliation) and "Сверка после восстановления" (Post-restore reconciliation) screens;
- `email_user`: reminder, "истёк" (expired), "продлён" (renewed), digest;
- `sync_*`, `expiry_not_enforced`;
- probe-watch on the probe VPS;
- `cutover-node.sh`, `export legacy`, cutover.

Criteria:
- Creation, renewal, disabling and deletion reach all nodes in ≤ 10 s.
- A node is switched off for 30 minutes → it catches up without manual action.
- On a fake clock, the cut happens at 23:59:00 + ≤ 60 s, with confirmation.
- With the panel–node link severed, `expire-sweep` disables the user at 23:59 + ≤ 65 s.
- A renewal-versus-cut race (a test with a pause between `SELECT` and `UPDATE`): there is neither a missed cut nor a false "истёк".
- A bug that disables 30% of users → pause, alert, then 0 mutations.
- Restore of a 12-hour-old backup → 0 deletions and 0 expiry-date rollbacks.
- 300 cuts × 3 nodes complete in < 60 s.
- Worker stopped → probe-watch messages the admin in ≤ 20 min.
- Production cutover: 0 unexpected discrepancies; the number of mutations = the confirmed set + 1 POST `_probe`.

**M4. Notification center and admin bot**

Scope:
- full outbox, reminder rules, template editor;
- admin bot (aiogram in the worker): commands, confirmation, muting;
- all alert rules, hold-down and cooldown, fallback channel.

Criteria:
- No repeated sends to users, even across worker restarts (stuck ones → `unknown`).
- A renewal cancels the pending "истёк" and starts a new reminder cycle.
- Blocked Telegram (mock) → an email to the admin after 3 attempts.
- 5 transitions in 30 minutes → 1 firing message + no more than 1 recovery message.
- The bot ignores a non-admin in a group and in a private chat.

**M5. Probe**

Scope:
- agent L1 + L2 (L3 optional), route check, spool;
- `mtpanel-ingest` (uid, file-drop, Bearer);
- matrix in the UI, `probe_*` alerts.

Criteria:
- The L2 contract test against a real telemt is green, including through HAProxy with PROXY v2.
- nft drop of `:8443` on a test node → `probe_fail` in ≤ 60 min.
- Disabling AWG on the probe → `probe_stale` after 75 min; flushing the spool afterwards does not flip the current alerts.
- `AllowedIPs=0.0.0.0/0` on the probe → `probe_misrouted`.
- The ingest process cannot open the DB (a permissions test).

**M6. Deployment over SSH**

Scope:
- releases (lock file, redirects), full helper, bootstrap;
- `install`, rollouts, `config`, `firewall`, `pause`/`resume`, `remove`, `rotate_auth`, adoption;
- `install.sh`.

Criteria:
- A clean Debian 12 or Ubuntu 24.04 with AWG already set up → a working node with all users in < 10 min; links work from a phone.
- A "broken" version → automatic rollback on the canary, rollout `halted`, the remaining nodes and pinned ones untouched.
- `kill -9` of the worker in the middle of an upgrade → the task runs to completion after the restart.
- Adoption of a legacy node without changing links, probe is green.
- `install.sh` on a clean VM → the reconciler fills in the users; a repeated run does not touch `access.toml`.
- The Docker test (real sshd + sudo) is green; injections `put-binary "1.0;rm -rf /"` are rejected.
- From uid `telemt`, writing to `telemt.toml`, `/opt/telemt` and the helper is impossible; `PATCH /v1/config` → error.

**M7. Hardening and operations**

Scope:
- review against the §11 checklist;
- drills;
- `selftest`, `upgrade.sh`, `set-egress`;
- `docs/operations/`, `docs/operations/migration.md`, a security note (M7, not written yet);
- a load-test run.

Criteria:
- Loss of the VM → recovery from GCS and exit from safe mode in ≤ 1 h.
- `selftest` is green in production.
- A panel upgrade with rollback has been rehearsed.

### Phase 2: public bot

**M8. Bot: linking and self-service**

Scope:
- table migration, the `mtpanel-bot` process (uid, RPC);
- invites, "Мои ссылки" (My links, with QR), "Мой срок" (My expiry), `tg_user` → `email_user`;
- trial period with an on/off switch and a daily limit.

Criteria:
- An invite is single-use, with a TTL.
- A repeat trial period from the same Telegram account is rejected.
- The reminder arrives in the bot if the user is linked, and by email if not.
- The bot process cannot open the DB; the RPC rejects a foreign uid.

**M9. Self-renewal with a receipt, and reconciliation**

Scope:
- `mtpanel-decode`;
- `unverified` renewal;
- "Сверка" (Reconciliation), confirmation (panel and bot), rejection with a rollback preview;
- limits, a repeated-receipt flag, an accumulation alert.

Criteria:
- Receipt → the expiry is extended on the nodes in ≤ 15 s.
- Rejection rolls the date back in all variants: with no subsequent periods, with subsequent renewals, with a subsequent `admin_edit` (manual date), with a plan reversion. The user is disabled on all nodes and notified.
- Polyglot files and decompression bombs are rejected; the PDF preview is built in a sandbox.

---

## 15. Testing

**Unit** (`tests/unit`):
- `timeutil` (23:59 MSK ↔ `T20:59:00Z`, month ends);
- `links` (the old tests + `parse_secret_from_tg_link`);
- `desired`, `plan_mutation` — a table "observed × desired → POST / PATCH(fields) / enable / disable / DELETE / nothing", including `obs_secret_fp=NULL`;
- `classify`;
- `guard` (thresholds, exclusion of cuts);
- `DeviceTracker`: table-driven scenarios and hypothesis — `S_partial ≤ S_true`, window K=11, invalidity when a tick is skipped, `below_since` on partial ticks;
- `octet_delta` (a new user in a known generation, restart, idle reset);
- billing rollback (all branches);
- reminder scheduler (deduplication, quiet hours, missed windows, `ref_expires_at`);
- templates (sandbox, `plural_ru`, masking);
- `render.py`: golden files, the first line `include` without a comment, no `include` on any other line, all 8 tables, explicit `trusted_cidrs` with /32 and /128;
- importer on fixtures (odd expiry dates, string or datetime, missing expiry, `enabled=false`, limits);
- ingest schema and Bearer;
- security middleware (XFF, CSRF, cookie, rate-limit, headers);
- `redact.py` (the bot token never reaches the output through any logger);
- parsing of `hubcheck` output.

**Integration tests with fake telemt** (`tests/integration/fake_telemt/`):
- A Starlette application: `/v1/users*` (GET, POST, PATCH merge with `null`, DELETE, enable/disable), `active-ips`, `health*`, `system/info` (`config_reload_count` grows on every mutation, counters are not reset), `stats/summary`, `config` (GET), `security/posture`;
- behavior: an envelope with `revision`, 401, `409 user_exists`, 404, `last_user_forbidden`, 202, `links.tls`;
- fault injection; multiple instances; a shared `FakeClock`.

Scenarios:
- propagation of changes and catching up after downtime;
- drift that bypasses the panel → auto-correction; unknown names → an alert without deletion;
- the 23:59 cut and the race with renewal;
- mass-change guard;
- restore of an old DB → reconciliation without destructive mutations;
- observe → managed with an exact set of mutations;
- device episodes;
- `node.install` and rollout against a fake node: the helper is replaced by a fake, `kill -9` in the middle of a task.

**Docker** (`tests/docker`, mandatory on PRs): a debian:12 container with real sshd and sudo; systemctl and nft are replaced by shims in PATH. The following are checked:
- forced command and `env_keep` for `SSH_ORIGINAL_COMMAND`;
- verb parsing, rejection of injections;
- file permissions of §1.4;
- `setpriv` paths;
- `put-access` is rejected while the unit is running.

**Contract tests with a real telemt** (a pinned version; the same suite is run against the fake). Layout of §1.4, API on `127.0.0.1` with `auth_header`, `use_middle_proxy=false`, `tls_emulation=false`, unprivileged ports:
1. POST with our secret → the secret is present in `links.tls`.
2. A repeated POST → 409.
3. PATCH merge; `expiration_rfc3339=null` removes the expiry; `null` for limits clears them.
4. POST, PATCH and DELETE write only `access/access.toml`; `telemt.toml` is byte-for-byte unchanged; `PATCH /v1/config` returns an error.
5. `last_user_forbidden`.
6. DELETE of a nonexistent user → 404.
7. `/disable` terminates a live session (L2 client).
8. A PATCH with the same secret does not terminate the session (regression).
9. PROXY v2 from a trusted address → the real src appears in `active_ips`; from an untrusted one → rejection.
10. **The time for an IP to leave `active_ips` after a client disappears without a FIN** (nft DROP) — both directly and through HAProxy with the §1.5 parameters. The result is recorded and compared with `sustain_minutes`.
11. API mutations do **not** reset other users' `total_octets`.
12. After a user POST, that user's secret does not appear in `journalctl`.
13. An `include` line with a comment breaks startup — this records why a comment is forbidden.
14. Probe L2 (and L3, if enabled).

**E2E on staging** (GCE + a cheap VPS node with AWG):
- install → user → a real Telegram client through all entry points, including the mirror;
- `mtpanel debug expire-in <user> 2m` (only `env=staging`, with audit) → session cut off; the same with `awg0` stopped on the node (`expire-sweep` fires);
- pause and resume, rollout and rollback;
- probe from Russia; `nft drop` of a port → alert;
- stopping AWG → `node_unreachable`, while the proxy keeps working for users;
- backup and restore drills;
- `mtpanel selftest` after every panel deploy.

**CI:**
- on every push: ruff, mypy, `pytest -m "not contract and not docker"`, `pip-audit`, migrations from scratch to head;
- on PRs and nightly: docker and contract.

---

## Appendix A. Verified telemt facts (v3.5.11)

- **`include` is processed line by line**, on any line of any file (`src/config/load/includes.rs`). The path is taken as `rest.trim().trim_matches('"')`, so a comment on the line breaks the path.
- **API write** (`src/api/config_store/atomic.rs`):
  - flock on `<root config>.lock` next to the root file, `O_CREAT|O_NOFOLLOW`, `nlink==1` is required;
  - a temporary `.telemt.tmp-*` file is created in the target file's directory, then renamed;
  - `fchown` and permissions are copied from the existing file.

  Therefore, with the §1.4 layout, user mutations work, while writes to `telemt.toml` are impossible.
- **`access.*` tables are written to the file that owns them**; a table that exists nowhere goes into the root file; if more than one file is affected → `409 config_patch_not_atomic`.
- **`PATCH /v1/config`** is allowed for `general, timeouts, censorship, upstreams, dc_overrides, web` and `server.listeners`. The panel does not use it; with a root-owned `telemt.toml` it fails.
- **A bind failure of the API or of `metrics_listen` terminates the process** (`src/maestro/orchestrator.rs`). Hence `listen = 0.0.0.0` + whitelist + nft.
- **Links are printed on hot reload** (`src/config/hot_reload/reporting.rs`, target `telemt::links`, info) regardless of `general.links.show`. The default filter is `warn,telemt::links=info`; if `RUST_LOG` is set, it is used in its entirety.
- **`config_reload_count` grows on every observed config update**, that is, on every API mutation. `Stats` are preserved. A reset happens on a process restart, on a generational reload (`/v1/system/reload`, `PATCH /v1/config?reload=…`) and after 24 hours of user inactivity.
- **Client socket:** TCP keepalive `timeouts.client_keepalive=15` s (both time and interval), plus `TCP_USER_TIMEOUT` = `client_ack`.
- **`unknown_sni_action` defaults to `drop`.** `proxy_protocol_trusted_cidrs` defaults to `0.0.0.0/0, ::/0`. `server.max_connections` defaults to 10000.
- **`stage_user_credential`** terminates sessions only when the credential changes or on `enabled=false`.
- **Expiry is checked only at authentication.**
- **`UserInfo`** contains the limits (`max_tcp_conns`, `max_unique_ips`, `data_quota_bytes`, `rate_limit_*`, `user_ad_tag`); `Patch<T>` supports `null`.
- **Runtime base dir** equals the config directory if cwd is `/`. Hence `WorkingDirectory=/var/lib/telemt` is needed.
- **Releases:** `*.tar.gz` + `*.tar.gz.sha256`, tags without `v`. `release.yml` sets `overwrite_files: true`, so assets can be replaced — hence the lock file in the repository.
- **`/v1/users` has no pagination.** A lightweight endpoint: `/v1/stats/users/active-ips`.
- **Fake-TLS** tolerates a clock skew of ±120 s.

## Appendix B. Risks

1. **Stale connections through mirrors.** They depend on the mirror configuration; they are measured by contract test no. 10. If it is exceeded — a warning in settings and keepalive tuning.
2. **Availability of AWG and the Telegram API from Russia for the probe and probe-watch.** A spool and an SMTP fallback exist.
3. **Behavior of the legacy `telemt-access-sync` when `[server.api]` is edited.** Verified in step 2.8 of §12.2 before cutover.
4. **The exact fake-TLS format for L2.** Cross-checking against the source code and a contract test.
5. **DNS-01** depends on the provider (open question 1).

## Appendix C. Rejected and partially accepted review remarks

| Remark | Decision | Why |
|---|---|---|
| ops M5: change the config through `/v1/system/reload` (drain) instead of a restart | Rejected | A generational reload recreates `Stats` and the IP tracker: traffic deltas and the device window would break. It has readiness preconditions (TLS-front cache, ME pool) and an unclear interaction of drain with `/disable`. Config changes are rare, are made in the 04:00–06:00 window, and Telegram clients reconnect within seconds. Rule: the panel never calls reload |
| correctness 6: IPv4/24 as the default device key | Rejected; the `devices.ipv4_prefix` setting exists | telemt's keepalive (15 s) caps the delay before a stale IP leaves at about 2.5 min, less than the 10-min window. Keepalive and timeouts are set for mirrors. A /24 would undercount different devices of the same operator. The flag only notifies. The actual time for an IP to leave is measured by a contract test |
| correctness 25: `anchor_day` | Rejected | The renewal form is editable, and the user's decision does not change |
| security M3: both bots and ingest outside the worker, RPC for the admin bot | Partially | Ingest is moved out (own uid, no DB and no key). The phase 2 public bot is moved out with RPC. The admin bot stays in the worker: it accepts only updates from api.telegram.org and discards everything except `admin_user_ids` in a private chat. A separate process and RPC would add a lot of complexity for little gain |
| security M5: encrypt receipts and (per the original draft) user secrets with the master key | Rejected (scope minor 4 accepted) | The same uid on the same disk reads the key, and a disk snapshot contains the key too. There is no protection against a real threat. Backups are encrypted with age; the GCE disk is encrypted by the platform. Only infrastructure secrets are encrypted |
| security B1 / ops M10: fix `awg show dump` | Not needed | The `awgstat` timer and the `awg_down` rule are removed (scope M6): from the VM, "the tunnel is down" and "the host is down" are indistinguishable, and `node_unreachable` suffices. What remains is the root `hubcheck`, which writes only boolean results |
| security m1: HMAC + nonce for ingest | Replaced with a Bearer token (scope M6) | The peer is already authenticated by AWG and nft. If the VPS is compromised, any key leaks. Idempotency is provided by `run_uuid` |
| ops M12: commit-confirm for nft on the node and `lock_ssh` | Rejected | The panel's table filters neither port 22 nor the AWG port, so it cannot be used to lock out access. `lock_ssh` is removed |
| ops m13: helper self-update with an offline signature | Rejected | The helper changes rarely; re-running bootstrap is simpler and does not require a separate key infrastructure |
| scope M6: ingest as a task inside the worker | Rejected in favor of security M3 | A separate uid without DB access is a cheap and clear trust boundary for data coming from Russia |
| scope M7: remove `apply-firewall`, docker tests, `node_deployments` | Partially | `node_deployments` is merged into `jobs`; `purge` and `extra_toml` are removed. `apply-firewall` is kept: when mirrors change, the list of trusted IPs for 8443 changes. The docker test is kept: errors of the sudo `env_reset` kind are visible only with a real sshd and sudo |
| scope minor 3: remove `user_node_daily`, `alert_events`, flapping | Partially | `node_samples`, `alert_events`, `notification_attempts` and flapping (replaced by hold-down and cooldown) are removed. `user_node_daily` is kept: per-node statistics are a user requirement |
| correctness 5 / scope: `/disable` or PATCH | `/disable` accepted | Matches the user's decision literally; PATCH remains for the other fields |
| ops M1: healthchecks.io as the primary dead-man | Made optional | The primary watchdog is probe-watch, with no third-party services, plus `OnFailure` |
| scope M3: adoption as a separate code path | The opposite was accepted | Adoption is `node.install` with prefilling; there is no separate `adopt_layout` |

---

## Remaining open questions for the user

> **Status (2026-10-06): both questions are answered by the owner** (see the development plan, user decisions). (1) DNS provider: **Cloudflare**. (2) Bot self-renewal counts from **max(old date, today)**, i.e. option (a). The text below is kept as originally reviewed.

1. **Which DNS provider serves the admin panel's domain?** The answer determines how Caddy is built (`caddy-dns/<provider>`) and the issuance of a restricted token for `_acme-challenge` (CNAME delegation or acme-dns). Without an answer, M1 cannot be deployed to production. This does not block development.
2. **Blocks only M9 (phase 2): from what date does the bot compute the new expiry on self-renewal?** If the old date + the period is still in the past, the user will pay and remain disabled. Options:
   - (a) from `max(old date, today)` — proposed as the default;
   - (b) forbid self-renewal for long-expired users and send them to the admin;
   - (c) strictly "old date + period", as in the admin form.
