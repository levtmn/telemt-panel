# Дизайн: telemt-panel v2, финальная редакция после ревью

Документ написан по-русски, как просил пользователь. Идентификаторы, имена таблиц, модулей и команд оставлены на английском. Интерфейс и сообщения пользователям — на русском. Решения из раздела «Decisions» в `(internal planning notes)` приняты как есть и здесь не обсуждаются. Утверждения о telemt сверены с исходниками v3.5.11, список проверенных фактов — в Приложении A.

---

## 0. Инварианты архитектуры

1. **Единственный источник истины — БД панели.** Ноды только исполняют. Синхронизация идёт по уровню: желаемое состояние сравнивается с наблюдаемым и выравнивается. Есть два предохранителя:
   - ограничитель массовых изменений (§5.6);
   - безопасный режим после восстановления из бэкапа (§13.2).
2. **Веб-процесс не обращается к нодам и не ходит по SSH.** Все внешние действия выполняет `mtpanel-worker`.
3. **Время хранится в UTC** как `INTEGER` unix-секунд. Календарь считается в `Europe/Moscow`. Новый срок — всегда 23:59:00 МСК выбранной даты. Импорт может сохранить нестандартный момент, тогда у пользователя стоит флаг `expiry_nonstandard`.
4. **Каждый пользователь есть на каждой ноде с одним и тем же секретом.** Плюс системный `_probe`.
5. **Конфиг ноды:**
   - `/etc/telemt/telemt.toml` принадлежит root, рендерит его панель, telemt писать в него не может;
   - `/etc/telemt/access/access.toml` пишет только API telemt.

   Панель **никогда** не вызывает `PATCH /v1/config` и `POST /v1/system/reload`.
6. **Автоматика никогда не удаляет с ноды пользователя, которого нет в БД.** Неизвестные имена вызывают алерт и требуют ручного решения.
7. **Data plane не зависит от туннеля управления.** telemt не привязывает сокеты к адресу AWG, unit telemt не зависит от `awg-quick`.
8. **Счётчик устройств — нижняя оценка числа различных сетевых ключей.** Она верна при корректных TCP-таймаутах: keepalive telemt 15 с, на зеркалах — наши параметры (§1.5). Сбой опроса даёт недосчёт, но никогда не завышает число.

---

## 1. Топология

### 1.1 Схема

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

### 1.2 Процессы и права на control VM

| Unit | uid | Запуск | Примечания |
|---|---|---|---|
| `mtpanel-web.service` | mtpanel | `uvicorn mtpanel.web.app:create_app --factory --uds /run/mtpanel-web/web.sock --workers 1` | Без `--proxy-headers`. IP клиента берёт middleware из `X-Forwarded-For`, который Caddy перезаписывает (§11.1) |
| `mtpanel-worker.service` | mtpanel | `python -m mtpanel.worker` | Единственный экземпляр (`fcntl`-lock `/run/mtpanel/worker.lock`), `Type=notify`, `WatchdogSec=60`. Внутри работает админ-бот (aiogram, long polling) |
| `mtpanel-ingest.service` | mtpanel-ingest | `uvicorn mtpanel.ingest.app:create_app --factory --host 0.0.0.0 --port 8081` | Без мастер-ключа и без доступа к БД. Обмен с worker идёт через файлы (§9.3). Нет `BindsTo=awg-quick` |
| `mtpanel-backup.timer/.service` | mtpanel | `mtpanel backup create` | Каждый час, `Persistent=true`. При успехе — `OnSuccess=mtpanel-upload.service` |
| `mtpanel-upload.service` | mtpanel-upload | `deploy/control/upload.sh` (`gcloud storage cp`) | Единственный uid, которому доступен metadata-сервер GCE. Только читает `*.age` |
| `mtpanel-hostconf.timer/.service` | root | tar `/etc/amnezia/amneziawg`, `/etc/mtpanel` (без `master.key`), `/etc/caddy` → zstd → age(pub) → `backups/` | Ежедневно |
| `mtpanel-hubcheck.timer/.service` | root | `awg show awg0 allowed-ips` + `sysctl` forwarding → `/run/mtpanel-hubcheck/result.json` | Пишет только булевы результаты проверок, ключей в файле нет |
| `mtpanel-notify-failure@.service` | root | `curl` в Bot API: «юнит %i упал» | Ссылаются все unit-ы mtpanel через `OnFailure=`. Токен в `/etc/mtpanel/failure-notify.env` (`0600 root`) |
| `caddy.service` | caddy | xcaddy + `caddy-dns/<провайдер>` | `admin unix//run/caddy/admin.sock` |
| `awg-quick@awg0` | root | Настраивается вручную | Панель туннель не трогает |
| `mtpanel-bot.service` (фаза 2) | mtpanel-bot | `python -m mtpanel.bots.public` | Без БД и без мастер-ключа, работает через RPC к worker (§7.7) |
| `mtpanel-decode@.service` + `.socket` (фаза 2) | DynamicUser | Перекодирование чеков | `PrivateNetwork=yes`, `MemoryMax=512M`, `RuntimeMaxSec=20` |

**Общие настройки unit-ов mtpanel:**
- `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `UMask=0027`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallFilter=@system-service`;
- `Restart=always`, `RestartSec=5`, `StartLimitIntervalSec=0`, `OnFailure=mtpanel-notify-failure@%n.service`.

`LoadCredential=master.key:/etc/mtpanel/master.key` получают **только** web и worker. Ingest получает `LoadCredential=probe-token:/etc/mtpanel/probe-token.sha256`.

**Лимиты памяти (`MemoryMax`):** web 300M, worker 600M, ingest 150M.

**Каталоги** (`tmpfiles.d`, а не `RuntimeDirectory=`):

| Путь | Права | Содержимое |
|---|---|---|
| `/run/mtpanel` | `0750 mtpanel:mtpanel` | |
| `/run/mtpanel-web` | `0750 mtpanel:caddy` | сокет web |
| `/var/lib/mtpanel` | `0750 mtpanel:mtpanel` | БД, `proofs/`, `releases/` |
| `/var/lib/mtpanel/backups` | `2750 mtpanel:mtpanel-upload`, файлы `0640` | бэкапы |
| `/var/lib/mtpanel-ingest/inbox` | `2770 mtpanel-ingest:mtpanel` | |
| `/var/lib/mtpanel-ingest/targets` | `2750 mtpanel:mtpanel-ingest` | |

**CLI.** `/usr/local/bin/mtpanel` — обёртка:

```
exec systemd-run --pipe --wait --quiet --collect -p User=mtpanel -p Group=mtpanel \
  -p LoadCredential=master.key:/etc/mtpanel/master.key -p ReadWritePaths=/var/lib/mtpanel \
  /opt/mtpanel/current/.venv/bin/python -m mtpanel.cli "$@"
```

Python-CLI отказывается работать при `os.geteuid()==0`. Так файлы `-wal`/`-shm` с владельцем root не появятся.

### 1.3 Структура worker

Один asyncio-процесс, в `TaskGroup` работают супервизируемые циклы.

| Цикл | Период | Что делает |
|---|---|---|
| `poller.fast` | 60 с, выровнено по минуте | `GET /v1/stats/users/active-ips`, `/v1/health`, `/v1/health/ready`, `/v1/system/info`. Результат: устройства, живость, смещение часов, `process_started_at` |
| `poller.full` | 5 мин, а также при внешней смене `revision` | `system/info` → `/v1/users` → `system/info` → `/v1/stats/summary`. Раз в час `/v1/security/posture` и `GET /v1/config` (только чтение `censorship.tls_domain(s)`) |
| `reconciler` | 2 с | Мутации пользователей (§5) |
| `expiry` | До ближайшего `expires_at`, но не дольше 60 с | Срез (§7.4) |
| `notify.planner` / `notify.sender` | 5 мин / 5 с | Outbox (§8) |
| `alerting` | После каждого опроса и разбора прогона probe | Правила (§9.4) |
| `ingest.consume` | 10 с | Разбор `inbox/*.json`. Раз в 60 с пишет `targets.json`; его свежесть служит пульсом для probe-watch |
| `jobs` | Диспетчер раз в 2 с | Каждая задача — отдельная task. Не больше 2 одновременно, на одну ноду — одна |
| `adminbot` | long polling | aiogram, §11.6 |
| `hostinfo` | 60 с | Свободное место, размер WAL, статус-файл аплоадера, `hubcheck/result.json`, срок сертификата Caddy |
| `deadman` | 5 мин | Опционально: ping `settings.monitoring.deadman_url` (`/fail`, если какой-то heartbeat несвежий) |
| `daily` | 04:00 МСК (ретенция, роллапы, `incremental_vacuum`, `wal_checkpoint(TRUNCATE)`), 10:00 МСК (дайджест) | Последний выполненный день хранится в `settings['daily.last_day.<task>']`. Пропущенные запуски догоняются при старте |
| `release_watch` | раз в сутки | Новая версия telemt → уведомление `release_available` |

- Heartbeat-ы циклов хранятся в памяти. `WATCHDOG=1` отправляется, только если все heartbeat-ы свежие. Раз в 30 с пульс пишется в `settings['worker.heartbeat']`; если ему больше 2 минут, веб показывает баннер.
- CPU-тяжёлая работа (sha256, tomlkit, рендер) уходит в `asyncio.to_thread`, иначе пропускались бы тики `poller.fast`.
- Внутри `write_tx()` сетевые `await` запрещены (runtime-assert и тест).

### 1.4 Нода (telemt-хост)

**Файлы и права:**

| Путь | Владелец и права | Кто пишет |
|---|---|---|
| `/opt/telemt/versions/<ver>/telemt`, симлинк `/opt/telemt/current` | `root 0755` | хелпер (хранятся 3 версии) |
| `/etc/telemt/` | `root:telemt 0750` | хелпер |
| `/etc/telemt/telemt.toml`, `telemt.toml.prev` | `root:telemt 0640` | хелпер (telemt только читает: `PATCH /v1/config` получает EACCES) |
| `/etc/telemt/telemt.toml.lock` | `telemt:telemt 0600`, создаётся заранее | API telemt (flock) |
| `/etc/telemt/access/`, `access/access.toml` | `telemt:telemt 0700/0600` | API telemt (tmp + rename в этом каталоге) |
| `/var/lib/telemt/` | `telemt:telemt 0700` | telemt (`WorkingDirectory`: tlsfront, cache, `proxy-secret`) |
| `/usr/local/sbin/mtpanel-node` | `root 0755` | только bootstrap |
| `/etc/mtpanel-node/nft.conf` | `root 0600` | хелпер |

**`telemt.service`:**
- `User=telemt`, `ExecStart=/opt/telemt/current/telemt /etc/telemt/telemt.toml`, `WorkingDirectory=/var/lib/telemt`;
- `Environment=RUST_LOG=info,telemt::links=off` (подавляет печать ссылок с секретами при hot-reload; `general.log_level` при этом не действует);
- `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `LimitNOFILE=1048576`, `Restart=always`, `RestartSec=3`;
- `ProtectSystem=strict`, `ReadWritePaths=/etc/telemt/access /etc/telemt/telemt.toml.lock /var/lib/telemt`;
- `NoNewPrivileges=yes ProtectHome=yes PrivateTmp=yes PrivateDevices=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectKernelLogs=yes ProtectControlGroups=yes ProtectClock=yes RestrictNamespaces=yes RestrictRealtime=yes RestrictSUIDSGID=yes LockPersonality=yes MemoryDenyWriteExecute=yes SystemCallArchitectures=native SystemCallFilter=@system-service RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK UMask=0077`;
- **никаких** `After=`/`Requires=awg-quick@`.

**Прочие unit-ы ноды:**
- `mtpanel-nft.service` (oneshot, `Before=telemt.service`): `nft -f /etc/mtpanel-node/nft.conf`. Таблица `inet mtpanel` начинается с `table inet mtpanel {}; flush table inet mtpanel;`. Общий `/etc/nftables.conf` не трогаем.
- `mtpanel-expire.timer/.service` (`OnCalendar=*:*:05`, `User=telemt`): `mtpanel-node expire-sweep` (§7.4).
- Bootstrap ставит `sudo python3-minimal nftables`, включает `systemd-timesyncd` и `journald.conf.d/mtpanel.conf` (`SystemMaxUse=1G`, `MaxRetentionSec=1month`).

**nftables ноды** (input, `policy accept`). Порт 22 и порт AWG таблица никогда не фильтрует, поэтому запереть себе доступ нельзя:

```
tcp dport 9091 iifname != { "lo", "awg0" } drop
tcp dport 9091 iifname "awg0" ip saddr != 10.66.0.1 drop
tcp dport {mirror_port} ip saddr != { <mirror_source_ips> } drop     # only if mirrors exist
```

### 1.5 Зеркало

Панель зеркала не деплоит, а генерирует пример конфига с backend `node.public_ipv4:8443` и PROXY v2. Обязательные параметры, чтобы протухшие соединения не держали IP «активным»:

- **HAProxy:** `mode tcp`, `send-proxy-v2`, `option clitcpka`, `clitcpka-idle 30s`, `clitcpka-intvl 15s`, `clitcpka-cnt 4`, `timeout client 10m`, `timeout server 10m`, `timeout tunnel 10m`, `check-send-proxy`.
- **nginx stream:** `listen 443 so_keepalive=30s:15s:4`, `proxy_protocol on`, `proxy_timeout 10m`, `proxy_socket_keepalive on`.

### 1.6 Probe-VPS (Россия)

- Пакет `probe/` (venv, `httpx`, `cryptography`).
- `mtpanel-probe.timer`: `OnCalendar=*:00/30`, `RandomizedDelaySec=60`.
- `mtpanel-probe-watch.timer`: каждые 5 минут, dead-man (§9.5).
- Включён chrony или timesyncd: fake-TLS несёт метку времени, telemt допускает расхождение ±120 с.
- AWG: на probe `AllowedIPs = 10.66.0.1/32`. Перед каждой целью агент проверяет маршрут (§9.2).

### 1.7 Требования к AWG

Это документировано в `docs/operations/` и проверяется `hubcheck`/`selftest`:
- на хабе у каждого пира `AllowedIPs` — ровно его `/32`; на нодах у пира хаба — `10.66.0.1/32`;
- `net.ipv4.ip_forward=0` и `net.ipv6.conf.all.forwarding=0` на хабе, MASQUERADE нет;
- `MTU=1280` на всех пирах (паддинг AWG 2.0 и PMTU-blackhole);
- `Endpoint` и `PersistentKeepalive=25` задаются на стороне VM, внешний IP VM зарезервирован;
- рекомендуется userspace `amneziawg-go`, чтобы обновление ядра не роняло туннель. На data plane это не влияет (инвариант 7).

---

## 2. Технологии

| Задача | Выбор |
|---|---|
| Язык | Python 3.12 через `uv`, `uv.lock` с хешами |
| Веб | FastAPI ≥0.115 (`docs_url/openapi_url=None`), uvicorn, `python-multipart ≥0.0.18` |
| UI | Jinja2 (autoescape) + htmx 2.0 + Bootstrap 5.3 + uPlot 1.6, всё вендорится в `static/vendor` с проверенными sha |
| ORM и миграции | SQLAlchemy 2.0 async + aiosqlite. Alembic с `render_as_batch=True`, **только вперёд**: перед миграцией делается pre-upgrade снапшот, downgrade нет |
| SQLite | WAL, `synchronous=NORMAL`, `busy_timeout=5000`, `foreign_keys=ON`, `trusted_schema=OFF`, `journal_size_limit=67108864`. `auto_vacuum=INCREMENTAL` задаётся при создании БД. `connect_args={"isolation_level": None}` + событие `begin` → `BEGIN IMMEDIATE` во всех процессах |
| HTTP | httpx ≥0.27 (явные таймауты, HTTP/1.1) |
| SSH | asyncssh ≥2.17, только `known_hosts=import_known_hosts(pinned)` |
| Боты | aiogram 3.x |
| Планировщик | Свой asyncio-цикл + таблица `jobs`, FakeClock в тестах |
| Пароли | argon2-cffi (Argon2id, t=3, m=64 MiB, p=2), хеширование в `to_thread` под `Semaphore(1)` |
| Шифрование | `cryptography` AES-256-GCM, формат `v1|nonce12|ct+tag`, только для инфраструктурных секретов (§11.5) |
| TOML | tomlkit 0.13 (рендер, разбор legacy-файлов) |
| Email | aiosmtplib 3 (`start_tls=True`, `validate_certs=True`), `EmailMessage(policy=SMTP)` |
| Даты | `zoneinfo` + `tzdata`, `python-dateutil` |
| Русский язык | `mtpanel/i18n/ru.py` (`plural_ru`), Babel для форматов `ru_RU` |
| QR | segno (SVG) |
| Бэкапы | `VACUUM INTO` + zstandard + pyrage (age, открытый ключ). Загрузка — `gcloud storage cp` |
| Хелпер ноды | Python 3 stdlib, один файл |
| CLI | typer |
| Логи | stdlib logging → journald. Фильтр редактирования висит на root-handler |
| Качество | ruff, mypy (strict для `domain/`, `telemt/`), pytest 8, pytest-asyncio, hypothesis, time-machine, respx, pip-audit |
| Reverse proxy | Caddy ≥2.8 (xcaddy + `caddy-dns/<провайдер>`) |

---

## 3. Структура репозитория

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

**Экраны UI:**
- Обзор (live);
- Пользователи;
- Карточка пользователя: ссылки и QR, срок и история, платежи, устройства, по нодам, уведомления, аудит;
- Тарифы;
- Платежи (в фазе 2 — плюс «Сверка»);
- Серверы и карточка сервера: состояние, деплой, конфиг-diff, журнал, задачи;
- Обновления telemt (rollouts);
- Точки входа и зеркала;
- **Сверка с нодами** — неизвестные пользователи, расхождения, сверка после восстановления, ожидаемые изменения cutover;
- Мониторинг: алерты, матрица probe;
- Уведомления: outbox и журнал, шаблоны, правила;
- Настройки;
- Журнал аудита;
- Резервные копии.

---

## 4. Схема SQLite

**Соглашения:**
- `id INTEGER PRIMARY KEY`;
- время — `*_at INTEGER` (UTC), день — `day TEXT 'YYYY-MM-DD'` по МСК;
- деньги — `*_minor INTEGER`;
- перечисления — `TEXT` + `CHECK`;
- шифрованные поля — `*_enc BLOB`;
- таблицы с составным ключом — `WITHOUT ROWID`.

### 4.1 Администрирование и аудит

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

### 4.2 Пользователи, тарифы, сроки, платежи

```sql
CREATE TABLE plans (id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('paid','free','trial')),      -- the user's kind is derived from the plan
  devices INTEGER,                                                  -- NULL = no limit (never flagged)
  period_unit TEXT CHECK (period_unit IN ('day','month')), period_count INTEGER,  -- NULL for 'Импорт (не назначен)'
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

### 4.3 Ноды, точки входа, синхронизация, деплой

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
  panel_ip TEXT);                                -- адрес панели в туннеле этой ноды; NULL = net.hub_awg_ip
CREATE UNIQUE INDEX ux_nodes_name_live ON nodes(name) WHERE status != 'removed';       -- имя и адрес AWG уникальны среди живых нод:
CREATE UNIQUE INDEX ux_nodes_awg_ip_live ON nodes(awg_ip) WHERE status != 'removed';  -- выведенная из эксплуатации нода (mtpanel node retire) освобождает оба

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

### 4.4 Статистика и устройства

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

### 4.5 Алерты, уведомления, probe, бэкапы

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

### 4.6 Фаза 2 (миграция в M8)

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

**Объём.** `user_daily` за год — около 365 тыс. строк, `user_node_daily` — около 1,1 млн, 30-дневные таблицы — порядка 10⁵ строк. Итог — единицы сотен МБ.

---

## 5. Синхронизация нод

### 5.1 Желаемое состояние (`domain/desired.py`, чистая функция)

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

- Любое изменение входных данных делается в той же транзакции, что и `users.rev = rev + 1`.
- Строки `node_user_state` создаются при создании пользователя и при добавлении ноды, с `applied_rev = 0`.
- `applied_hash = sha256(canonical(desired без вычисления enabled по now))`, точнее — по канонической форме отправленного payload.

### 5.2 Выборка «грязных» строк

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

**Когда нода пропускается целиком:**
- последний быстрый опрос неуспешен;
- `status='error'` (401/403) и с последней попытки прошло меньше 10 минут;
- активен `maintenance_until`. Исключение: мутации с `enabled=false` идут, если API ноды отвечает.

Reconciler держит in-flight-набор `(node, user)`, поэтому одна пара не берётся в работу дважды.

### 5.3 Применение одной пары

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

Детали:
- **Секрет не отправляется, если он не изменился.** Смена секрета или `enabled=false` обрывает сессии. PATCH тем же секретом сессии не трогает (`stage_user_credential`), но лишнее всё равно не шлём.
- **Ответ 202** (`in_runtime=false`) считаем успехом. Если состояние держится два полных опроса — алерт `node_runtime_lag`.
- **`expiration` сравнивается по моменту времени.** telemt возвращает `+00:00`, мы отправляем `Z`.
- **Секрет ноды** берётся из `links.tls[*]`: `ee<secret32><hex(domain)>`. Если `links.tls` пустой, то `obs_secret_fp=NULL`. Это значит «неизвестно»: PATCH секрета не делается, поднимается алерт `secret_unobservable`.
- **If-Match для пользовательских мутаций не используем.** Ревизия глобальная, PATCH имеет merge-семантику и идемпотентен.
- **Авторизация:** `Authorization: <api_auth>`. Если в процессе ротации пришёл 401, повторяем с `api_auth_prev`.
- **Мутации на одну ноду сериализуются** семафором (1), разные ноды обрабатываются параллельно.

### 5.4 Ошибки и повторы

| Класс | Примеры | Реакция |
|---|---|---|
| transport | таймаут (connect 5 с, read 15 с), отказ соединения | backoff `min(600, 5·2^(n-1))·(1±0.2)` |
| server | 5xx, `reload_in_progress` | backoff |
| auth | 401/403 (с текущим и предыдущим заголовком) | нода → `error`, алерт `node_api_auth` (critical), попытки раз в 10 мин. Успешный авторизованный опрос возвращает ноду в `active` |
| bad_request | 400 | повтор раз в 10 мин, алерт `sync_error` (текст ошибки отредактирован) |
| conflict | 409 `revision_conflict` / `config_patch_not_atomic` | до 3 немедленных повторов, затем backoff и алерт |

- **Нода недоступна или на паузе:** строки остаются «грязными». Модель по уровню схлопывает цепочку «продление → отмена → продление» в одну мутацию.
- **Удалённые пользователи** хранятся как tombstone, пока на всех нодах не станет `obs_present=0`. Имя больше никогда не используется.

### 5.5 Дрейф, неизвестные имена, режим observe

Проверка выполняется в `poller.full`. Внеочередной полный опрос запускается, если `revision` в конверте ≠ `last_own_revision` и мутаций на ноду в полёте нет.

1. **Дрейф.** Условия: `applied_rev == rev`, `obs_at > last_applied_at + 5 с`, `hash(obs) ≠ applied_hash` **и** `obs ≠ desired(now)`. Последнее условие исключает срез, сделанный локальным `expire-sweep` (§7.4). Реакция: `applied_rev = 0`, аудит `node.drift`, агрегированный алерт `node_drift` (info).
2. **Неизвестные имена** (нет в БД и это не `_probe`): алерт `node_unknown_users` и запись на экране «Сверка с нодами». Варианты:
   - «Принять в панель» — секрет из `links.tls`, срок и `enabled` с ноды, тариф «Импорт (не назначен)», `subscription_periods.source='node_accept'`, дальше распространяется на все ноды;
   - «Удалить с ноды» — только вручную, с подтверждением и аудитом.

   Автоматического удаления нет.
3. **`in_runtime=false`** два полных опроса подряд → `node_runtime_lag`.
4. **Режим `observe`:** всё вычисляется, ничего не пишется. `domain/classify.py` делит расхождения на классы:

   | Класс | Ожидаемое? |
   |---|---|
   | `expire_disable` (истёк по БД, но `enabled` на ноде) | да |
   | `probe_create` | да |
   | `limits_clear` (непустые лимиты, которые надо обнулить) | да |
   | `missing_user` | нет |
   | `unknown_user` | нет |
   | `secret_mismatch` | нет |
   | `expiry_mismatch` | нет |
   | `enabled_mismatch` | нет |

   Перевод в `managed` возможен, только когда неожиданных расхождений 0, а ожидаемые админ подтвердил списком. Подтверждённый набор становится разрешением для ограничителя (§5.6).
5. **Проверка SNI:** каждый `entry_points.tls_domain` должен входить в `censorship.tls_domain/tls_domains` своей ноды (`GET /v1/config`, раз в час). По умолчанию `unknown_sni_action=drop`. Нарушение — алерт `entry_sni_missing` (critical).

### 5.6 Ограничитель массовых изменений и защита от сдвига часов (`domain/guard.py`)

- **Скользящие окна по ноде** (10 минут, в памяти):
  - DELETE больше `max(3, 1 % пользователей)`;
  - переходы `enabled true→false` у пользователей с `expires_at > now` больше `max(20, 10 % активных)`.

  Срезы по сроку сюда не входят.
- **При превышении:** `nodes.sync_paused=1` с причиной, алерт `sync_paused_mass_change` (critical), кнопка «Разрешить» (действует 30 минут, пишется в аудит). Если сработало на ≥2 нодах — глобальная пауза `settings.sync.global_paused`.
- **Массовые операции админа в UI** (массовое удаление и т. п.) заранее выдают разрешение на свой набор.
- **Защита часов:** если часы панели опережают медиану часов нод больше чем на 60 с (оценка по `system/info`, §6.1), цикл `expiry` приостанавливается, поднимается алерт `panel_clock_skew` (critical).

---

## 6. Статистика и устройства

### 6.1 Опрос

| Цикл | Endpoint | Поля |
|---|---|---|
| fast, тик `t = floor(now/60)·60` | `GET /v1/stats/users/active-ips` | `username`, `active_ips[]` |
| fast | `/v1/health`, `/v1/health/ready`, `/v1/system/info` | `ready`/`reason`, `version`, `process_started_at_epoch_secs`, `uptime_seconds`. Смещение часов: `skew = process_started_at + uptime − now_panel` (±RTT/2) |
| full, 5 мин | `system/info` → `GET /v1/users` → `system/info` | `enabled`, `expiration_rfc3339`, `links.tls`, лимиты, `in_runtime`, `current_connections`, `total_octets` |
| full | `/v1/stats/summary` | `connections_total`, `connections_bad_total`, `handshake_timeouts_total` |
| раз в час | `/v1/security/posture`, `GET /v1/config` | posture-флаги; домены `censorship` |

`/v1/users` раз в минуту для 1000 пользователей — около 1 МБ на ноду в минуту, поэтому быстрый цикл использует лёгкий endpoint.

### 6.2 Нормализация IP

- IPv4-mapped IPv6 приводится к IPv4 **в панели**.
- `ip_key` = IPv4 (`/32`, настройка `devices.ipv4_prefix=32`) или IPv6/64 (`devices.ipv6_prefix=64`).
- Исключаются `mirror_source_ip` зарегистрированных зеркал и IP probe. Если IP зеркала встречается среди активных, PROXY protocol не работает → алерт `proxy_protocol_misconfig`.
- Известные ограничения (документированы): CGNAT занижает счёт; одно dual-stack устройство даёт 2 ключа, если появится IPv6-слушатель.

### 6.3 `DeviceTracker` (`domain/devices.py`)

Параметры:
- `P = 60 с`;
- `W = devices.sustain_minutes = 10`;
- **`K = W·60/P + 1 = 11` тиков** — окно покрывает полные W минут.

Для каждого тика `t`:

1. **Ноды в расчёте:** `status IN ('active','error')`, режим любой. Ноды в `paused`, `provisioning` и `removed` исключены.
   - Опрос успешен → `A_n(t) = {user → set(ip_key)}`.
   - Опрос неуспешен → `A_n(t) = ∅`, тик помечается `partial=1`. Переноса данных вперёд нет.
2. `c_u(t) = |⋃_n A_n(t)[u]|`.
3. `S_u(t) = min(c_u(τ))` по последним K тикам. Значение определено, только если все K тиков обработаны (worker работал). После рестарта worker окно набирается заново за 10 минут, восстановления из `device_runs` нет.
4. **Нижняя граница.** `c_partial ≤ c_true` поточечно, значит `S_partial ≤ S_true`. Пропуск опроса не может создать ложный флаг. Протухшие соединения ограничены keepalive telemt (15 с × 9 проб ≈ 2,5 мин) и параметрами зеркал (§1.5). Contract-тест №10 измеряет фактическое время. Если оно больше `W − 2` мин, на странице настроек показывается предупреждение.
5. **Дневные значения** (сутки МСК):
   - `max_instant = max c`;
   - `max_sustained = max S`; при обновлении записываются `sustained_at` и `sustained_ips_json = {ip_key: число тиков окна, в которых ключ присутствовал}`;
   - `active_minutes += (c>0)`, `partial_minutes += partial`, `minutes_over += (S > allowed)`.

   `allowed = devices_override ?? plans.devices`; `NULL` — без лимита, пользователь `_probe` пропускается.
6. **Эпизод превышения:**
   - `S > allowed` и открытого эпизода нет → `device_overages` + уведомление `devover:{id}`;
   - рост выше `alerted_max` → эскалация `devover:{id}:max:{S}`;
   - закрытие: `S ≤ allowed` держится ≥ `devices.episode_close_minutes (60)`; `below_since` продвигается только на валидных тиках без `partial`;
   - при росте `allowed` (смена тарифа или override) до значения ≥ текущего `S` эпизод закрывается сразу.

   Соединения не ограничиваются никогда.

**Реализация:** `deque(maxlen=K)` на пользователя.

**Критерии:** IP, присутствующие ≥11 минут, дают флаг; присутствующие <10 минут флага не дают.

### 6.4 Запись (одна транзакция на тик)

1. `ip_presence`: если интервал открыт и `t − last_seen ≤ 2P`, продлеваем; иначе вставляем новую строку.
2. `device_runs`: RLE по `(count, partial)`.
3. `user_live`: upsert и удаление ушедших.
4. `user_daily` и `user_node_daily` (`max_*`, `active_minutes`, `minutes_over`).
5. `node_daily`: `polls_ok/failed`, максимумы.

Раз в 5 минут — трафик (§6.5). Ночью — `distinct_ips` по `ip_presence`.

### 6.5 Дельты трафика (`domain/traffic.py`)

Счётчики `total_octets` сбрасываются только:
- при рестарте процесса (смена `process_started_at`);
- после 24 часов простоя пользователя;
- при генерационном reload, которого панель никогда не вызывает.

API-мутации (hot reload, рост `config_reload_count`) их **не** сбрасывают.

```python
def octet_delta(cur, cursor, proc_started, node_traffic_proc_started):
    if cursor is None:                       # no history for this (node, user)
        return cur if node_traffic_proc_started == proc_started else 0   # new user in a known generation
    if proc_started != cursor.process_started_at:
        return cur                           # new process — counting from zero
    return cur - cursor.last_octets if cur >= cursor.last_octets else cur   # idle reset
```

- Если `process_started_at` в двух вызовах `system/info` (до и после `/v1/users`) различается, сэмпл отбрасывается.
- После первого успешного сэмпла `nodes.traffic_proc_started_at = proc_started`.
- Потери при сбросе — не больше одного интервала (5 мин). Это задокументированная нижняя оценка.

### 6.6 Представление

- **Live:** онлайн-пользователи, IP и соединения по нодам и в сумме.
- **Ёмкость:** `connections / max_connections > 80 %` → алерт `node_conn_capacity`.
- **По дням:** трафик (сумма и разрез по нодам), устойчивые устройства против разрешённых.
- **Ноды:** доступность из `node_daily`.
- **Графики uPlot:** устройства за 24 часа и 7 дней (`device_runs`), трафик за 30 и 365 дней (`user_daily`).
- **Карточка пользователя:** IP за 30 дней по нодам и интервалам; «этот IP встречался у пользователей …».

### 6.7 Хранение и обслуживание SQLite

Ночью в 04:00 МСК удаляется:
- `ip_presence` и `device_runs` старше 30 дней;
- `probe_results` старше 90 дней;
- задачи `jobs` в статусе `succeeded` старше 30 дней;
- `login_attempts` старше 90 дней;
- истёкшие сессии.

Затем `PRAGMA incremental_vacuum(2000)`, `wal_checkpoint(TRUNCATE)`, раз в неделю — `PRAGMA optimize`. Полный `VACUUM` делается только в окне обновления панели при остановленных сервисах. Если WAL больше 256 МБ — алерт `db_wal_large`.

---

## 7. Сроки и биллинг

### 7.1 Семантика срока

```python
MSK = ZoneInfo("Europe/Moscow")
def expiry_ts(d): return int(datetime.combine(d, time(23, 59), MSK).timestamp())   # = d T20:59:00Z
def expiry_date(ts): return datetime.fromtimestamp(ts, MSK).date()
def add_period(d, unit, n): return d + (relativedelta(months=n) if unit == "month" else timedelta(days=n))
```

- В UI и сообщениях: «действует до 05.10.2026 (23:59 МСК)».
- В telemt: `expiration_rfc3339 = "2026-10-05T20:59:00Z"`.
- Пользователь с `expiry_nonstandard=1` (импорт) хранит точный момент, UI показывает время. Кнопка «Нормализовать до 23:59» — явное действие, оно пишется в историю и аудит.

### 7.2 Тарифы, бесплатные, системный пользователь

- **Тип пользователя** берётся из `plans.kind`.
- **Бесплатные:** тариф «Бесплатный» (`kind='free'`), `expires_at` может быть `NULL`. По умолчанию напоминания получают `paid,trial,free`.
- **`_probe`:**
  - `is_system=1`, тарифа нет, срока нет;
  - лимиты `max_tcp_conns=16` и `max_unique_ips=2`;
  - скрыт из списков, биллинга и подсчёта устройств;
  - секрет ротируется автоматически раз в месяц, сразу после приёма прогона probe (§9.2).

### 7.3 Продление админом (`domain/billing.renew`)

**Предзаполнение формы:**
- тариф — текущий (для «Импорт (не назначен)» выбор тарифа обязателен);
- **новая дата = `add_period(expiry_date(old), plan)`**;
- сумма = цена тарифа;
- способ — «наличные»;
- `paid_on` — сегодня.

Все поля можно править. Если старая дата в прошлом, показывается подсказка-кнопка «считать от сегодня». Если новая дата ≤ сегодня, нужно явное подтверждение.

**Отключённый пользователь.** Если `status='disabled'`, в форме есть чекбокс «Включить доступ». Для `payment_rejected` он по умолчанию включён, для `admin` и `abuse` — выключен.

**Одна транзакция:**
1. `payments` (`verified`, `admin`) — или вариант «без оплаты/подарок».
2. `subscription_periods`: `prev`/`new`, `prev_plan_id`/`new_plan_id`, `base_date`, `payment_id`, `source='admin'`.
3. `users`: `expires_at`, `plan_id`, `expiry_nonstandard=0`; если отмечен чекбокс — `status='active'`, `disabled_reason=NULL`; `rev += 1`.
4. Отмена pending-уведомлений с `ref_expires_at = old` (напоминания и `exp:`).
5. Уведомление `user.renewed`.
6. Запись в аудит.

«Изменить срок» без продления создаёт `subscription_periods.source='admin_edit'`. Платёж без продления (предоплата) тоже допустим.

### 7.4 Жёсткий срез в 23:59 МСК

**Панель (`worker/expiry.py`):**

```sql
-- one BEGIN IMMEDIATE; skipped while the clock guard or global pause is active
UPDATE users SET rev = rev + 1, expiry_applied_at = expires_at, updated_at = :now
WHERE status = 'active' AND is_system = 0 AND expires_at IS NOT NULL AND expires_at <= :now
  AND (expiry_applied_at IS NULL OR expiry_applied_at <> expires_at)
RETURNING id, expires_at;
-- same tx: audit 'user.expired'; notification user.expired with dedup exp:{id}:{expires_at},
-- ref_expires_at = expires_at, not_before = next 10:00 MSK; entry in the admin digest
```

Затем цикл спит до `min(следующий expires_at, now + 60 с)`. `<>` нужен на случай, когда дату отредактировали назад.

**Reconciler** обрабатывает эти строки первыми (§5.2) и вызывает `POST /v1/users/{u}/disable` — решение пользователя «/disable на каждой ноде». telemt при этом обрывает сессии пользователя.

**Подтверждение среза:** ответ содержит `enabled=false`, и в следующем быстром опросе у пользователя нет активных IP. Если через 5 минут после `expires_at` на активной ноде всё ещё `obs_enabled=1` или есть активные IP — алерт `expiry_not_enforced` (critical), повторы продолжаются.

**Страховка на ноде** (`mtpanel-expire.timer`, раз в минуту, `User=telemt`): `mtpanel-node expire-sweep`
- читает `auth_header` из `/etc/telemt/telemt.toml` (`root:telemt 0640`) и `user_expirations`/`user_enabled` из `access/access.toml`;
- для каждого пользователя (кроме `_probe`) с истёкшим сроком без `enabled=false` вызывает `POST http://127.0.0.1:9091/v1/users/{u}/disable`;
- пишет в журнал только счётчик.

С желаемым состоянием это не конфликтует: для истёкших оно тоже `enabled=false`, а продление переносит срок в будущее. Так срез срабатывает, даже если панель, VM или AWG недоступны. Новые handshake telemt и сам отклоняет по `user_expirations`.

**Окна обслуживания.** Задачи деплоя, апгрейда, изменения конфига и паузы не стартуют в 23:30–00:30 МСК, кроме помеченных «экстренно». По умолчанию они планируются на 04:00–06:00 МСК.

### 7.5 Платёжная книга

- Список с фильтрами: период, статус, способ, пользователь, источник.
- Карточка платежа.
- Аннулирование (`void`, с комментарием и аудитом).
- Отчётов по выручке нет (решение пользователя).

### 7.6 Фаза 2: самопродление «сначала доверяем» и сверка

**Сценарий:** «Продлить» → тариф (`bot_visible`) → реквизиты → чек (фото или PDF). Одна транзакция (через RPC к worker):
- `payments(unverified, bot)`;
- `payment_proofs`;
- `subscription_periods(source='bot', base_date=…)`;
- `users.expires_at`, `rev += 1`;
- уведомление админу с кнопкой «Подтвердить» (отклонение — только в панели);
- ответ пользователю «Доступ продлён до …».

База для новой даты — см. открытый вопрос 2. По умолчанию предлагается `max(expiry_date(old), today_msk)`.

**Запрещено самопродление**, если:
- `status='disabled'` (любая причина);
- `is_system=1` или тариф `kind='free'`;
- уже есть ≥ `bot.max_unverified_per_user (1)` неподтверждённых продлений.

Повторный чек (тот же `sha256_original`) получает флаг в очереди сверки. Если неподтверждённых накопилось больше `bot.unverified_alert_threshold`, поднимается алерт.

**«Сверка»:** неподтверждённые платежи сгруппированы по `paid_on` с суммой за день; массовое «Подтвердить», «Отклонить» с причиной.

**Отклонение (`billing.reject_payment`):**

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

Решение пользователя: при отклонении пользователь отключается всегда.

**Пробный период:** 3 дня (`bot.trial_days`), один раз на Telegram-аккаунт, тариф «Пробный». Защита от злоупотреблений:
- `bot.trials_enabled` — аварийный выключатель;
- `bot.max_trials_per_day` с алертом;
- режим «только по инвайту».

**Привязка:** одноразовая ссылка `https://t.me/<bot>?start=inv_<token>`, в БД хранится sha256 токена, TTL 7 дней.

### 7.7 Фаза 2: изоляция публичного бота

- `mtpanel-bot` (uid `mtpanel-bot`) не открывает SQLite и не знает мастер-ключ. Credential у него один — токен бота.
- Связь с worker — Unix-сокет `/run/mtpanel/rpc.sock`. Worker проверяет `SO_PEERCRED`: uid должен быть `mtpanel-bot`. Методы фиксированные: `bind_invite`, `start_trial`, `get_my_status(tg_id)`, `get_my_links(tg_id)`, `submit_renewal(tg_id, plan_id, proof_ref)`, `confirm_payment` (только админ-бот).
- **Чеки:**
  - размер проверяется (`file_size ≤ 10 МБ`) до скачивания;
  - байты передаются в `mtpanel-decode@.service` через сокет (socket activation, `Accept=yes`, `DynamicUser=yes`, `PrivateNetwork=yes`, `MemoryMax=512M`, `RuntimeMaxSec=20`);
  - изображения: `Image.open(f, formats=["JPEG","PNG","WEBP"])`, `DecompressionBombWarning` → ошибка, `MAX_IMAGE_PIXELS=40e6`, первый кадр, перекодирование без EXIF;
  - PDF: magic bytes, `pdftoppm -r 100 -l 3` → PNG-превью;
  - бот передаёт в worker очищенное превью и оригинал, worker сохраняет оба в `proofs/` (`0640`).
- **Отдача оригинала** — отдельной кнопкой с предупреждением, с заголовками `Content-Disposition: attachment; filename*=UTF-8''<сгенерированное имя>`, `Content-Security-Policy: sandbox`, `nosniff`.

---

## 8. Уведомления

### 8.1 Каналы

| Получатель | Основной канал | Резерв |
|---|---|---|
| Админ | `tg_admin` (Bot API через httpx, обычный текст без `parse_mode`) | `email_admin`: после 3 неудач или если Telegram недоступен дольше 10 минут. Ключ `fb:{orig_id}`, поле `fallback_for` |
| Пользователь (фаза 1) | `email_user`, если указан email и `notify_email=1` | Нет: `suppressed` с причиной |
| Пользователь (фаза 2) | `tg_user`, если аккаунт привязан | `email_user` |

### 8.2 События и ключи дедупликации

| Событие | Шаблон | `dedup_key` | `ref_expires_at` |
|---|---|---|---|
| Напоминание | `user.reminder` | `rem:{rule}:{user}:{expires_at}` | да |
| Истёк | `user.expired` | `exp:{user}:{expires_at}` | да |
| Продлён | `user.renewed` | `ren:{period_id}` | — |
| Ссылки | `user.links` (`include_links=1`) | `links:{user}:{now_minute}` | — |
| Алерт: сработал / восстановлен / напоминание | `admin.alert_*` | `alert:{id}:fire`, `alert:{id}:resolve`, `alert:{id}:repeat:{n}` | — |
| Превышение устройств | `admin.device_over` | `devover:{id}`, `devover:{id}:max:{n}` | — |
| Дайджест (10:00) | `admin.digest` | `digest:{day}` | — |
| Фаза 2: платежи | `user.payment_*`, `admin.payment_unverified` | `pay:{id}:{event}` | — |

### 8.3 Планировщик напоминаний (каждые 5 минут, идемпотентно)

- **Правило по умолчанию:** `offset_days=-1`, `12:00`, `audience=user`, типы `paid,trial,free`.
- **Админский дайджест в 10:00:** кто истекает сегодня и завтра, кто истёк вчера, превышения, неподтверждённые платежи, ноды, массовые паузы.
- **Кандидаты:** `status='active'`, срок задан, тип подходит, `expiry_date + offset == today_msk`, `now ≥ send_at`. Для них `INSERT OR IGNORE`.
- **Пропущенное окно** досылается в тот же день, если день прошёл — пропускается.
- **Тихие часы** для пользователей: 22:00–09:00 МСК.

### 8.4 Отправщик

- Каждые 5 с захватывает до 20 записей: `pending → sending`.
- **Проверка перед отправкой:** если `ref_expires_at` задан, а `users.expires_at ≠ ref_expires_at` или `status ≠ 'active'` → `cancelled`. Для `user.expired` дополнительно требуется `expires_at ≤ now`.
- **Ссылки** рендерятся в момент отправки. В `body` сохраняется текст с маской `ee3f…***`.
- **Повторы:** 1 мин, 5 мин, 15 мин, 1 ч, 3 ч; после 6 попыток — `failed` и алерт `notify_failed`.
- **Зависшие `sending` старше 5 минут при рестарте:**
  - админские каналы → обратно в `pending` (at-least-once);
  - пользовательские → `unknown` без повторной отправки, видно в журнале.
- **Скорость:** email — 1 письмо в 2 с, Telegram — не больше 20 сообщений в секунду.
- «Восстановлено» по алерту уходит ответом на исходное сообщение.

### 8.5 Шаблоны

- Jinja2 `SandboxedEnvironment` + `StrictUndefined`.
- Редактор: предпросмотр, валидация при сохранении, «вернуть по умолчанию».
- **Telegram:** обычный текст. **Email:** `EmailMessage(policy=SMTP)` — CR/LF в заголовке вызывает ошибку.
- **Переменные:** `name`, `username`, `expires_date`, `expires_human`, `days_left`, `days_word`, `plan_name`, `plan_price`, `links[{label,url,https_url}]`, `admin_contact`, `bot_link`, `amount`, `reason`.
- Тексты по умолчанию — как в исходной редакции.

---

## 9. Мониторинг

### 9.1 Источники

- telemt через AWG (§6.1).
- TCP connect на `awg_ip:ssh_port` — только когда API не отвечает. Позволяет отличить «упал telemt» от «нет хоста или туннеля».
- probe-VPS.
- `hostinfo`: диск, WAL, бэкапы, `hubcheck`, сертификат админ-домена (TLS-handshake к своему домену — `abort` в Caddy срабатывает уже после handshake).

### 9.2 Probe-агент (`probe/`)

1. `GET http://10.66.0.1:8081/probe/v1/targets` (`Authorization: Bearer <token>`). Ответ: `targets_version`, `[{entry_point_id, host, port, tls_domain, kind, node}]`, секрет `_probe`, контрольная цель. Кэш используется, только если панель недоступна.
2. **Проверка маршрута:** для каждой цели `ip route get <ip>` не должен вести через `awg*`. Иначе прогон получает `route_ok=0`, `detail='route_via_tunnel'`, поднимается алерт `probe_misrouted`.
3. **Проверки** параллельно, таймаут 10 с на уровень:
   - **L1 TCP:** connect, время.
   - **L2 fake-TLS.** ClientHello с SNI = `tls_domain`, `client_random` = HMAC(secret, hello с обнулённым random)[0:28] ‖ (digest[28:32] XOR LE-time). Проверяем `server_random` ServerHello. Успех доказывает, что отвечает наш telemt с нашим секретом, в том числе через зеркало.
   - **L3 MTProto — опционально** (`probe.l3_enabled=false`). Готовность upstream и так видна по `/v1/health/ready`.
   - **Контроль:** если контрольная цель недоступна, прогон получает `control_ok=0`.
4. `POST /probe/v1/results` с `run_uuid`. При ошибке результат уходит в спул (7 дней), досылается от старых к новым, по одному прогону в запросе.

Ротация секрета `_probe` выполняется сразу после приёма прогона. Исходы `tls_bad_digest` в течение 60 минут после ротации не алертятся.

### 9.3 Приёмник probe (`mtpanel-ingest`, отдельный uid, без БД)

- Слушает `0.0.0.0:8081`. На VM: `iifname "awg0" ip saddr 10.66.0.200 tcp dport 8081 accept`, всё остальное с awg0 отбрасывается (§11.1).
- **Аутентификация:** статический Bearer-токен, сравнение `hmac.compare_digest(sha256(token), credential)`. Пир уже аутентифицирован AWG, адрес ограничен nft.
- Тело ≤ 1 МБ, строгая pydantic-схема.
- **Endpoints:**
  - `GET /targets` — отдаёт `targets/targets.json`, который worker обновляет каждые 60 с;
  - `POST /results` — пишет `inbox/<run_uuid>.json` атомарно (tmp + rename; если файл уже есть — 200 без изменений);
  - `GET /health` → `{"worker_ok": mtime(targets.json) > now−180}`.
- **Worker** (`ingest.consume`): повторно валидирует, принимает `entry_point_id` только из выданного `targets_version`, идемпотентно вставляет (`run_uuid UNIQUE`), удаляет файл.
- В правила алертов идут только прогоны с `started_at > now − 75 мин`. Более старые (досланные из спула) — только в историю.
- **Если AWG из России заблокируют:** спул и `probe_stale`. Публичного запасного пути в фазе 1 нет.

### 9.4 Правила алертов (`domain/alerts_rules.py`, пороги в `settings`)

| Правило | Условие | Важность | Снятие |
|---|---|---|---|
| `node_api_down` | 3 подряд неуспешных быстрых опроса | critical | 2 успешных |
| `node_unreachable` | API и TCP:22 через AWG недоступны | critical | любой ответ |
| `node_not_ready` | `ready=false` дольше 5 мин | warning | ready 2 мин |
| `node_restarted` | `process_started_at` сменился без нашей задачи | info | — |
| `version_drift` | версия ≠ pinned дольше 10 мин вне rollout | warning | совпадение |
| `node_api_auth` / `posture` | 401/403; выключены `auth_header` или whitelist | critical | исправлено |
| `node_clock_skew` | \|skew\| > 10 с (warning), > 60 с (critical) | — | < 5 с |
| `panel_clock_skew` | §5.6 | critical | < 30 с |
| `sync_stuck` | «грязные» строки дольше 10 мин при живой ноде | warning | очищено |
| `sync_error` | 400/409 после повторов | warning | успех |
| `sync_paused_mass_change` | §5.6 | critical | «Разрешить» |
| `node_drift` | §5.5 | info | — |
| `node_unknown_users` | §5.5 | warning | разобрано |
| `secret_unobservable` | пустой `links.tls` | warning | — |
| `entry_sni_missing` | §5.5 | critical | исправлено |
| `node_runtime_lag` | `in_runtime=false` в 2 полных опросах | warning | true |
| `node_conn_capacity` | > 80 % `max_connections` | warning | < 70 % |
| `expiry_not_enforced` | §7.4 | critical | подтверждено |
| `proxy_protocol_misconfig` | IP зеркала среди активных | warning | 1 ч без повторов |
| `probe_fail` | не-ok 2 прогона подряд при `control_ok=1`, `route_ok=1` | critical (direct) / warning (mirror) | 1 ok |
| `probe_blocked_suspect` | все точки ноды с ошибкой, API ноды здоров | critical | 1 ok |
| `probe_stale` | нет прогонов > 75 мин | warning | пришли |
| `probe_misrouted` | `route_ok=0` | critical | ok |
| `device_over` | §6.3 | warning | эпизод закрыт |
| `awg_misconfig` | `hubcheck`: у пира не ровно его /32 или forwarding=1 | critical | ok |
| `backup_failed` / `backup_stale` | ошибка / нет загруженного бэкапа > 3 ч | warning / critical | ok |
| `notify_failed`, `disk_low` (< 15 %), `db_wal_large`, `tls_cert_expiry` (< 14 дней) | — | warning | — |
| `release_available` | новый релиз telemt | info | — |

**Жизненный цикл:**
- `pending` (условие выполнено, порог по времени не достигнут) → `firing` (уведомление) → `resolved` (условие ложно `ok_streak` проверок подряд; по умолчанию 2).
- **Кулдаун:** повторное срабатывание того же `(rule, subject)` в течение 30 минут после `resolved` не шлёт новое сообщение. Растёт `transitions`, сводка попадает в дайджест и в правку исходного сообщения.
- Неподтверждённые critical напоминаются раз в 2 часа (`repeat:{n}`).
- «Подтвердить» и «Заглушить 1 ч / 24 ч» — в UI и в админ-боте.

**Пауза ноды:** опрос, алерты, синхронизация и учёт в устройствах выключены, probe по её точкам отдаёт `skipped`. На время задачи (`maintenance_until`) алерты по ноде подавлены.

### 9.5 Кто сторожит сторожа

1. На всех unit-ах `OnFailure=mtpanel-notify-failure@%n` (curl в Bot API, без участия worker).
2. **`mtpanel-probe-watch.timer`** на probe-VPS, каждые 5 минут: `GET /probe/v1/health`. После 3 подряд неудач или `worker_ok=false`:
   - сообщение админу через отдельного «сторожевого» Telegram-бота (токен в `probe.toml`, не токен админ-бота) и через SMTP (отдельные ограниченные учётные данные);
   - повтор раз в час, затем сообщение о восстановлении.
3. Опционально: `settings.monitoring.deadman_url` (healthchecks-совместимый). Worker пингует его раз в 5 минут.

---

## 10. Развёртывание через SSH

### 10.1 Модель доступа

- SSH **только через AWG**, пользователь `mtpanel`, ключ ed25519 (`ssh_keys`, приватная часть зашифрована).
- `~mtpanel/.ssh` и `authorized_keys` — `root:root`, `0755`/`0644`:
  ```
  restrict,from="10.66.0.1",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" ssh-ed25519 AAAA… mtpanel@control
  ```
- sudoers (`/etc/sudoers.d/mtpanel`, проверяется `visudo -c`):
  ```
  Defaults!/usr/local/sbin/mtpanel-node env_keep += "SSH_ORIGINAL_COMMAND"
  mtpanel ALL=(root) NOPASSWD: /usr/local/sbin/mtpanel-node --ssh
  ```
- **Host key:** bootstrap печатает его, админ вставляет ключ в форму ноды **до** первого подключения. asyncssh работает только с `known_hosts=import_known_hosts(pinned)`. Смена ключа (переустановка ОС) — явное действие «Перепривязать ключ» с аудитом.
- Никакие пользовательские строки (имена, email) в команды не попадают.
- **Ограничение ущерба:** скомпрометированная панель может подменить бинарь telemt, но он работает от `telemt` без root. Root-путей, управляемых данными от панели, нет (§10.2).

### 10.2 Хелпер `mtpanel-node` (Python 3 stdlib, один файл)

Хелпер разбирает `SSH_ORIGINAL_COMMAND` через `shlex.split`, без shell. Глагол и аргументы проверяются по фиксированным шаблонам:
- версия `^[0-9]+\.[0-9]+\.[0-9]+$`;
- sha `^[0-9a-f]{64}$`;
- IP — через модуль `ipaddress`, порты — `1..65535`.

Файлы принимаются только через stdin, с лимитом размера и проверкой sha256.

**Правило путей:** root работает только в root-owned каталогах. Временные файлы — в том же каталоге, затем `rename`. Всё в путях telemt (`/etc/telemt/access`, `/var/lib/telemt`) выполняется через `setpriv --reuid=telemt --regid=telemt --clear-groups --no-new-privs --inh-caps=-all`.

| Глагол | Действие |
|---|---|
| `facts` | JSON: arch, libc, os-release, kernel, systemd, свободное место, занятые порты, активны ли ufw/firewalld и их правила на 443/8443, unit telemt (`ExecStart`, `User`), `helper_version`, sudo/python |
| `put-binary <ver> <sha>` | stdin (≤ 64 МБ) → `/opt/telemt/versions/<ver>/telemt` (`root 0755`), проверка sha; `setpriv … timeout 10 telemt --version` |
| `put-config <sha>` | stdin (≤ 1 МБ) → `/etc/telemt/telemt.toml` (старый файл → `.prev`), `root:telemt 0640` |
| `put-access <sha>` | Только если `telemt.service` не активен. stdin → `access/access.toml` через setpriv |
| `read-config` | Корневой конфиг текущей раскладки (для legacy — без таблиц `access.*`) |
| `install-unit` | `telemt.service` и `mtpanel-expire.{service,timer}` из встроенного шаблона, создаёт заранее lock-файл, `daemon-reload`, отключает старый unit (`*.legacy`) |
| `activate <ver>` | `current` → версия, `systemctl restart telemt` |
| `start` / `stop` / `restart` / `enable` / `disable` / `status` | `systemctl … telemt` |
| `rollback-config` | `.prev` → `telemt.toml`, restart |
| `apply-firewall --listen-port N --mirror-port N [--mirror-ip IP]…` | Рендер nft внутри хелпера (§1.4), `nft -c`, запись в `/etc/mtpanel-node/nft.conf`, `systemctl restart mtpanel-nft` |
| `journal <n≤500>` | Хвост журнала telemt с маской `(?:ee|dd)?[0-9a-f]{32,}` и `secret=\S+` |
| `expire-sweep` | Единственный глагол, разрешённый не от root (uid `telemt`, из таймера), §7.4 |

Удаления (`purge`) нет. Ручная зачистка описана в `docs/operations/`.

Обновление хелпера — повторный запуск bootstrap от root. `facts.helper_version` < требуемой → в UI показывается команда bootstrap.

### 10.3 Шаблон конфига (`deploy/node/telemt.toml.j2`)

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

Требования к шаблону:
- **Первая строка — ровно `include = "access/access.toml"`, без комментария.** telemt разбирает `include` построчно и включил бы комментарий в путь.
- В шаблоне нет комментариев, `metrics_listen` и `extra_toml`.
- `proxy_protocol_trusted_cidrs` всегда задан явно: `/32` для IPv4 и `/128` для IPv6; пустой список означает отказ всем PROXY-заголовкам. Если ключ не указан, telemt доверяет `0.0.0.0/0` и `::/0`.

`access.toml` (`put-access`) объявляет все 8 таблиц, даже пустые: `[access.users]`, `user_enabled`, `user_expirations`, `user_ad_tags`, `user_max_tcp_conns`, `user_data_quota`, `user_rate_limits`, `user_max_unique_ips`. Иначе мутация попадёт в корневой файл и упадёт (`config_patch_not_atomic` / EACCES).

**`render.py` после рендера:**
- проверяет регэкспом `\Ainclude = "access/access\.toml"\n` и отсутствие `include` в других строках;
- парсит оба файла через tomlkit;
- проверяет, что все 8 таблиц на месте, что в корневом файле нет `access*` и что `trusted_cidrs` задан явно;
- считает sha.

### 10.4 Потоки

**Задачи `jobs` — идемпотентное «приведи к уровню».** Каждый шаг сначала проверяет факт (`facts`, `system/info`), затем действует и записывает `jobs.step`. Задача в статусе `running` с истёкшим `locked_until` при старте worker возвращается в `queued` (`attempts+1`) и выполняется с начала: пройденные шаги проверятся и пропустятся. Окно 23:30–00:30 МСК заблокировано (§7.4).

**Добавить сервер:**
1. Админ поднимает AWG.
2. В UI заполняет форму: имя, `public_ipv4`, `awg_ip` (в подсети), `tls_domain`, порты, `max_connections`.
3. Панель показывает bootstrap-скрипт (root):
   - ставит `sudo`, `python3-minimal`, `nftables`, timesyncd, лимиты journald;
   - создаёт пользователей `mtpanel` и `telemt`;
   - ставит `authorized_keys`, sudoers, хелпер (с sha);
   - печатает host key.
4. Админ вставляет host key → задача `node.check` (`facts`). Если активны ufw/firewalld и они закрывают 443/8443, установка отказывает с понятным текстом.

**`node.install`** (шаги):
1. `release.ensure`;
2. `put-binary`;
3. `stop`, если запущен;
4. рендер, `put-config`;
5. `put-access` — снимок желаемого состояния; карта `user → rev` сохраняется в payload задачи;
6. `install-unit`, `apply-firewall`;
7. `activate` + `enable`;
8. ожидание `GET /v1/health` (до 90 с) и `version == pinned`;
9. полный опрос → `applied_rev = rev` из снимка **только** для строк, где наблюдаемое совпало со снимком;
10. `status=active`.

Ошибка → `status=error`, лог в `jobs.log`.

**Релизы** (`telemt/releases.py`):
- Скачивается только `https://github.com/telemt/telemt/releases/download/<ver>/telemt-<arch>-linux-musl.tar.gz` и `.sha256`.
- Редиректы разрешены только на `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, каждый шаг проверяется. Лимит размера 64 МБ.
- sha архива сверяется с `.sha256` и с `deploy/telemt-releases.lock`. Если версии в lock-файле нет, нужно явное подтверждение с показом sha и коммита тега.
- Хеш фиксируется в `telemt_releases` при первой загрузке. Повторная загрузка с другим хешем — ошибка и алерт.
- Смена закреплённой версии в UI и есть подтверждение админа.

**Rollout** (обновление версии):
1. Создаётся `rollouts(to_version, node_ids)`. `settings.telemt.pinned_version` пока **не меняется**. Новые установки во время rollout ставят старую pinned.
2. Для каждой ноды по очереди:
   1. `maintenance_until = now+10m`;
   2. `put-binary`;
   3. `activate new`;
   4. проверка: health за 60 с, ready за 120 с, версия совпадает, полный опрос без дрейфа;
   5. ожидание `upgrade.canary_wait_min (5)`.
3. **Первая неудача:** `activate old` на этой ноде, `state=halted`, алерт, остальные ноды не трогаются. Дальше админ выбирает «Повторить», «Откатить всё» или «Отменить».
4. Успех на всех активных нодах → `pinned_version = to_version`. Нода на паузе при `resume` догоняется до pinned.
5. На диске хранятся 3 версии.

**Изменение конфига** (зеркало, домен, порт, `max_connections`):
1. Рендер, diff в UI, подтверждение («рестарт оборвёт соединения на ноде на несколько секунд»).
2. В окне: `put-config` → `restart` → проверка здоровья.
3. Ошибка → `rollback-config`.
4. Если менялись зеркала — дополнительно `apply-firewall`.

**Пауза:** `stop` + `disable`, `status=paused`.

**Возобновление:**
1. Пока telemt остановлен — `put-access` со свежим снимком, чтобы удалённые или отклонённые за время паузы не подключились.
2. `enable` + `start`, проверка здоровья.
3. При необходимости — апгрейд до pinned.
4. Полный опрос, `status=active`.

**Удаление:** ввод имени ноды для подтверждения → `stop` + `disable`, `status=removed`. Точки входа получают `retired_at` и исчезают из ссылок.

**Ротация `auth_header`:** новый заголовок в `api_auth_enc`, старый — в `api_auth_prev_enc`; `put-config` + `restart` в окне. Клиент при 401 пробует старый. После успешного опроса `prev` очищается.

**`install.sh`** («Скачать скрипт установки» и `mtpanel node install-script <name>`):
- собирается из тех же шаблонов;
- содержит pinned-версию и `tar_sha256`, скачивает с GitHub с проверкой;
- пишет файлы через heredoc с `<<'EOF'`, ставит раскладку и права §1.4, unit, nft;
- **не перезаписывает существующий `access.toml`**. По умолчанию в нём только `_probe`; флаг «включить пользователей» добавляет всех, UI предупреждает о секретах;
- идемпотентен.

**Адопция legacy-ноды** (после cutover) — это `node.install` с полями, предзаполненными из `read-config`:
- бинарь ставится в `/opt/telemt`, drop-in unit заменяется управляемым unit-ом;
- один рестарт, по возможности совмещённый с первым rollout;
- после — проверка здоровья, полный опрос без дрейфа, probe зелёный.

---

## 11. Безопасность

### 11.1 Сеть

**GCP firewall:**
- `tcp:443` и `tcp:22` только с egress `/32` (22 — или из диапазона IAP);
- `udp:<awg_port>` только с публичных IP нод и probe;
- остальное запрещено.

**nftables на VM** (`deploy/control/nftables.conf`):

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

- `trusted_proxies` не задаётся: Caddy перезаписывает `X-Forwarded-For` адресом TCP-пира.
- env-файл Caddy — `0600 root`.

**Приложение:**
- middleware берёт IP из `X-Forwarded-For` (ровно одно значение, иначе 400) и сверяет с `allowed_admin_ips` из `/etc/mtpanel/mtpanel.toml`;
- чужой IP получает 404;
- к сокету может подключиться только Caddy (каталог `0750 mtpanel:caddy`);
- список разрешённых IP хранится только в файле.

`mtpanel admin set-egress <ip>` перегенерирует `allowed_admin_ips`, Caddyfile и правила nft из одного источника и печатает команду `gcloud compute firewall-rules update …`.

### 11.2 Сессии, CSRF, заголовки

**Сессии:**
- cookie `__Host-mtp_sid` (32 байта), `Secure; HttpOnly; SameSite=Strict; Path=/`, в БД хранится sha256;
- простой до 8 часов, абсолютно — 72 часа;
- новый id при входе, привязка к IP, «Выйти везде»;
- смена пароля отзывает остальные сессии.

**CSRF:**
- synchronizer-токен в скрытом поле форм и `hx-headers` на `<body>`;
- отклоняются запросы с `Sec-Fetch-Site: cross-site` и с `Origin` ≠ base URL;
- все мутации — POST + Post/Redirect/Get.

**Заголовки:**
- CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`;
- `nosniff`, `no-referrer`, COOP/CORP `same-origin`, `Permissions-Policy`, `Cache-Control: no-store`.

**htmx:** `<meta name="htmx-config" content='{"includeIndicatorStyles":false,"allowEval":false,"allowScriptTags":false,"historyCacheSize":0,"refreshOnHistoryMiss":true}'>`. Inline-скриптов и `hx-on` нет. `|safe` для пользовательских данных запрещён (линтер-тест). QR — SVG.

### 11.3 Пароль и вход

- Argon2id в отдельном потоке, минимальная длина 12.
- 5 неудач за 15 минут с IP → блокировка IP на 15 минут.
- 20 неудач за час → блокировка аккаунта на 1 час и алерт.
- Rate-limit `/login`: 30 запросов в минуту с IP.
- Разблокировка: `mtpanel admin unlock`.

### 11.3a Как построено в M1 (веб-ядро): принятые отклонения от 11.1-11.3

Найдены при реализации и независимом ревью (включая атаки из настоящего Chromium) и сделаны осознанно. Их фиксируют тесты
`tests/integration/test_web_*.py` и `tests/unit/test_web_*.py`.

- **Порядок middleware** (снаружи внутрь): request id, заголовки безопасности, страховочный обработчик исключений, allowlist
  по IP клиента, проверка Origin/Sec-Fetch-Site, лимит тела, лимит `/login`, роутер. Заголовки снаружи страховки, чтобы они
  были и на страницах 400/404/500 от других слоёв.
- **`Origin: null`** принимается, если `Sec-Fetch-Site` отсутствует или `same-origin` (и CSRF-токен верен): при обязательном
  `Referrer-Policy: no-referrer` браузеры шлют `Origin: null` на формах того же origin. Любой другой чужой Origin и любая
  отметка `cross-site` отклоняются. `Sec-Fetch-Site` разбирается как список через запятую; один `cross-site` в списке
  отклоняет запрос.
- **CSRF на `/login`**: double-submit cookie (`__Host-mtp_csrf`, в dev `mtp_csrf`), так как сессии ещё нет. Редиректы `303`.
- **Заблокированный IP** (6-я и следующие неудачи в окне): `429`, в аудит пишется один раз на блокировку
  (`auth.login_blocked`), в `login_attempts` не пишется. Заблокированная учётная запись для клиента неотличима от неверного
  пароля; блокировка видна только в аудите (`auth.lockout`) и в `mtpanel admin list`. Введённое имя сохраняется только для
  существующего администратора или короткой строки, похожей на имя, поэтому пароль, набранный в поле имени, не сохраняется.
- **Сессии:** фоновые опросы htmx (GET без `HX-Boosted`) не обновляют `last_seen_at`, иначе таймаут простоя 8 ч не работал бы на
  «живых» страницах. По истечении ответ `401` + `HX-Redirect` на текущую страницу.
- **Сверх дизайна:** `X-Frame-Options: DENY`, `X-Robots-Tag: noindex, nofollow`, HSTS при https в `base_url`, `POST /logout/all`,
  `GET/POST /account/password` (проверяет текущий пароль, отзывает остальные сессии), лимит тела (1 МиБ формы, 12 МиБ
  multipart, `413`). Request id не отдаётся заголовком ответа (404 для чужого должен совпадать побайтно с 404 неизвестного
  маршрута); он есть в логах, аудите и на странице 500. `/static` и `/healthz` требуют allowlist, но не вход. Статика
  кэшируется на 1 ч.
- **uvicorn** запускается с `--no-proxy-headers --no-server-header` (заголовок `server: uvicorn` приложение убрать не может).
- **На будущее:** ночная ретенция должна вызывать `auth.purge_stale` (дизайн 6.7); блокировка учётной записи пока не создаёт
  алерт (M2/M4); опрашиваемые фрагменты должны быть GET и не использовать базовый контекст, который забирает flash.

### 11.4 Аудит

Пишутся:
- все мутации;
- вход и выход, неудачный вход;
- смена настроек;
- показ и экспорт ссылок;
- выгрузка `install.sh` с секретами;
- скачивание чека;
- «Разрешить» в ограничителе массовых изменений;
- решения на экране «Сверка».

### 11.5 Секреты

- **Мастер-ключ:** `/etc/mtpanel/master.key` (32 байта, `0400 root`), только для web и worker через `LoadCredential`. Хранится и офлайн.
- **AES-GCM шифруются:** SSH-ключ (решение пользователя), `api_auth`, токены ботов, пароль SMTP, `deadman_url`.
- **Секреты пользователей** хранятся в `users.secret` открыто. Обоснование — §C.
- **Бэкапы** шифруются age открытым ключом; приватный age-ключ и мастер-ключ админ хранит офлайн.
- **Корень доверия — GCP-проект:** снапшот диска содержит `master.key`. IAM-доступ к проекту только у админа, project-wide SSH keys выключены, включён OS Login. Сервисный аккаунт VM имеет только `roles/storage.objectCreator` на один бакет. Бакет: Object Versioning, retention policy 30 дней (Bucket Lock), lifecycle-удаление на 90-й день.
- **Логи:**
  - уровень `WARNING` для `httpx`, `httpcore`, `asyncssh`, `aiosmtplib`; access-лог uvicorn выключен;
  - фильтр на root-handler с паттернами `bot\d+:[A-Za-z0-9_-]{30,}`, `\d{8,10}:[A-Za-z0-9_-]{35}`, `secret=[^&\s]+`, `Authorization:\s*\S+(\s+\S+)?`, `Bearer\s+\S+`, `(?:ee|dd)?[0-9a-f]{32,}`;
  - тем же фильтром (`redact.py`) проходят `jobs.log`, `last_error`, `last_poll_error`;
  - тела ответов telemt в тексты ошибок не включаются.
- **Секреты в журналах нод:** `RUST_LOG=…,telemt::links=off` в unit (§1.4). Contract-тест проверяет, что после POST пользователя его секрета нет в `journalctl`.

### 11.6 Админ-бот (внутри worker)

- Обрабатываются только update-ы, где `from_user.id ∈ telegram.admin_user_ids` **и** `chat.type == "private"`. Остальные молча игнорируются.
- **Права:** `/status`, `/alerts`, `/user <поиск>` (только статус, срок, устройства — без ссылок и секретов), `/expiring`, «Подтвердить» и «Заглушить» алерты, в фазе 2 — «Подтвердить платёж».
- `callback_data` (`ack:<id>`, `pay:<id>`) перед действием проверяется по БД: объект существует и ещё открыт.
- Отклонение платежей, продление и удаление — **только в панели**.

### 11.7 SSRF, инъекции, цепочка поставки

- Исходящие запросы идут только на `awg_ip` нод (проверка подсети), фиксированные хосты GitHub и Telegram, SMTP из настроек, `deadman_url` (только https). URL, введённые пользователем, не запрашиваются.
- Поля ноды валидируются: `public_ipv4.is_global`, порты, `tls_domain` — hostname.
- `extra_toml` в фазе 1 нет; при необходимости добавляются типизированные поля.
- SSH: только forced command и `shlex`. `shell=True` нигде нет.
- `uv lock` с хешами, `pip-audit` в CI, ежемесячное обновление зависимостей, статика вендорится с sha.

---

## 12. Миграция и cutover

### 12.1 Импортёр (`mtpanel import legacy`)

**Входы:**
- `--telemt-toml` — по файлу на ноду; пользователи берутся с основной, на вторичной проверяется равенство `access`;
- `--meta users_meta.json`;
- `--notify-log notification_log.jsonl`;
- `--old-config config.toml`.

**Режимы:**
- `--dry-run` (по умолчанию);
- `--sync` — повторяемый upsert по `username`. Пока ни одна нода не в `managed`, пользователи, исчезнувшие из источника, помечаются `deleted`;
- `--apply`.

| Источник | Куда |
|---|---|
| `[access.users]` | `users(username, display_name, secret)` |
| `[access.user_expirations]` | Разбирается и как TOML-datetime, и как строка, сравнение по моменту. `T20:59:00Z` переносится как есть. Любой другой момент тоже **переносится как есть** с `expiry_nonstandard=1` и попадает в отчёт. Без срока — тариф «Импорт (не назначен)», бессрочно, тег «проверить» |
| `[access.user_enabled]=false` | `status='disabled'`, `disabled_reason='admin'` |
| Истёкшие (`expires_at ≤ now`) | `expiry_applied_at = expires_at`; `notifications(status='suppressed', dedup_key='exp:{user}:{expires_at}')` (или `sent`, если в legacy стоит флаг отправки) |
| Флаги отправки legacy для текущего срока | `notifications(status='sent', dedup_key='rem:<rule>:<user>:<expires_at>')` |
| `notification_log.jsonl` | `notifications(template_key='legacy.<type>', dedup_key='legacy:{sha(line)}')` |
| `users_meta` | `email`, `notify_email`, `legacy_peak_*` |
| `[[links]]` | Мастер сопоставления: нода, `direct`/`mirror`, `mirror_source_ip`, `sort_order` |
| Непустые лимиты (`user_max_*`, `data_quota`, `rate_limits`, `ad_tags`), `[access]` `*_global_each` | Отчёт. Пользовательские лимиты станут `limits_clear`; глобальные — блокирующая ошибка, правится вручную |

**Обязательная проверка:** для каждого пользователя `build_links()` новой панели побайтно совпадает со старым по `[[links]]`. Любое расхождение прерывает импорт.

### 12.2 Теневой режим (до cutover, веха M2)

1. **Подготовка:** control VM, Caddy, nft, AWG до обеих нод и probe (§1.7). Проверить, шлют ли зеркала PROXY и на какой порт.
2. **`legacy-shadow.sh`** — генерирует панель (`mtpanel node legacy-shadow-script <node>`), на каждой ноде в ночном окне, **1 рестарт**:
   1. Старая панель и её таймеры (на основной), а также `telemt-access-sync.timer` (на вторичной) останавливаются на время правки.
   2. Скрипт сверяет sha256 текущего `/etc/telemt.toml` с файлом, из которого панель рендерила патч. При несовпадении — отказ.
   3. Пишет патч, подготовленный через tomlkit с сохранением остального:
      - `[server.api]`: `enabled=true`, `listen="0.0.0.0:9091"`, `whitelist=["127.0.0.1/32","10.66.0.1/32"]`, `read_only` как было, `auth_header` пустой — старая панель продолжает работать;
      - если есть зеркала — слушатель `:8443 proxy_protocol=true` и явный `proxy_protocol_trusted_cidrs`;
      - `general.links.show=[]`.
   4. Drop-in unit-а: `Environment=RUST_LOG=info,telemt::links=off`.
   5. nft-таблица ноды (§1.4).
   6. С предупреждением в UI: `journalctl --rotate && journalctl --vacuum-time=1s` — журналы legacy содержат все ссылки.
   7. Рестарт telemt, затем запуск старой панели и таймеров.
   8. Проверка, что после ближайшего прогона `telemt-access-sync` на вторичной ноде `[server.api]` сохранился.
3. **Зеркала:** backend `:8443` + `send-proxy-v2` + параметры §1.5, reload. Ссылки не меняются: они указывают на IP, порт и SNI зеркала.
4. `mtpanel import legacy --sync`, ноды добавляются как `layout='legacy'`, `mode='observe'`. Работают опрос, учёт устройств и минимальные алерты. Импорт `--sync` повторяется по мере изменений в старой панели. Цель — неожиданных расхождений 0.

На этом этапе API без `auth_header` доступен только с `127.0.0.1` и `10.66.0.1` (whitelist + nft). Это осознанный компромисс переходного периода.

### 12.3 Ночь cutover

Окно начинается не раньше 00:30 и заканчивается не позже 23:30 МСК: cutover не пересекает 23:59.

1. **Заморозка:** `systemctl disable --now` для старой панели и `multi-telemt-panel-notify.timer` (основная нода) и `telemt-access-sync.timer`/`.service` (вторичная). Ключ `telemt-access-export` удаляется из `authorized_keys`. Файлы остаются для отката.
2. **Импорт:** свежие копии файлов → `import legacy --sync` dry-run → проверка отчёта → apply.
3. **`cutover-node.sh`** — генерирует панель, на каждой ноде от root, **1 рестарт**:
   1. Проверка sha `/etc/telemt.toml` (того, что импортирован).
   2. Bootstrap (§10.4: пользователи, хелпер, sudoers, `authorized_keys`, timesyncd, journald).
   3. Раскладка `/etc/telemt/`:
      - `telemt.toml` = не-`access` содержимое legacy-файла, `include` первой строкой, `[server.api]` с `auth_header` и `read_only=false`, `whitelist` хаб + `127.0.0.1`;
      - `access/access.toml` = все 8 таблиц из legacy (отсутствующие — пустые);
      - lock-файл, права §1.4, `/var/lib/telemt`.
   4. Drop-in: `ExecStart=<текущий бинарь> /etc/telemt/telemt.toml`, `User=telemt` + `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `WorkingDirectory=/var/lib/telemt`, `ReadWritePaths`, `RUST_LOG`.
   5. `mtpanel-expire.timer`.
   6. Рестарт, ожидание health через `127.0.0.1` с заголовком.
   7. `/etc/telemt.toml` → `/etc/telemt.toml.legacy`.

   Слушатели, порты, домены и секреты не меняются, поэтому **ссылки остаются прежними**.
4. Панель (уже знает `api_auth`) делает полный опрос в `observe`. Неожиданных расхождений должно быть 0. Ожидаемые выводятся списком: `expire_disable` N, `probe_create` 1, `limits_clear` K.
5. Админ подтверждает список → `mode='managed'`.
   - Первая мутация — POST `_probe`. Она проверяет путь записи (lock, rename, права, `read_only`). Неудача → нода возвращается в `observe` с алертом.
   - Затем выполняется подтверждённый набор (разрешение ограничителя). Счёт мутаций должен **точно** совпасть с набором.
6. **Смоук-тест:**
   - тестовый пользователь появляется на обеих нодах за ≤10 с;
   - телефон подключается через все 4 точки входа;
   - удаление убирает пользователя с нод;
   - в активных IP нет адресов зеркал;
   - L1/L2 — с probe, если он уже развёрнут.
7. **Через 7 дней окна отката:**
   - `shred -u` для скопированных на VM legacy-файлов;
   - удалить старую панель, её uid, `/etc/sudoers.d/telemt-panel`, сайт в Caddy, `/etc/telemt.toml.legacy`.

### 12.4 Откат

- **До шага 5:** на ноде вернуть `/etc/telemt.toml.legacy`, удалить drop-in, рестарт. Включить старую панель и таймеры.
- **После шага 5:**
  1. `systemctl stop mtpanel-worker` — до включения старых таймеров;
  2. `mtpanel export legacy` генерирует таблицы `[access.*]` и `users_meta.json` из БД;
  3. скрипт вливает их в `.legacy`-файл;
  4. дальше — как выше, плюс вернуть права файла для старой панели.

### 12.5 Позже

В M6 — адопция по §10.4: бинарь и unit под управлением панели, один рестарт, совмещённый с первым rollout.

---

## 13. Эксплуатация

### 13.1 Бэкапы

- **`mtpanel backup create`** (каждый час):
  1. `VACUUM INTO` во временный файл;
  2. `PRAGMA integrity_check` и подсчёт строк (результат пишется в `backups`);
  3. zstd → age(pub) → `backups/<kind>-<UTC yyyymmddThhmmssZ>.sqlite.zst.age`. *(В M1 архив содержит только базу SQLite; `proofs/` появится в M8, тогда формат станет tar.)*
- **Локально:** 48 почасовых и 14 ежедневных (решение пользователя).
- **Аплоадер:** `gcloud storage cp` с уникальными именами; результат пишет в `/var/lib/mtpanel-upload/last.json`.
- **`hostconf`** ежедневно добавляет конфиг AWG хаба, `mtpanel.toml`, Caddyfile.

### 13.2 Восстановление и безопасный режим

`mtpanel backup restore <file>`: age-ключ передаётся через stdin, после использования удаляется.

1. Восстановленная БД получает:
   - `settings.sync.global_paused=true`, `restore.pending=true`;
   - все ноды в `mode='observe'`;
   - `pending` и `sending` уведомления с `created_at ≤ backup_at` → `cancelled`;
   - пауза циклов `expiry` и `notify.planner`.
2. Экран «Сверка после восстановления». По каждому пользователю и ноде с вариантами по умолчанию:
   - есть на нодах, нет в БД → «Принять с ноды»;
   - срок на нодах позже, чем в БД → «Принять срок с ноды»: берётся максимум по нодам, `subscription_periods.source='restore'`, в отчёт «платёж восстановить вручную»;
   - секрет различается → взять с ноды;
   - прочее — на выбор админа.
3. «Применить» обновляет БД. «Включить управление» снимает паузы и переводит ноды в `managed`, только когда неразобранных строк 0.

### 13.3 Обновление панели (`upgrade.sh <sha>`)

Окно запрета: 23:30–00:30 МСК.

1. `uv sync --frozen` в `/opt/mtpanel/releases/<sha>`.
2. `mtpanel backup create --kind pre_upgrade` (вне ротации).
3. `systemctl stop mtpanel-*`. telemt продолжает соблюдать сроки, работает `expire-sweep`, probe копит спул.
4. `alembic upgrade head`.
5. Переключение симлинка `/opt/mtpanel/current`, старт, `mtpanel selftest`.

**Откат:** вернуть pre-upgrade снапшот и старый симлинк, без downgrade.

Каждый процесс при старте сравнивает `alembic_version` с head своего кода и при расхождении завершается с понятной ошибкой.

### 13.4 Ресурсы и прочее

- **VM:** e2-small (2 vCPU shared, 2 ГБ), не Spot; pd-balanced 30 ГБ, swap 1 ГБ; статический внешний IP.
- **`mtpanel selftest`:**
  - БД и миграции, мастер-ключ, `hubcheck`;
  - API нод, `ping -M do -s 1252` до нод (MTU);
  - тест SMTP и Telegram;
  - свежесть probe и бэкапа, срок сертификата.
- **Аварийная смена egress IP:** `mtpanel admin set-egress`.
- **Учения** (M7): мастер-ключ + age-ключ → новая VM → restore → безопасный режим → сверка → `managed`.

---

## 14. Вехи

### Фаза 1

**M1. Фундамент, данные, бэкапы**

Объём:
- репозиторий, `mtpanel.toml`, БД и Alembic (только вперёд), `crypto`, CLI-обёртка;
- unit-ы, tmpfiles, Caddy (UDS, admin socket), nft VM;
- вход, сессии, CSRF, allowlist, заголовки, rate-limit, аудит;
- пользователи, тарифы, точки входа, реестр нод (без SSH), ссылки и QR, read-only UI;
- импортёр `--dry-run`/`--sync`;
- ежечасные бэкапы, `upload`, `hostconf`, `restore` с безопасным режимом;
- CI.

Критерии:
- С чужого IP Caddy обрывает соединение; подделанный XFF на сокете даёт 404.
- 6-я неверная попытка входа блокирует вход; тесты CSRF, cookie и заголовков зелёные.
- `mtpanel` от root отказывает, через обёртку — работает.
- Импорт реальных файлов: 100 % побайтное совпадение ссылок; отчёт о нестандартных сроках; повторный `--sync` идемпотентен.
- Бэкап ежечасно появляется в GCS; от VM `gcloud storage rm` для объекта отклоняется.
- Restore на чистой VM поднимается в безопасном режиме.

**M2. Наблюдение, устройства, минимальные алерты**

Объём:
- `TelemtClient`, `poller.fast/full`, смещение часов, отчёт observe с классами расхождений, `legacy-shadow.sh`;
- `DeviceTracker`, `ip_presence`, `device_runs`, дневные агрегаты, дельты трафика, live-обзор, графики, ретенция;
- outbox для админских каналов (`tg_admin` + `email_admin`) и правила: `node_api_down`, `node_unreachable`, `node_clock_skew`, `device_over`, `proxy_protocol_misconfig`, `entry_sni_missing`, `backup_failed/stale`, `disk_low`;
- `OnFailure`-уведомления, опциональный `deadman_url`;
- теневой режим на проде (§12.2).

Критерии:
- Обе боевые ноды в `observe`, неожиданных расхождений 0.
- Остановленный telemt → сообщение в Telegram ≤ 4 мин.
- На staging после `awg-quick down` и рестарта telemt прокси работает.
- Устройства:
  - 3 IP ≥ 11 мин на 2 нодах при тарифе на 2 устройства → один эпизод и одно уведомление;
  - 3 IP 9 мин → флага нет;
  - hypothesis: сбой опроса никогда не увеличивает `S`.
- Мутация пользователя на fake telemt (`config_reload_count++`) не даёт скачка трафика; рестарт процесса не даёт отрицательных дельт.
- 1000 пользователей × 3 ноды: тик обрабатывается < 2 с.

**M3. Управление и cutover**

Объём:
- reconciler (снимок, `applied_hash`, fast-path `/disable`), повторы, обработка нод в `error`;
- `expiry` (`UPDATE … RETURNING`), хелпер с `expire-sweep` + bootstrap;
- продление (включая включение отключённых), «Изменить срок», платёжная книга, история;
- `_probe` (лимиты, ротация);
- ограничитель массовых изменений и защита часов, экраны «Сверка с нодами» и «Сверка после восстановления»;
- `email_user`: напоминание, «истёк», «продлён», дайджест;
- `sync_*`, `expiry_not_enforced`;
- probe-watch на probe-VPS;
- `cutover-node.sh`, `export legacy`, cutover.

Критерии:
- Создание, продление, выключение и удаление доезжают до всех нод за ≤ 10 с.
- Нода выключена 30 минут → догоняет без ручных действий.
- На fake clock срез в 23:59:00 + ≤ 60 с с подтверждением.
- При разорванной связи панель–нода `expire-sweep` выключает пользователя в 23:59 + ≤ 65 с.
- Гонка продления со срезом (тест с паузой между `SELECT` и `UPDATE`): нет ни пропущенного среза, ни ложного «истёк».
- Баг, выключающий 30 % пользователей → пауза, алерт, дальше 0 мутаций.
- Restore бэкапа 12-часовой давности → 0 удалений и 0 откатов сроков.
- 300 срезов × 3 ноды завершаются < 60 с.
- Остановка worker → probe-watch пишет админу ≤ 20 мин.
- Прод-cutover: неожиданных расхождений 0, число мутаций = подтверждённый набор + 1 POST `_probe`.

**M4. Центр уведомлений и админ-бот**

Объём:
- полный outbox, правила напоминаний, редактор шаблонов;
- админ-бот (aiogram в worker): команды, подтверждение, заглушение;
- все правила алертов, hold-down и кулдаун, резервный канал.

Критерии:
- Повторных отправок пользователям нет даже при рестартах worker (зависшие → `unknown`).
- Продление отменяет pending «истёк» и даёт новый цикл напоминаний.
- Заблокированный Telegram (mock) → письмо админу после 3 попыток.
- 5 переходов за 30 минут → 1 сообщение о срабатывании + не больше 1 о восстановлении.
- Бот игнорирует не-админа в группе и в личке.

**M5. Probe**

Объём:
- агент L1 + L2 (L3 опционален), проверка маршрута, спул;
- `mtpanel-ingest` (uid, file-drop, Bearer);
- матрица в UI, алерты `probe_*`.

Критерии:
- Contract-тест L2 против реального telemt зелёный, в том числе через HAProxy с PROXY v2.
- nft drop `:8443` на тестовой ноде → `probe_fail` ≤ 60 мин.
- Отключение AWG у probe → `probe_stale` через 75 мин; досылка спула не переключает текущие алерты.
- `AllowedIPs=0.0.0.0/0` на probe → `probe_misrouted`.
- Процесс ingest не может открыть БД (тест прав).

**M6. Развёртывание через SSH**

Объём:
- релизы (lock-файл, редиректы), полный хелпер, bootstrap;
- `install`, rollouts, `config`, `firewall`, `pause`/`resume`, `remove`, `rotate_auth`, адопция;
- `install.sh`.

Критерии:
- Чистый Debian 12 или Ubuntu 24.04 с готовым AWG → рабочая нода со всеми пользователями < 10 мин, ссылки работают с телефона.
- «Битая» версия → автооткат на canary, rollout `halted`, остальные ноды и pinned не тронуты.
- `kill -9` worker посреди апгрейда → задача доходит до конца после рестарта.
- Адопция legacy-ноды без смены ссылок, probe зелёный.
- `install.sh` на чистой VM → reconciler заполняет пользователей; повторный запуск не трогает `access.toml`.
- Docker-тест (настоящие sshd + sudo) зелёный; инъекции `put-binary "1.0;rm -rf /"` отклоняются.
- От uid `telemt` запись в `telemt.toml`, `/opt/telemt` и хелпер невозможна; `PATCH /v1/config` → ошибка.

**M7. Усиление и эксплуатация**

Объём:
- ревью по чеклисту §11;
- учения;
- `selftest`, `upgrade.sh`, `set-egress`;
- `docs/operations/`, `docs/operations/migration.md`, a security note (M7, not written yet);
- нагрузочный прогон.

Критерии:
- Потеря VM → восстановление из GCS и выход из безопасного режима ≤ 1 ч.
- `selftest` зелёный на проде.
- Обновление панели с откатом отрепетировано.

### Фаза 2: публичный бот

**M8. Бот: привязка и самообслуживание**

Объём:
- миграция таблиц, процесс `mtpanel-bot` (uid, RPC);
- инвайты, «Мои ссылки» (QR), «Мой срок», `tg_user` → `email_user`;
- пробный период с выключателем и дневным лимитом.

Критерии:
- Инвайт одноразовый, с TTL.
- Повторный пробный период с того же Telegram отклоняется.
- Напоминание приходит в бот, если пользователь привязан, и на email, если нет.
- Процесс бота не может открыть БД; RPC отклоняет чужой uid.

**M9. Самопродление с чеком и сверка**

Объём:
- `mtpanel-decode`;
- продление `unverified`;
- «Сверка», подтверждение (панель и бот), отклонение с предпросмотром отката;
- лимиты, флаг повторного чека, алерт о накоплении.

Критерии:
- Чек → срок продлён на нодах ≤ 15 с.
- Отклонение откатывает дату во всех вариантах: без последующих периодов, с последующими продлениями, с последующим `admin_edit` (ручная дата), с возвратом тарифа. Пользователь выключен на всех нодах и уведомлён.
- Polyglot-файлы и decompression bomb отклоняются; превью PDF строится в песочнице.

---

## 15. Тестирование

**Unit** (`tests/unit`):
- `timeutil` (23:59 МСК ↔ `T20:59:00Z`, концы месяцев);
- `links` (старые тесты + `parse_secret_from_tg_link`);
- `desired`, `plan_mutation` — таблица «наблюдаемое × желаемое → POST / PATCH(поля) / enable / disable / DELETE / ничего», включая `obs_secret_fp=NULL`;
- `classify`;
- `guard` (пороги, исключение срезов);
- `DeviceTracker`: табличные сценарии и hypothesis — `S_partial ≤ S_true`, окно K=11, невалидность при пропуске тика, `below_since` на частичных тиках;
- `octet_delta` (новый пользователь в известной генерации, рестарт, idle-сброс);
- откат биллинга (все ветки);
- планировщик напоминаний (дедупликация, тихие часы, пропущенные окна, `ref_expires_at`);
- шаблоны (sandbox, `plural_ru`, маскирование);
- `render.py`: golden-файлы, первая строка `include` без комментария, нет `include` в других строках, все 8 таблиц, явные `trusted_cidrs` с /32 и /128;
- импортёр на фикстурах (странные сроки, строка или datetime, отсутствие срока, `enabled=false`, лимиты);
- схема ingest и Bearer;
- middleware безопасности (XFF, CSRF, cookie, rate-limit, заголовки);
- `redact.py` (токен бота через все логгеры не доходит до вывода);
- разбор вывода `hubcheck`.

**Интеграционные с fake telemt** (`tests/integration/fake_telemt/`):
- Starlette-приложение: `/v1/users*` (GET, POST, PATCH merge с `null`, DELETE, enable/disable), `active-ips`, `health*`, `system/info` (`config_reload_count` растёт на каждой мутации, счётчики не сбрасываются), `stats/summary`, `config` (GET), `security/posture`;
- поведение: конверт с `revision`, 401, `409 user_exists`, 404, `last_user_forbidden`, 202, `links.tls`;
- инъекция отказов; несколько экземпляров; общий `FakeClock`.

Сценарии:
- распространение изменений и догоняние после простоя;
- дрейф в обход панели → автоисправление; неизвестные имена → алерт без удаления;
- срез в 23:59 и гонка с продлением;
- ограничитель массовых изменений;
- restore старой БД → сверка без деструктивных мутаций;
- observe → managed с точным набором мутаций;
- эпизоды устройств;
- `node.install` и rollout против fake-ноды: хелпер подменён фейком, `kill -9` посреди задачи.

**Docker** (`tests/docker`, обязателен на PR): контейнер debian:12 с настоящими sshd и sudo, systemctl и nft подменены shim-ами в PATH. Проверяются:
- forced command и `env_keep` для `SSH_ORIGINAL_COMMAND`;
- разбор глаголов, отказ на инъекциях;
- права файлов §1.4;
- `setpriv`-пути;
- `put-access` при запущенном unit отклоняется.

**Contract с реальным telemt** (закреплённая версия, тот же набор прогоняется против fake). Раскладка §1.4, API на `127.0.0.1` с `auth_header`, `use_middle_proxy=false`, `tls_emulation=false`, непривилегированные порты:
1. POST с нашим секретом → секрет есть в `links.tls`.
2. Повторный POST → 409.
3. PATCH merge; `expiration_rfc3339=null` удаляет срок; `null` для лимитов их снимает.
4. POST, PATCH, DELETE пишут только `access/access.toml`; `telemt.toml` побайтно не меняется; `PATCH /v1/config` возвращает ошибку.
5. `last_user_forbidden`.
6. DELETE несуществующего → 404.
7. `/disable` обрывает живую сессию (клиент L2).
8. PATCH тем же секретом сессию не обрывает (регрессия).
9. PROXY v2 от доверенного адреса → в `active_ips` реальный src; от недоверенного → отказ.
10. **Время ухода IP из `active_ips` после исчезновения клиента без FIN** (nft DROP) — напрямую и через HAProxy с параметрами §1.5. Результат фиксируется и сравнивается с `sustain_minutes`.
11. API-мутации **не** сбрасывают `total_octets` других пользователей.
12. После POST пользователя его секрета нет в `journalctl`.
13. Строка `include` с комментарием ломает старт — фиксирует, почему комментарий запрещён.
14. Probe L2 (и L3, если включён).

**E2E на staging** (GCE + дешёвый VPS-нода с AWG):
- install → пользователь → реальный Telegram-клиент по всем точкам, включая зеркало;
- `mtpanel debug expire-in <user> 2m` (только `env=staging`, с аудитом) → обрыв сессии; то же с остановленным `awg0` на ноде (срабатывает `expire-sweep`);
- pause и resume, rollout и откат;
- probe из России; `nft drop` порта → алерт;
- остановка AWG → `node_unreachable`, при этом прокси для пользователей работает;
- учения бэкапа и восстановления;
- `mtpanel selftest` после каждого деплоя панели.

**CI:**
- на каждый push: ruff, mypy, `pytest -m "not contract and not docker"`, `pip-audit`, миграции с нуля до head;
- на PR и по ночам: docker и contract.

---

## Приложение A. Проверенные факты telemt (v3.5.11)

- **`include` обрабатывается построчно**, в любой строке любого файла (`src/config/load/includes.rs`). Путь берётся как `rest.trim().trim_matches('"')`, поэтому комментарий в строке ломает путь.
- **API-запись** (`src/api/config_store/atomic.rs`):
  - flock на `<корневой конфиг>.lock` рядом с корневым файлом, `O_CREAT|O_NOFOLLOW`, требуется `nlink==1`;
  - временный `.telemt.tmp-*` создаётся в каталоге целевого файла, затем rename;
  - `fchown` и права копируются с существующего файла.

  Поэтому при раскладке §1.4 мутации пользователей работают, а записи в `telemt.toml` невозможны.
- **Таблицы `access.*` пишутся в файл-владелец**; таблица, которой нет нигде, попадает в корневой файл; затронуто больше одного файла → `409 config_patch_not_atomic`.
- **`PATCH /v1/config`** разрешён для `general, timeouts, censorship, upstreams, dc_overrides, web` и `server.listeners`. Панель его не использует; при root-owned `telemt.toml` он падает.
- **Сбой bind API или `metrics_listen` завершает процесс** (`src/maestro/orchestrator.rs`). Отсюда `listen = 0.0.0.0` + whitelist + nft.
- **Ссылки печатаются при hot-reload** (`src/config/hot_reload/reporting.rs`, target `telemt::links`, info) без учёта `general.links.show`. Фильтр по умолчанию — `warn,telemt::links=info`; если задан `RUST_LOG`, он используется целиком.
- **`config_reload_count` растёт на каждое наблюдаемое обновление конфига**, то есть на каждую API-мутацию. `Stats` сохраняются. Сброс бывает при рестарте процесса, при генерационном reload (`/v1/system/reload`, `PATCH /v1/config?reload=…`) и после 24 часов простоя пользователя.
- **Клиентский сокет:** TCP keepalive `timeouts.client_keepalive=15` с (time и interval), плюс `TCP_USER_TIMEOUT` = `client_ack`.
- **`unknown_sni_action` по умолчанию `drop`.** `proxy_protocol_trusted_cidrs` по умолчанию `0.0.0.0/0, ::/0`. `server.max_connections` по умолчанию 10000.
- **`stage_user_credential`** обрывает сессии только при смене credential или при `enabled=false`.
- **Срок проверяется только при аутентификации.**
- **`UserInfo`** содержит лимиты (`max_tcp_conns`, `max_unique_ips`, `data_quota_bytes`, `rate_limit_*`, `user_ad_tag`); `Patch<T>` поддерживает `null`.
- **Runtime base dir** равен каталогу конфига, если cwd — `/`. Поэтому нужен `WorkingDirectory=/var/lib/telemt`.
- **Релизы:** `*.tar.gz` + `*.tar.gz.sha256`, теги без `v`. В `release.yml` стоит `overwrite_files: true`, ассеты можно заменить — отсюда lock-файл в репозитории.
- **`/v1/users` без пагинации.** Лёгкий endpoint: `/v1/stats/users/active-ips`.
- **Fake-TLS** допускает расхождение часов ±120 с.

## Приложение B. Риски

1. **Протухшие соединения через зеркала.** Зависят от конфигурации зеркала; меряются contract-тестом №10. При превышении — предупреждение в настройках и подстройка keepalive.
2. **Доступность AWG и Telegram API из России для probe и probe-watch.** Есть спул и SMTP-резерв.
3. **Поведение legacy `telemt-access-sync` при правке `[server.api]`.** Проверяется в шаге 2.8 §12.2 до cutover.
4. **Точный формат fake-TLS для L2.** Сверка с исходниками и contract-тест.
5. **DNS-01** зависит от провайдера (открытый вопрос 1).

## Приложение C. Отклонённые и частично принятые замечания ревью

| Замечание | Решение | Почему |
|---|---|---|
| ops M5: менять конфиг через `/v1/system/reload` (drain) вместо рестарта | Отклонено | Генерационный reload пересоздаёт `Stats` и IP-трекер: сломались бы дельты трафика и окно устройств. Есть предусловия готовности (кэш TLS-front, пул ME) и неясное взаимодействие drain с `/disable`. Изменения конфига редки, делаются в окне 04:00–06:00, клиенты Telegram переподключаются за секунды. Правило: панель никогда не вызывает reload |
| correctness 6: ключ устройства IPv4/24 по умолчанию | Отклонено, есть настройка `devices.ipv4_prefix` | Keepalive telemt (15 с) ограничивает задержку ухода протухшего IP примерно 2,5 мин, меньше окна 10 мин. Для зеркал заданы keepalive и таймауты. /24 занижал бы счёт у разных устройств одного оператора. Флаг только уведомляет. Фактическое время ухода IP меряется contract-тестом |
| correctness 25: `anchor_day` | Отклонено | Форма продления редактируемая, решение пользователя не меняется |
| security M3: оба бота и ingest вне worker, RPC для админ-бота | Частично | Ingest вынесен (свой uid, без БД и ключа). Публичный бот фазы 2 вынесен с RPC. Админ-бот остаётся в worker: он принимает только update-ы от api.telegram.org и отбрасывает всё, кроме `admin_user_ids` в личке. Отдельный процесс и RPC дали бы много сложности при малом выигрыше |
| security M5: шифровать чеки и (по исходной редакции) секреты пользователей мастер-ключом | Отклонено (scope minor 4 принят) | Ключ читает тот же uid на том же диске, а снапшот диска содержит и ключ. Защиты от реальной угрозы нет. Бэкапы шифруются age, диск GCE шифруется платформой. Шифруются только инфраструктурные секреты |
| security B1 / ops M10: исправить `awg show dump` | Не нужно | Таймер `awgstat` и правило `awg_down` убраны (scope M6): с VM «упал туннель» и «упал хост» неотличимы, хватает `node_unreachable`. Остался root-`hubcheck`, который пишет только булевы результаты |
| security m1: HMAC + nonce для ingest | Заменено Bearer-токеном (scope M6) | Пир уже аутентифицирован AWG и nft. При захвате VPS утекает любой ключ. Идемпотентность даёт `run_uuid` |
| ops M12: commit-confirm для nft на ноде и `lock_ssh` | Отклонено | Таблица панели не фильтрует ни 22, ни порт AWG, запереть доступ ею нельзя. `lock_ssh` убран |
| ops m13: самообновление хелпера с офлайн-подписью | Отклонено | Хелпер меняется редко; повторный запуск bootstrap проще и не требует отдельной инфраструктуры ключей |
| scope M6: ingest как task внутри worker | Отклонено в пользу security M3 | Отдельный uid без БД — дешёвая и чёткая граница доверия для данных, приходящих из РФ |
| scope M7: убрать `apply-firewall`, docker-тесты, `node_deployments` | Частично | `node_deployments` слит с `jobs`, `purge` и `extra_toml` убраны. `apply-firewall` оставлен: при смене зеркал меняется список доверенных IP для 8443. Docker-тест оставлен: ошибки вида sudo `env_reset` видны только с настоящими sshd и sudo |
| scope minor 3: убрать `user_node_daily`, `alert_events`, флаппинг | Частично | `node_samples`, `alert_events`, `notification_attempts` и флаппинг (заменён hold-down и кулдауном) убраны. `user_node_daily` оставлен: статистика по нодам — требование пользователя |
| correctness 5 / scope: `/disable` или PATCH | Принят `/disable` | Буквально соответствует решению пользователя, PATCH остаётся для прочих полей |
| ops M1: healthchecks.io как основной dead-man | Сделан опциональным | Основной сторож — probe-watch без сторонних сервисов, плюс `OnFailure` |
| scope M3: адопция как отдельный код-путь | Принято наоборот | Адопция — это `node.install` с предзаполнением; отдельного `adopt_layout` нет |

---

## Оставшиеся открытые вопросы к пользователю (Remaining open questions for the user)

> **Статус (2026-10-06): на оба вопроса владелец ответил** (см. the development plan, user decisions). (1) DNS-провайдер: **Cloudflare**. (2) Самопродление в боте считается от **max(старая дата, сегодня)**, вариант (a). Текст ниже оставлен как был на ревью.

1. **Какой DNS-провайдер обслуживает домен админ-панели?** От ответа зависит сборка Caddy (`caddy-dns/<провайдер>`) и выдача ограниченного токена для `_acme-challenge` (CNAME-делегирование или acme-dns). Без ответа нельзя развернуть M1 на проде. Разработку это не блокирует.
2. **Блокирует только M9 (фаза 2): от какой даты бот считает новый срок при самопродлении?** Если старая дата + период всё ещё в прошлом, пользователь заплатит и останется отключённым. Варианты:
   - (а) от `max(старая дата, сегодня)` — предлагается по умолчанию;
   - (б) запретить самопродление давно истёкшим и отправлять к админу;
   - (в) строго «старая дата + период», как в форме админа.