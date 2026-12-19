# telemt API research (v3.5.11, HEAD 94f4f7d)

Source-level research of https://github.com/telemt/telemt done during planning, followed by an independent fact-check (section at the end).

## API configuration and auth

I read the source at telemt HEAD 94f4f7d (tag 3.5.11, 2026-10-01). The control API is configured in the `[server.api]` table. The legacy alias `[server.admin_api]` is also accepted. Struct: src/config/types/api.rs. Defaults: src/config/defaults.rs.

Keys and defaults:
- `enabled` = true.
- `listen` = "0.0.0.0:9091". A port of 0 skips the API. The example config.toml in the repo uses "127.0.0.1:9091".
- `whitelist` = ["127.0.0.0/8"]. An empty list allows every source IP. The check uses the direct TCP peer IP; X-Forwarded-For is ignored.
- `gray_action` = "drop". Allowed values are "drop", "api" and "200". This key is in the code but missing from the API.md config table.
- `auth_header` = "". When set, the `Authorization` request header must equal this string byte for byte (constant-time compare). An empty value disables the check.
- `request_body_limit_bytes` = 65536. Allowed range is 1..1048576.
- `minimal_runtime_enabled` = true and `minimal_runtime_cache_ttl_ms` = 1000.
- `runtime_edge_enabled` = false, `runtime_edge_cache_ttl_ms` = 1000, `runtime_edge_top_n` = 10, `runtime_edge_events_capacity` = 256.
- `read_only` = false. When true, every mutating route returns 403 `read_only`.

Gate order (src/api/handler.rs):
1. `enabled`: 503 `api_disabled` when off.
2. Whitelist. A non-whitelisted peer gets the `gray_action` behaviour. With the default "drop", the connection is closed with no HTTP response. Only `gray_action = "api"` produces the documented 403 `forbidden`.
3. Auth header: 401 `unauthorized` on mismatch.
4. Route and method matching: 404 or 405.
5. `read_only`: 403.
6. Body limit and JSON parsing: 413 or 400.

Transport is plain HTTP/1.1 with no TLS. All paths are under `/v1`; a trailing slash is trimmed.

Every success response is the envelope `{ok:true, data, revision}`. `revision` is a SHA-256 of the config source graph. Every error is `{ok:false, error:{code, message}, request_id}`.

Mutating requests accept an optional `If-Match: <revision>` header; a mismatch returns 409 `revision_conflict`. Content-Type is not required for the user and config routes.

The API handler reads `server.api` from the runtime config snapshot. The docs nevertheless mark all `server.api` keys as restart-required (CONFIG_PARAMS.en.md, `[server.api]` table: Hot-Reload ✘).

Effect on the panel: it sends no Authorization header, so `auth_header` must stay empty, and it must call from a whitelisted IP. It also calls POST, PATCH and DELETE, so `read_only` must be false. This conflicts with config.example.toml in the panel repo, which calls the endpoint "telemt's read-only API".

## Per-user fields

Per-user settings are maps keyed by username under `[access]` (src/config/types/access.rs; docs/Config_params/CONFIG_PARAMS.en.md, `[access]` section). Every user/quota key except `user_source_deny` (✘) is marked hot-reloadable (✔).

Per-user maps:
- `access.users`: username to secret (exactly 32 hex characters). The table must not be empty; the default is {"default": "000..."}.
- `access.user_enabled`: username to bool. Only `false` is meaningful; `true` is equivalent to having no entry.
- `access.user_ad_tags`: username to 32 hex characters.
- `access.user_max_tcp_conns`: username to usize. Global fallback is `user_max_tcp_conns_global_each` (default 0 = unlimited). A per-user value of 0 falls through to the global value.
- `access.user_expirations`: username to DateTime<Utc>, written as an RFC3339 string such as "2026-12-31T23:59:59Z".
- `access.user_data_quota`: username to u64 bytes. Usage is tracked separately and persisted in the JSON file at `general.quota_state_path` (default "telemt.limit.json"), so it survives restarts.
- `access.user_rate_limits`: username to {up_bps, down_bps}; 0 means unlimited in that direction. Added in 3.4.12.
- `access.user_max_unique_ips`: username to usize. Global fallback is `user_max_unique_ips_global_each` (default 0).

Global settings:
- `user_max_unique_ips_mode`: "active_window" (default), "time_window" or "combined".
- `user_max_unique_ips_window_secs`: default 30.
- `access.cidr_rate_limits`.
- `access.user_source_deny`: username to list of CIDRs. It is not exposed through the API and must be edited in the TOML.

Enforcement at connection time (src/proxy/authenticated.rs, `acquire_user_connection_reservation_for_incarnation`). Checks run in this order:
1. Expiration: `now > expiration` gives UserExpired.
2. Quota: used bytes >= quota gives DataQuotaExceeded. Quota is also enforced inside the relay I/O path (src/proxy/relay/io/quota.rs).
3. TCP connection limit.
4. Unique-IP limit.

I found no code that closes already-open sessions when an expiration time passes.

Runtime-mutable through the API: POST and PATCH `/v1/users` can set secret, user_ad_tag, max_tcp_conns, expiration_rfc3339, data_quota_bytes, rate_limit_up_bps, rate_limit_down_bps, max_unique_ips and enabled. The secret can also be changed with rotate-secret, `enabled` with enable/disable, and the used-quota counter with reset-quota. Every change is persisted to TOML first; there is no in-memory-only mutation.

How each change reaches the runtime:
- A changed secret, enabled flag or deletion is staged into process-wide admission immediately (`stage_user_credential`, added in 3.5.8), and affected sessions are cancelled.
- A changed max_unique_ips is pushed into the IP tracker immediately.
- Expiration, quota, rate limit and TCP limit changes take effect when the config watcher reloads the rewritten file. Per the PATCH response semantics this is near-immediate (inotify, plus a 3 s poll watcher). The response's `in_runtime` flag and 200-vs-202 status show whether the runtime already sees the user.

Changes made by editing the file directly are equivalent. The watcher applies `access.*`, and `apply_config_locked` in src/proxy/user_admission.rs cancels live sessions when a user is removed, its secret changes, or it is disabled.

## IP tracking

All of this is in src/ip_tracker.rs and src/ip_tracker/{admission,snapshot}.rs.

**Active IPs (`active_unique_ips`).** Each user has a map of IP to open-connection count.
- `check_and_add_for_incarnation` increments the count when a connection is admitted.
- `remove_ip_for_incarnation` decrements it when the connection closes, and removes the IP at zero.
- `active_unique_ips_list` is the sorted key set of that map, and `active_unique_ips` is its length.
- There is no time window: the value is the number of distinct source IPs with at least one open connection right now. The API drains the deferred-disconnect cleanup queue before taking the snapshot.
- When the user has no connections, the count is 0, so the panel's "peak" must be sampled by polling.

**Recent IPs (`recent_unique_ips`, `recent_unique_ips_list`).** Each user also has a map of IP to the time it was last admitted (`Instant`).
- The timestamp is refreshed only when a new connection from that IP is admitted, not while traffic flows and not on disconnect.
- The API reports IPs whose last admission is no older than `access.user_max_unique_ips_window_secs` (default 30 s; `UserIpLimitPolicy` default `window_secs` = 30; values below 1 are clamped to 1).
- Stale entries are pruned on admission and by a compaction pass that runs at most every 60 s.

**Limit modes.** "active_window" compares the active count with the limit. "time_window" compares the recent count. "combined" checks both.

**Scope and lifetime.**
- The IP tracker is process-wide and carried across a Maestro runtime reload (`old_runtime.ip_tracker.clone()` in src/maestro/reload_supervisor.rs).
- It is in memory only and lost on restart.
- Global caps are 131072 active and 262144 recent entries.
- Deleting a user clears that user's IP state.

**Exposure of per-user IP lists.**
- GET /v1/users and /v1/users/{name} return both lists for every user.
- GET /v1/stats/users/active-ips returns only users with a non-empty active list.

**`current_connections`.** This comes from `stats.get_process_user_curr_connects` and reads the process-scoped connection authority (the same counter that enforces `max_tcp_conns`). Since 3.5.8 it survives runtime-generation reloads and does not depend on `general.telemetry.user_enabled`.

**`total_octets`.** This is octets_from_client + octets_to_client from the per-user telemetry stats (src/stats/users.rs, `get_user_total_octets`). Limitations:
- It counts only while `general.telemetry.user_enabled` = true (the default).
- It lives in the per-generation Stats object, which is recreated on every Maestro reload (src/maestro/runtime_build.rs `prepare_runtime`, called by POST /v1/system/reload and PATCH /v1/config?reload=). So it resets on such a reload and on restart.
- The per-user stats entry is evicted after 24 h with no live connections and no activity (`USER_STATS_IDLE_TTL_SECS` in src/stats/helpers.rs), which also resets it to 0.
- It is not the quota counter. The persisted quota usage is `used_bytes` in GET /v1/stats/users/quota.

## Persistence and hot reload

**Mutations persist to the TOML config.**
- Every user mutation loads the config from disk under one process-wide mutation lock, validates the complete resulting config, then rewrites only the affected `[access.*]` tables (`save_access_sections_to_disk_if_revision` in src/api/config_store/persistence.rs). PATCH /v1/config rewrites only the touched sections.
- Each touched table is re-rendered in full, sorted by key. Comments and formatting inside it are lost; other tables and include files stay byte-identical.
- The write targets whichever single source file owns those tables, which can be an `include = "..."` file. If the touched tables span several owner files, the request fails with 409 `config_patch_not_atomic`.

**How the write is made** (src/api/config_store/atomic.rs; API.md "Mutation Semantics"):
1. Take an advisory flock on a sibling lock file named `<config filename>.lock` in the same directory, for example /etc/telemt.toml.lock. It is created if missing, so telemt needs write access to that directory.
2. Re-check the revision.
3. Write a temp file and fsync it.
4. Rename it into place in the same directory, preserving UID, GID and mode.

The config file must be a regular, non-symlink file with exactly one hard link and at most 8 MiB. In Docker, mount the config directory, not the single file. Only writers that honour the same `.lock` coordinate with telemt; the panel's tomlkit writes do not.

**Survives restart.** Yes, because the TOML is the source of truth. Quota usage also survives, via `general.quota_state_path`. Stats counters and IP-tracker state do not.

**Hot reload exists** (src/config/hot_reload.rs, src/config/hot_reload/watcher.rs):
- The `notify` crate (inotify on Linux) watches the config file and all include files, debounced by 50 ms.
- A PollWatcher with a 3 s interval and content comparison runs in addition ("Docker/NFS safe").
- SIGHUP triggers a manual reload.
- Hot fields include all `access` user/quota fields (users, user_enabled, ad tags, max_tcp_conns, expirations, data_quota, rate limits, unique-IP settings), log_level, telemetry and others.
- Socket and listener fields (`server.listeners`, `censorship.*`, `network.*`, `use_middle_proxy`) and `server.api` are not hot.
- In addition, POST /v1/system/reload or PATCH /v1/config?reload=instant|drain builds a whole new runtime generation in-process. That resets per-generation stats such as `total_octets`.

**Interaction with the panel's current code** (v1-panel/app.py):
- **delete_user** removes the user from the TOML itself and only then calls DELETE /v1/users/<name>. telemt then reads the disk, cannot find the user and returns 404 `not_found` (src/api/users/lifecycle.rs). urllib raises, and the panel reports a 500 error even though the deletion is on disk. The watcher still applies the deletion and cancels the sessions.
- **create_user** POSTs first (telemt writes `[access.users]` atomically under the lock). The panel then overwrites the whole file non-atomically and without the lock, from a snapshot taken before the POST. This is redundant and can lose concurrent edits.
- **save** writes the expirations itself and then PATCHes them. This is redundant but harmless.
- **/restart** (`systemctl restart`) is unnecessary for `access.*` changes, and it resets `total_octets` and the IP tracking.

## Metrics

**Prometheus endpoint.** GET /metrics is served on a separate listener, not the API port.
- It is enabled by `[server] metrics_port = N`, which binds all interfaces dual-stack, or by `metrics_listen = "IP:PORT"`, which takes precedence.
- Access is limited by `metrics_whitelist`, default ["127.0.0.1/32", "::1/128"].
- The listener also serves /beobachten.
- Source: src/metrics.rs; config keys in src/config/types/server.rs.

**Per-user families** (src/metrics/render/users.rs, label `user`):
- `telemt_user_connections_total` (counter)
- `telemt_user_connections_current` (gauge; same process-scoped authority as the API `current_connections`)
- `telemt_user_octets_from_client_total` and `telemt_user_octets_to_client_total` (counters; their sum is the API `total_octets`)
- `telemt_user_msgs_from_client_total` and `telemt_user_msgs_to_client_total`
- `telemt_user_unique_ips_current` (gauge; active IPs)
- `telemt_user_unique_ips_recent_window` (gauge)
- `telemt_user_unique_ips_limit` (effective limit; 0 means unlimited)
- `telemt_user_unique_ips_utilization`

**Related gauges and counters:** `telemt_ip_tracker_users`, `telemt_ip_tracker_entries`, `telemt_ip_tracker_cleanup_queue_len`, `telemt_ip_tracker_cleanup_total`, `telemt_ip_tracker_cap_rejects_total{scope}`, `telemt_ip_reservation_rollback_total`, `telemt_telemetry_user_series_suppressed`, `telemt_telemetry_user_series_users{family,status}`.

**Conditions:**
- User-labelled series are emitted only when `general.telemetry.user_enabled` = true (the default).
- They are capped at 4096 users per family; beyond that, `telemt_telemetry_user_series_suppressed` = 1.

**Resets.** The per-user counters are in-memory and reset on process restart. They also reset on a Maestro runtime reload, because a new Stats object is built per generation, and after 24 h of user inactivity (eviction). `telemt_user_connections_current` does not reset at a generation boundary (API.md, "Additional Runtime Metrics").

Many other families exist: `telemt_me_*`, `telemt_web_*`, `telemt_conntrack_*`, `telemt_rate_limiter_cas_retry_exhausted_total`, and so on.

## Multi-node

I found no cluster or shared-state support in telemt. A search of src/ for redis, etcd, cluster and gossip found only unrelated matches, and Cargo.toml has no such dependencies.

Each telemt process has its own state:
- API
- Stats
- IP tracker
- connection authority
- quota store (its own local `quota_state_path` JSON)
- config file

The only multi-instance mechanism documented is `[[server.listeners]] reuse_allow = true`. It sets SO_REUSEPORT so several telemt instances can bind the same ip:port on one host (CONFIG_PARAMS.en.md, `reuse_allow`).

Consequences for this panel's setup, where secondaries pull the primary's `[access*]` tables over ssh. These points are inferred from the architecture:
- Per-user limits (`max_tcp_conns`, `max_unique_ips`, `data_quota_bytes`) are enforced per instance, so a user can reach N times each limit across N instances.
- GET /v1/users on the primary reports only connections and IPs seen by the primary. Fleet-wide stats require querying each instance's API or /metrics separately and aggregating.
- Secondaries pick up synced `[access]` changes through the file watcher (inotify plus the 3 s content-comparing poll, or SIGHUP) without a restart, including cancelling sessions of deleted or disabled users or users whose secret changed.
- `access.*` tables may be kept in a separate `include = "file.toml"` file. API writes go to whichever file owns those tables, which could simplify the sync.
- The API whitelist defaults to 127.0.0.0/8 with gray_action "drop". A panel calling a remote instance's API needs that instance's whitelist widened (and preferably `auth_header` set), or a tunnel.

## Version notes

I used full git history and `git describe --contains` to find the first tag carrying each feature:
- 3.0.7: config PollWatcher (Docker/NFS-safe hot reload).
- 3.2.0: /v1/users CRUD, expiration_rfc3339, rotate-secret.
- 3.3.0: active_unique_ips_list and recent_unique_ips_list.
- 3.3.8: 24 h idle eviction of user stats.
- 3.3.15: per-access-section atomic persistence (`save_access_sections_to_disk`).
- 3.4.0: gray_action added, with default "drop".
- 3.4.11: reset-quota.
- 3.4.12: user rate limits (rate_limit_up_bps and rate_limit_down_bps).
- 3.4.13: GET /v1/stats/users/quota.
- 3.4.14: /enable and /disable routes.
- 3.5.8: process-wide user admission staging (`stage_user_credential`), and `current_connections` taken from the process-scoped connection authority.

On older builds some UserInfo fields or routes will be missing. Check GET /v1/system/info `.version`.

## Endpoints

| Method | Path | Purpose | Key fields |
|---|---|---|---|
| GET | `/v1/users  (alias GET /v1/stats/users)` | List all users from the on-disk config, sorted by username, with live runtime stats. The config file is re-parsed on every call, so a malformed TOML returns 500. | data = UserInfo[]. Fields: username, enabled, in_runtime, user_ad_tag?, max_tcp_conns?, expiration_rfc3339?, data_quota_bytes?, rate_limit_up_bps?, rate_limit_down_bps?, max_unique_ips?, current_connections (u64), active_unique_ips (usize), active_unique_ips_list (IP strings), recent_unique_ips, recent_unique_ips_list, total_octets (u64), links {classic[], secure[], tls[], tls_domains[{domain, link}]}. There is no secret field. expiration_rfc3339 is rendered with chrono to_rfc3339(), so the expected suffix is '+00:00' rather than 'Z'. max_tcp_conns and max_unique_ips fall back to the *_global_each value when no per-user value is set. The panel's fields (username, current_connections, active_unique_ips, active_unique_ips_list, total_octets) are all confirmed (src/api/model/users.rs, src/api/users/view.rs). |
| GET | `/v1/users/{username}` | Return one UserInfo, or 404 not_found. | Same fields as one element of the list. |
| POST | `/v1/users` | Create a user, persist it to the TOML config, and admit it at runtime immediately. | Body (CreateUserRequest): username (required, [A-Za-z0-9_.-], 1..64 chars); optional secret (32 hex, generated if omitted), user_ad_tag (32 hex), max_tcp_conns, expiration_rfc3339, data_quota_bytes, rate_limit_up_bps, rate_limit_down_bps, max_unique_ips, enabled. Response is 201 when the runtime already sees the user, otherwise 202. data = {user: UserInfo, secret}, so the panel's data.secret is correct. A duplicate username returns 409 user_exists. |
| PATCH | `/v1/users/{username}` | Partially update a user with JSON Merge Patch semantics: an omitted field is unchanged, null removes the entry, a value sets it. The change is persisted to TOML. | Fields: secret (32 hex; null means unchanged), user_ad_tag, max_tcp_conns, expiration_rfc3339 (RFC3339 string or null), data_quota_bytes, rate_limit_up_bps, rate_limit_down_bps, max_unique_ips, enabled. Response is 200, or 202 when in_runtime is false; data = UserInfo. The panel's {expiration_rfc3339: 'YYYY-MM-DDT20:59:00Z' or null} is valid. An unknown user returns 404. |
| DELETE | `/v1/users/{username}` | Delete the user and its access.user_* map entries (but not user_source_deny), close its live sessions, clear its IP-tracker state, and remove its quota checkpoint. | Response is 200, or 202 when in_runtime is still true; data = {username, in_runtime}. Deleting the last user returns 409 last_user_forbidden. The user is looked up in the on-disk config, so a user already removed from the file returns 404 not_found. |
| POST | `/v1/users/{username}/rotate-secret` | Replace the user's secret (body {secret?}; an empty body generates one), persist it, and cancel sessions that used the old secret. | Returns 200 or 202 with data = {user, secret}. Added in 3.2.0. |
| POST | `/v1/users/{username}/enable  and  /disable` | Disable writes access.user_enabled[user]=false and cancels the user's live sessions. Enable removes that override. | Empty body. Returns 200 or 202 with data = UserInfo. Added in 3.4.14. |
| POST | `/v1/users/{username}/reset-quota` | Reset the user's runtime data-quota counter and persist it to general.quota_state_path. The config file is not changed. | Returns data = {username, used_bytes: 0, last_reset_epoch_secs}. Added in 3.4.11. |
| GET | `/v1/stats/users/quota` | Present in code but missing from API.md. Lists quota usage for users that have a non-zero data_quota_bytes. | data = {users: [{username, data_quota_bytes, used_bytes, last_reset_epoch_secs}]}. Source: src/api/handler/read_routes.rs and src/api/users/view.rs build_user_quota_list. Added in 3.4.13. |
| GET | `/v1/stats/users/active-ips` | List users that currently have at least one active source IP. | data = [{username, active_ips[]}]. The user list comes from the runtime config, not the disk config. |
| GET | `/v1/health` | Liveness check. | data = {status:'ok', read_only} |
| GET | `/v1/health/ready` | Readiness check; returns 503 when not ready. | data = {ready, status, reason?, admission_open, healthy_upstreams, total_upstreams} |
| GET | `/v1/system/info` | Build and process information. | data = {version, target_arch, target_os, build_profile, git_commit?, build_time_utc?, rustc_version?, process_started_at_epoch_secs, uptime_seconds, config_path, config_hash, config_reload_count, last_config_reload_epoch_secs?} |
| GET | `/v1/stats/summary` | Core counters. | data = {uptime_seconds, connections_total, connections_bad_total, connections_bad_by_class[], handshake_failures_by_class[], handshake_timeouts_total, configured_users} |
| GET | `/v1/limits/effective` | Effective limits after defaults are applied. | Includes user_ip_policy {global_each, mode, window_secs} and user_tcp_policy {global_each}. |
| GET | `/v1/runtime/connections/summary` | Connection totals and top-N users by connections and by traffic. Returns enabled=false with reason=feature_disabled unless runtime_edge_enabled=true. | data.data = {cache, totals{current_connections, current_connections_me, current_connections_direct, active_users}, top{limit, by_connections[], by_throughput[]: {username, current_connections, total_octets}}, telemetry} |
| GET | `/v1/runtime/events/recent?limit=N` | Ring buffer of API and runtime events, such as api.user.create.ok. Requires runtime_edge_enabled. | data.data = {capacity, dropped_total, events[{seq, ts_epoch_secs, event_type, context}]} |
| GET | `/v1/runtime/gates, /v1/runtime/initialization, /v1/security/posture, /v1/security/whitelist, /v1/stats/zero/all, /v1/stats/upstreams, /v1/stats/minimal/all, /v1/stats/me-writers, /v1/stats/dcs, /v1/runtime/me_pool_state (also me-pool-state), /v1/runtime/me_quality, /v1/runtime/upstream_quality, /v1/runtime/nat_stun, /v1/runtime/me-selftest, /v1/runtime/tls-fingerprints` | Read-only runtime diagnostics: admission gates, Middle-End pool, upstreams, NAT/STUN, TLS fingerprints. The minimal/ME endpoints need minimal_runtime_enabled; tls-fingerprints needs runtime_edge_enabled. | Schemas are documented in docs/Architecture/API/API.md. |
| GET/PATCH | `/v1/config` | GET returns the editable sections (general, timeouts, censorship, upstreams, dc_overrides, web, server.listeners). The access section is never returned. PATCH deep-merges a patch and writes it atomically. An optional query reload=instant\|drain&timeout_secs&failure_policy triggers an in-process runtime reload. | PATCH returns {revision, restart_required, runtime_reload_required, process_restart_required, deferred_process_fields, changed, reload?}. Patching the access key returns 400 access_not_editable. |
| POST | `/v1/system/reload` | Reload the on-disk config into a new runtime generation (Maestro). Body {mode: instant\|drain, timeout_secs, failure_policy: keep_new\|rollback}; an empty body defaults to instant with keep_new. | Returns 202 ReloadAccepted {reload_id, target_generation, config_revision, state, mode, failure_policy}. |
| GET | `/v1/system/reload/{id}` | Status of a reload operation; the last 32 are retained. | state is one of accepted, preparing, activating, draining, succeeded, rolled_back, failed. |
| GET/POST | `/v1/runtime/web/* (status, sessions, sessions/{ref}, sessions/close, operations/{id}, debug/clear, carrier-learning/reset, lifecycle/pause\|drain\|resume) and GET /web-status` | Management of the WEB transport (tg://webproxy). Not relevant to the MTProxy panel. | WEB POSTs require Content-Type: application/json exactly. |
| GET | `/metrics (and /beobachten) on the separate metrics listener` | Prometheus text exposition. Not part of the API listener. | Enabled by server.metrics_port or server.metrics_listen; filtered by server.metrics_whitelist (default 127.0.0.1/32 and ::1/128). |

## Uncertainties at research time

- I did not run telemt; every finding comes from reading the source and docs at 3.5.11 (HEAD 94f4f7d). Behaviour on older telemt builds may differ; see version_notes.
- Exact string format telemt writes into [access.user_expirations] when it re-renders the table: chrono's serde output through toml::to_string, most likely "YYYY-MM-DDTHH:MM:SSZ". Not confirmed by a test. The panel's string comparison of old and new values depends on it.
- GET /v1/users renders expiration_rfc3339 with chrono to_rfc3339(), which I expect to give a '+00:00' suffix rather than 'Z'. Inferred from chrono behaviour, not tested.
- I found no code that closes already-open sessions when a user's expiration time passes; expiration is checked only at connection admission. A sweeper elsewhere may exist that I did not find.
- Whether a hot-reload (watcher) change of user_max_unique_ips refreshes the IP tracker's per-user limits through the same path as the API call. I saw that the API calls set_user_limit directly, but I did not trace the watcher path into ip_tracker.apply_policy_from_source.
- API.md says POST /v1/users/{username} returns 404. The code in user_routes.rs returns 405 method_not_allowed (Allow: GET, PATCH, DELETE).
- API.md says a non-whitelisted IP gets 403 forbidden. That happens only with gray_action="api"; the code default is "drop", which closes the connection with no response.
- Whether total_octets resets on a watcher-only hot reload, as opposed to a Maestro generation reload. My reading is that only Maestro reloads, restarts and 24h idle eviction reset it, but I did not verify every reload path.
- Multi-instance limit multiplication (each instance enforces limits independently) is inferred from the absence of any shared-state code, not from an explicit statement in the docs.

## Sources

- https://github.com/telemt/telemt (cloned at 94f4f7d5401a28afb6e6f4a7d66d6f56259c6c5d, version 3.5.11, 2026-10-01)
- https://github.com/telemt/telemt/blob/94f4f7d5401a28afb6e6f4a7d66d6f56259c6c5d/docs/Architecture/API/API.md
- https://github.com/telemt/telemt/blob/94f4f7d5401a28afb6e6f4a7d66d6f56259c6c5d/docs/Config_params/CONFIG_PARAMS.en.md (sections [server.api], [access], quota_state_path, reuse_allow, include)
- https://github.com/telemt/telemt/blob/94f4f7d5401a28afb6e6f4a7d66d6f56259c6c5d/config.toml
- https://github.com/telemt/telemt/blob/94f4f7d5401a28afb6e6f4a7d66d6f56259c6c5d/docs/Quick_start/QUICK_START_GUIDE.en.md
- src/config/types/api.rs (ApiConfig, ApiGrayAction default Drop)
- src/config/defaults.rs (api listen 0.0.0.0:9091, whitelist 127.0.0.0/8, metrics whitelist, DEFAULT_USER_MAX_UNIQUE_IPS_WINDOW_SECS=30)
- src/config/types/access.rs (AccessConfig)
- src/config/types/policies.rs (UserMaxUniqueIpsMode, TelemetryConfig)
- src/api/handler.rs (gate order), src/api/handler/read_routes.rs, src/api/handler/user_routes.rs, src/api/handler/fixed_routes.rs, src/api/mod.rs
- src/api/model/users.rs (UserInfo, CreateUserRequest, PatchUserRequest, CreateUserResponse, DeleteUserResponse, UserQuotaListData)
- src/api/users/view.rs, create.rs, update.rs, lifecycle.rs
- src/api/config_store/persistence.rs, src/api/config_store/atomic.rs, src/api/config_store.rs
- src/ip_tracker.rs, src/ip_tracker/admission.rs, src/ip_tracker/snapshot.rs
- src/stats/users.rs, src/stats/helpers.rs (USER_STATS_IDLE_TTL_SECS = 24h)
- src/metrics.rs, src/metrics/render/users.rs
- src/config/hot_reload.rs, src/config/hot_reload/watcher.rs, src/config/hot_reload/fields.rs
- src/proxy/authenticated.rs (expiration/quota/conn/IP enforcement), src/proxy/user_admission.rs, src/proxy/relay/io/quota.rs
- src/maestro/runtime_build.rs, src/maestro/reload_supervisor.rs
- Panel: v1-panel/app.py, v1-panel/config.example.toml, v1-panel/README.md

## Independent fact-check

I fact-checked all seven sections against a local clone of telemt at HEAD `94f4f7d` (tag 3.5.11, committed 2026-10-01), which matches what the claims cite. Most of it holds up. There is one outright error, in metrics: `metrics_port` binds only to loopback, not to all interfaces. Five other sections are mostly right but need corrections, and only the endpoints and multi-node sections are confirmed with nothing to change. I made no changes to the panel repo; the clone is in my scratchpad only.

Base URL for the citations below: `https://github.com/telemt/telemt/blob/94f4f7d5401a28afb6e6f4a7d66d6f56259c6c5d/` (written as `B/`).

## api_auth — mostly confirmed, two corrections
**Confirmed:**
- **Defaults** (`B/src/config/types/api.rs`, `B/src/config/defaults.rs`):
  - `enabled` true, `listen` "0.0.0.0:9091", `whitelist` ["127.0.0.0/8"].
  - `gray_action` default `Drop`, allowed values api / 200 / drop.
  - `auth_header` "" (constant-time compare, `B/src/api/mod.rs` `auth_header_matches`).
  - `request_body_limit_bytes` 65536, range 1..1048576 (`B/src/config/load/validate_server.rs`).
  - `read_only` false, plus all the runtime cache keys as listed.
- **Legacy alias:** `[server.admin_api]` works (`B/src/config/types/server.rs:285`).
- **`config.toml`** uses "127.0.0.1:9091".
- **Docs:** `gray_action` is missing from the API.md config table (`B/docs/Architecture/API/API.md` lines 10-23) but is listed in `B/docs/Config_params/CONFIG_PARAMS.en.md` (around line 2224).
- **Gate order** (`B/src/api/handler.rs`) is exactly as stated:
  - enabled (503), then whitelist checked against the direct TCP peer.
  - With "drop" the handler returns an IO error and no HTTP response; only "api" gives 403 `forbidden`; "200" gives an empty 200 text/html.
  - Then auth (401), then dispatch, with `read_only` checked inside each mutating route (`B/src/api/handler/user_routes.rs`, `fixed_routes.rs`).
- **Envelopes, `If-Match`, Content-Type, trailing slash:** confirmed (`B/src/api/http_utils.rs`; API.md lines 40-80 and 235).
- **Panel facts:** the panel sends no Authorization header and calls POST, PATCH and DELETE. `v1-panel/config.example.toml:19` (and README.md line 8) wrongly call the API "read-only".

**Corrections:**
1. **`enabled = false`:** the API listener is never bound at startup (`B/src/maestro/orchestrator.rs` around lines 172-262), so clients get "connection refused", not 503. Port 0 is skipped as claimed. A later change to `listen` or `enabled` is deferred by Maestro, so the 503 `api_disabled` branch is practically unreachable.
2. **"Restart required" is too strong:**
   - The file watcher does not apply `server.api` (`B/src/config/hot_reload/diff.rs` `warn_non_hot_changes`).
   - A Maestro reload (POST /v1/system/reload, or PATCH /v1/config?reload=) does apply `whitelist`, `auth_header`, `gray_action`, `read_only`, the body limit and the cache settings.
   - Only `listen`, `enabled` and `runtime_edge_events_capacity` are deferred (`B/src/maestro/runtime_build.rs` around lines 382-394).
   - The `✘` in CONFIG_PARAMS refers to the file watcher only.
3. **Minor:** on `/v1/users/{name}...` routes, an invalid route username returns 400 before the `read_only` check.

## endpoints — confirmed
- **UserInfo fields** (`B/src/api/model/users.rs`): exact match, no secret field.
- **Fallbacks** to `*_global_each` when a per-user value is missing or 0: confirmed (`B/src/api/users/view.rs`).
- **Expiration format:** `to_rfc3339()` gives "+00:00".
- **`GET /v1/users` and `/v1/stats/users`:** read the disk config on every call, so a load failure is 500 (`B/src/api/handler/read_routes.rs:184`, `B/src/api/config_store.rs:268`).
- **`/v1/stats/users/active-ips`:** uses the runtime config and filters out empty lists.
- **`/v1/stats/users/quota`:** uses the disk config, skips a quota of 0, and is absent from API.md.
- **Create / patch / rotate / enable / disable / delete / reset-quota:** status codes, bodies and error codes match `B/src/api/users/{create,update,lifecycle}.rs` and `user_routes.rs`:
  - 201/202 on create; 200/202 on patch/rotate/enable/disable.
  - Delete returns 202 if the user is still in runtime, else 200.
  - Errors: `user_exists` 409, `last_user_forbidden` 409, 404 when the user is not on disk.
  - POST to `/v1/users/{name}` returns 405 (API.md line 222 wrongly says 404).
  - Delete leaves `user_source_deny` alone (API.md line 1733).
- **Other routes:**
  - **Health / ready / system/info / summary / limits:** fields match (`B/src/api/runtime_zero.rs`).
  - **Runtime edge:** payloads and `feature_disabled` match (`B/src/api/runtime_edge.rs`).
  - **Reload:** the last 32 are kept (`RELOAD_HISTORY_CAPACITY`), and the phases match `B/src/maestro/reload.rs`.
  - **`/v1/config`:** editable sections are general, timeouts, censorship, upstreams, dc_overrides, web, plus `server.listeners` (`B/src/api/config_store.rs:315`).
- **Inference, not tested:** POST /v1/users will usually return 202, not 201. `in_runtime` is computed right after the disk write, before the watcher (50 ms debounce) has applied it.

## user_fields — mostly confirmed, one correction
- **Confirmed:**
  - The map types (`B/src/config/types/access.rs`) and the hot-reload column in CONFIG_PARAMS (`[access]` table around line 3430; only `user_source_deny`, `replay_*` and `ignore_time_skew` are ✘).
  - Enforcement order expiration → quota → TCP (process connection authority) → IP (`B/src/proxy/authenticated.rs` around lines 397-450).
  - Mutable API fields, persist-first, `stage_user_credential` for secret/enabled changes, and immediate `set_user_limit` (`B/src/api/users/update.rs`).
  - Cancellation on delete, secret change or disable (`B/src/proxy/user_admission.rs` `apply_config_locked` and `stage_user_credential`).
  - Hot fields (`B/src/config/hot_reload/fields.rs`).
- **Correction:** a `user_rate_limits` entry with both up_bps = 0 and down_bps = 0 is a config validation error (`B/src/config/load/validate_runtime.rs` around line 193). 0 means unlimited only for one direction. The API PATCH removes such an entry instead of writing it.
- **Expired sessions:** I found no code that closes them. The expiration is checked only at admission (`src/proxy/authenticated.rs` and `src/proxy/client/authenticated.rs` are the only enforcement sites), so this point stands.

## ip_tracking — confirmed, with additions
- **Confirmed:**
  - Active map is IP → count; recent map is IP → `Instant`, refreshed on every admitted connection.
  - The window filter is applied when the API reads (`B/src/ip_tracker/snapshot.rs`); `drain_cleanup_queue` runs before snapshots.
  - Caps are 131072 active and 262144 recent entries (`B/src/ip_tracker.rs:21-22`).
  - Default policy window is 30; a 1 s maintenance task compacts at most every 60 s.
  - The tracker is carried over on Maestro reload (`B/src/maestro/reload_supervisor.rs:186`).
  - Deleting a user clears its IPs.
  - `current_connections` comes from `connection_authority.active()` (`B/src/stats/users.rs:64`).
  - `total_octets` is gated by `telemetry.user_enabled` (`B/src/stats/helpers.rs`).
  - Stats are rebuilt per generation (`B/src/maestro/runtime_build.rs` `prepare_runtime`).
  - The 24 h idle eviction applies (`B/src/stats/helpers.rs:178`).
- **Additions:**
  1. A new user incarnation (rotate-secret, or delete and re-create) wipes that user's active and recent IP maps on its next admission (`B/src/ip_tracker/admission.rs` around lines 118-137).
  2. `window_secs = 0` is rejected by config validation (`validate_runtime.rs:187`); the `max(1)` clamp is internal only.
  3. API.md line 1685 says a generation activation "rebuilds ... IP tracking". The code keeps the tracker, so the doc is wrong.
  4. An additional connection from an already-active IP bypasses the IP-limit check.

## persistence — mostly confirmed, one correction
- **Confirmed:**
  - The mutation lock, full-config validation and per-table re-render via BTreeMap (sorted), with only the touched tables replaced (`B/src/api/config_store/persistence.rs`).
  - Single source-owner resolution, else 409 `config_patch_not_atomic` (`B/src/api/config_store.rs:138`).
  - The atomic write (`B/src/api/config_store/atomic.rs`): flock on `<root config>.lock`, a temp file, `fchown`/chmod to keep uid, gid and mode, `sync_all`, `renameat`, then a directory fsync.
  - Regular file with one link, non-symlink, at most 8 MiB (`MAX_CONFIG_SOURCE_BYTES`); the Docker directory-mount advice is in API.md around line 1746.
  - Hot reload: inotify, 50 ms debounce, a 3 s content-comparing PollWatcher, SIGHUP, and include files are watched (`B/src/config/hot_reload.rs`, `B/src/config/hot_reload/watcher.rs`).
  - The panel analysis is correct: in `v1-panel/app.py`, `delete_user` writes the TOML and then DELETE gets 404, so urllib raises and the panel reports 500. `create_user` POSTs first, then overwrites the file from a snapshot taken before the POST, without the lock.
- **Correction:** quota usage is written to `quota_state_path` only on graceful shutdown (SIGINT, SIGTERM or SIGQUIT; `B/src/maestro/shutdown.rs:154`), on reset-quota, and on user delete. There is no periodic checkpoint, so a crash or SIGKILL loses the usage counted since the last save. `systemctl restart` sends SIGTERM, so usage is preserved then.

## metrics — one error
- **Wrong:** `metrics_port = N` binds only 127.0.0.1:N and [::1]:N (loopback), not all interfaces (`B/src/metrics.rs` `bind()`, around lines 45-95). Only `metrics_listen` (which takes precedence) can bind other addresses, e.g. "0.0.0.0:9090" together with a wider `metrics_whitelist`.
- **Confirmed:**
  - The `metrics_whitelist` default (`B/src/config/defaults.rs:190`) and `/beobachten` (which returns "beobachten disabled" unless `general.beobachten` is on).
  - The per-user and IP-tracker metric families, exactly as listed (`B/src/metrics/render/users.rs`).
  - The 4096-user cap (`USER_LABELED_METRICS_MAX_USERS`).
  - `telemt_user_connections_current` reads the process authority (API.md line 1802).
  - Changes to `metrics_port` or `metrics_listen` are deferred on Maestro reload.

## multi_node — confirmed
- No redis, etcd, gossip or raft dependencies in `B/Cargo.toml`.
- `reuse_allow` is the SO_REUSEPORT option (CONFIG_PARAMS around line 2551); `include` is documented (CONFIG_PARAMS line 54).
- Per-instance limit multiplication remains an inference from the absence of shared state; no doc states it.

## Uncertainties now resolved
- **Expiration format in TOML:** written as the string "YYYY-MM-DDTHH:MM:SSZ". chrono 0.4.45's serde implementation calls `write_rfc3339(..., AutoSi, use_z=true)` (https://raw.githubusercontent.com/chronotope/chrono/v0.4.41/src/datetime/serde.rs). That matches the panel's "...T20:59:00Z" in the file, but GET /v1/users returns "+00:00".
- **Watcher and IP limits:** the watcher path does refresh IP-tracker limits through `apply_policy_from_source` (`B/src/maestro/runtime_tasks.rs` around lines 200-225).
- **`total_octets` on watcher reload:** a watcher-only reload does not reset it, because Stats is created only in `prepare_runtime`.
- **Version notes:** all confirmed with `git log -S` plus `git describe --contains` (gray_action 3.4.0, reset-quota 3.4.11, rate limits 3.4.12, /stats/users/quota 3.4.13, enable/disable 3.4.14, `stage_user_credential` 3.5.8, CRUD/rotate/expiration 3.2.0, IP lists 3.3.0, idle TTL 3.3.8, access-section persistence 3.3.15, PollWatcher 3.0.7).

## Addendum: behaviour measured against a real telemt 3.5.11 build (2026-10)

The tagged release was built (`cargo build --locked --bin telemt`) and about 330 identical raw requests were sent to it and to the test fake (`tests/integration/fake_telemt/`). Where this addendum contradicts a sentence above, **this addendum is the measured truth**. The recorded bytes of the real answers are in `tests/unit/test_telemt_real_documents.py`; the same assertions run against the fake and, with `MTPANEL_TELEMT_BIN` set, the real binary (`pytest -m contract tests/integration/test_telemt_client_contract.py`).

- **Create and delete are always 202.** `POST /v1/users` answers `202` with `in_runtime=false`, and `DELETE` answers `202` with `in_runtime=true`, because the answer is built before the file watcher applies the change. The "201 when the runtime already sees the user" case never occurs for a normal create (the earlier "inference, not tested" note is now measured). PATCH, enable and disable of a user that is already in the runtime stay `200`.
- **Expiry in answers** is `expiration_rfc3339` printed by chrono with automatic sub-second digits (`.500`, `.123456`, `.123456789`), suffix `+00:00`. Year 0000 and a leap second (`:60`) are accepted and printed back; Python's `datetime` cannot represent them, so the client reads them with its own parser. Whitespace around an expiry in a request is a `400`.
- **Rate limits** above `100 000 000 000` bit/s are a `400` and nothing is applied; zero rate limits are a `400` ("invalid patched config: Config error: ...").
- **Strict JSON bodies:** a repeated field, a BOM, UTF-16, invalid UTF-8, `NaN` and `Infinity` are all `400`.
- **`PATCH /v1/config`** refuses `access` and unknown sections with `400` before writing. With the production layout (root `telemt.toml` root-owned and read-only) a write into the root file is `500 internal_error` ("Permission denied (os error 13)").
- **Layout with an included `access.toml`:** with all eight access tables declared everything works and the root file stays byte-identical. A mutation of an undeclared table is `500 internal_error`; one spanning declared and undeclared tables is `409 config_patch_not_atomic`. The order of checks is 409, then 400 (validation of the candidate config), then 500. A comment on the `include` line makes telemt exit at startup (so it is forbidden in rendered configs).
- **Censorship domains** (`GET /v1/config`) come back normalised like `effective.rs`: trimmed, IDNA/punycode, lower case, extras de-duplicated against the primary domain. The panel must compare SNI domains case-insensitively.
- **A PATCH with the same secret in the other case** does not cut the user's sessions (telemt compares the decoded credential). A user deleted before the runtime ever had it is `200` with no lingering copy.
- **`config_reload_count` coalesces:** two near-simultaneous creates counted once. Never compare it with the number of mutations.
- **`gray_action`** (what the API does for requests it does not serve): `drop` is a transport error, `api` is `403 forbidden`, `200` is an empty `200`. `api_disabled` is answered before the auth gate.
- **Startup:** the API accepts TCP connections during startup but does not answer for several seconds (about 12 s on a debug build). A restarting node therefore looks like a client timeout (transport), not "connection refused".
- **A permanent `500 internal_error`** ("failed to write config: Permission denied") means a misconfigured `access.toml` ownership/layout; backoff alone will never raise an alert for it, so the worker must alert after N repeats.
- **`max_tcp_conns` / `max_unique_ips`** in a user's view include the `*_global_each` fallback. A node whose template sets either `*_global_each` to a non-zero value can never converge on "limits cleared" (design 12.1 makes such a global value an import blocker).
- **Not emulated by the fake:** `rotate-secret`, `reset-quota`; `GET /v1/config` returns a subset of the sections.
- **Listeners default (verified in the 3.5.11 source, `src/config/load/effective.rs`):** with no `[[server.listeners]]`
  telemt creates one implicit MTProxy listener on `server.listen_addr_ipv4` (default `0.0.0.0`) and, when
  `server.listen_addr_ipv6` is set, one on that address, both on `server.port`. As soon as ANY `[[server.listeners]]`
  entry exists the implicit ones are NOT created, so a config patch that only adds the mirror listener would drop the
  direct one. `mtpanel shadow script` therefore writes the direct listener(s) explicitly next to the mirror listener.

- **`include` is a textual expansion (verified in the 3.5.11 source, `src/config/load/includes.rs`):** every line whose
  trimmed text starts with `include` followed by `=` is replaced by the included file's text (recursively, depth <= 10,
  path relative to the including file; surrounding quotes trimmed; a trailing comment becomes part of the path, hence the
  startup failure noted above). The result is parsed as ONE TOML document. So root-level keys that sit before the first
  `[table]` of the root file land inside whatever table the included text ends with. `mtpanel cutover` therefore writes the
  legacy file's plain top-level keys (`show_link = []`) ABOVE the include line (root keys may precede any table) and
  verifies the textual expansion; dotted keys and inline tables before the first table are refused.
