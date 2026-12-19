"""Initial schema: design sections 4.1 to 4.5 (phase-2 tables of 4.6 arrive with M8).

Revision ID: 0001
Revises:
Create Date: 2026-10-06

Written out by hand from the ``CREATE TABLE`` statements of the design (generated once from
the models, then reviewed table by table against the SQL), not produced by ``--autogenerate``.
Autogenerate cannot express CHECK constraints or the constant-expression index
``ux_rollout_active``. Every constraint and index name is frozen with ``op.f`` so that the
migration keeps producing the same schema even if the naming convention of the models changes
later. ``tests/unit/test_db_schema.py`` checks that this migration and the models agree, and
``tests/unit/test_db_design_sql.py`` compares the result with the SQL of the design document.

``auto_vacuum=INCREMENTAL`` is not set here: it must be chosen when the file is created, which
``mtpanel.db.engine.init_db`` does before running this migration.

Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ----------------------------------------------------------------------------
    # Design section 4.1 Administration and audit
    # ----------------------------------------------------------------------------
    op.create_table(
        "settings",
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("value_json", sa.Text(), nullable=True),
        sa.Column("value_enc", sa.LargeBinary(), nullable=True),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        sa.Column("updated_by", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_settings")),
    )

    op.create_table(
        "admins",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("username", sa.Text(), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("password_changed_at", sa.Integer(), nullable=False),
        sa.Column("last_login_at", sa.Integer(), nullable=True),
        sa.Column("last_login_ip", sa.Text(), nullable=True),
        sa.Column("locked_until", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_admins")),
        sa.UniqueConstraint("username", name=op.f("uq_admins_username")),
    )

    op.create_table(
        "admin_sessions",
        sa.Column("id_hash", sa.Text(), nullable=False),
        sa.Column("admin_id", sa.Integer(), nullable=False),
        sa.Column("csrf_token", sa.Text(), nullable=False),
        sa.Column("ip", sa.Text(), nullable=False),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("last_seen_at", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
        sa.Column("revoked_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id_hash", name=op.f("pk_admin_sessions")),
        sa.ForeignKeyConstraint(
            ["admin_id"], ["admins.id"], name=op.f("fk_admin_sessions_admin_id_admins")
        ),
    )
    op.create_index(
        op.f("ix_admin_sessions_expires"), "admin_sessions", ["expires_at"], unique=False
    )

    op.create_table(
        "login_attempts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("at", sa.Integer(), nullable=False),
        sa.Column("ip", sa.Text(), nullable=False),
        sa.Column("username", sa.Text(), nullable=True),
        sa.Column("success", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_login_attempts")),
    )
    op.create_index(op.f("ix_login_attempts_ip_at"), "login_attempts", ["ip", "at"], unique=False)

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("at", sa.Integer(), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("ip", sa.Text(), nullable=True),
        sa.Column("request_id", sa.Text(), nullable=True),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("entity_type", sa.Text(), nullable=True),
        sa.Column("entity_id", sa.Integer(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("diff_json", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_log")),
    )
    op.create_index(op.f("ix_audit_at"), "audit_log", ["at"], unique=False)
    op.create_index(
        op.f("ix_audit_entity"), "audit_log", ["entity_type", "entity_id", "at"], unique=False
    )

    # ----------------------------------------------------------------------------
    # Design section 4.2 Users, plans, subscription periods, payments
    # ----------------------------------------------------------------------------
    op.create_table(
        "plans",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("code", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("devices", sa.Integer(), nullable=True),
        sa.Column("period_unit", sa.Text(), nullable=True),
        sa.Column("period_count", sa.Integer(), nullable=True),
        sa.Column("price_minor", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("currency", sa.Text(), server_default=sa.text("'RUB'"), nullable=False),
        sa.Column("is_active", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("bot_visible", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("sort_order", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_plans")),
        sa.CheckConstraint("kind IN ('paid', 'free', 'trial')", name=op.f("ck_plans_kind")),
        sa.CheckConstraint("period_unit IN ('day', 'month')", name=op.f("ck_plans_period_unit")),
        sa.UniqueConstraint("code", name=op.f("uq_plans_code")),
    )

    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("username", sa.Text(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("is_system", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("disabled_reason", sa.Text(), nullable=True),
        sa.Column("category", sa.Text(), nullable=True),
        sa.Column("plan_id", sa.Integer(), nullable=True),
        sa.Column("devices_override", sa.Integer(), nullable=True),
        sa.Column("secret", sa.Text(), nullable=False),
        sa.Column("secret_rotated_at", sa.Integer(), nullable=True),
        sa.Column("expires_at", sa.Integer(), nullable=True),
        sa.Column("expiry_nonstandard", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("expiry_applied_at", sa.Integer(), nullable=True),
        sa.Column("rev", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("email", sa.Text(), nullable=True),
        sa.Column("notify_email", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("notify_telegram", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("legacy_peak_ips", sa.Integer(), nullable=True),
        sa.Column("legacy_peak_at", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        sa.Column("deleted_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.CheckConstraint(
            "status IN ('active', 'disabled', 'deleted')", name=op.f("ck_users_status")
        ),
        sa.CheckConstraint(
            "disabled_reason IN ('admin', 'payment_rejected', 'abuse')",
            name=op.f("ck_users_disabled_reason"),
        ),
        sa.UniqueConstraint("username", name=op.f("uq_users_username")),
        sa.ForeignKeyConstraint(["plan_id"], ["plans.id"], name=op.f("fk_users_plan_id_plans")),
    )
    op.create_index(op.f("ix_users_plan"), "users", ["plan_id"], unique=False)
    op.create_index(
        op.f("ix_users_status_expires"), "users", ["status", "expires_at"], unique=False
    )

    op.create_table(
        "payments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("amount_minor", sa.Integer(), nullable=False),
        sa.Column("currency", sa.Text(), server_default=sa.text("'RUB'"), nullable=False),
        sa.Column("method", sa.Text(), nullable=False),
        sa.Column("paid_on", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("plan_id", sa.Integer(), nullable=True),
        sa.Column("verified_at", sa.Integer(), nullable=True),
        sa.Column("verified_by", sa.Text(), nullable=True),
        sa.Column("rejected_at", sa.Integer(), nullable=True),
        sa.Column("rejected_by", sa.Text(), nullable=True),
        sa.Column("reject_reason", sa.Text(), nullable=True),
        sa.Column("payer_note", sa.Text(), nullable=True),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_payments")),
        sa.CheckConstraint(
            "method IN ('cash', 'transfer', 'sbp', 'card', 'other')",
            name=op.f("ck_payments_method"),
        ),
        sa.CheckConstraint("source IN ('admin', 'bot', 'import')", name=op.f("ck_payments_source")),
        sa.CheckConstraint(
            "status IN ('verified', 'unverified', 'rejected', 'void')",
            name=op.f("ck_payments_status"),
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_payments_user_id_users")),
        sa.ForeignKeyConstraint(["plan_id"], ["plans.id"], name=op.f("fk_payments_plan_id_plans")),
    )
    op.create_index(op.f("ix_payments_status"), "payments", ["status", "paid_on"], unique=False)
    op.create_index(op.f("ix_payments_user"), "payments", ["user_id", "created_at"], unique=False)

    op.create_table(
        "subscription_periods",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("prev_plan_id", sa.Integer(), nullable=True),
        sa.Column("new_plan_id", sa.Integer(), nullable=True),
        sa.Column("prev_expires_at", sa.Integer(), nullable=True),
        sa.Column("new_expires_at", sa.Integer(), nullable=True),
        sa.Column("base_date", sa.Text(), nullable=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("payment_id", sa.Integer(), nullable=True),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.Column("rolled_back_at", sa.Integer(), nullable=True),
        sa.Column("rolled_back_by", sa.Text(), nullable=True),
        sa.Column("rollback_reason", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_subscription_periods")),
        sa.CheckConstraint(
            "source IN ('admin', 'admin_edit', 'bot', 'trial', 'import', 'rollback', 'restore', 'node_accept')",
            name=op.f("ck_subscription_periods_source"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_subscription_periods_user_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["payment_id"],
            ["payments.id"],
            name=op.f("fk_subscription_periods_payment_id_payments"),
        ),
    )
    op.create_index(
        op.f("ix_subperiods_payment"), "subscription_periods", ["payment_id"], unique=False
    )
    op.create_index(
        op.f("ix_subperiods_user"), "subscription_periods", ["user_id", "created_at"], unique=False
    )

    # ----------------------------------------------------------------------------
    # Design section 4.3 Nodes, entry points, sync, deployment
    # ----------------------------------------------------------------------------
    op.create_table(
        "ssh_keys",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("private_key_enc", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("retired_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ssh_keys")),
        sa.UniqueConstraint("name", name=op.f("uq_ssh_keys_name")),
    )

    op.create_table(
        "nodes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("mode", sa.Text(), server_default=sa.text("'observe'"), nullable=False),
        sa.Column("layout", sa.Text(), server_default=sa.text("'managed'"), nullable=False),
        sa.Column("public_ipv4", sa.Text(), nullable=False),
        sa.Column("public_ipv6", sa.Text(), nullable=True),
        sa.Column("awg_ip", sa.Text(), nullable=False),
        sa.Column("api_port", sa.Integer(), server_default=sa.text("9091"), nullable=False),
        sa.Column("api_auth_enc", sa.LargeBinary(), nullable=True),
        sa.Column("api_auth_prev_enc", sa.LargeBinary(), nullable=True),
        sa.Column("ssh_port", sa.Integer(), server_default=sa.text("22"), nullable=False),
        sa.Column("ssh_user", sa.Text(), server_default=sa.text("'mtpanel'"), nullable=False),
        sa.Column("ssh_key_id", sa.Integer(), nullable=True),
        sa.Column("ssh_host_key", sa.Text(), nullable=True),
        sa.Column("listen_port", sa.Integer(), server_default=sa.text("443"), nullable=False),
        sa.Column(
            "mirror_listen_port", sa.Integer(), server_default=sa.text("8443"), nullable=False
        ),
        sa.Column("tls_domain", sa.Text(), nullable=False),
        sa.Column("client_mss", sa.Text(), nullable=True),
        sa.Column("use_middle_proxy", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("max_connections", sa.Integer(), server_default=sa.text("50000"), nullable=False),
        sa.Column("facts_json", sa.Text(), nullable=True),
        sa.Column("helper_version", sa.Text(), nullable=True),
        sa.Column("telemt_version", sa.Text(), nullable=True),
        sa.Column("rendered_config_sha", sa.Text(), nullable=True),
        sa.Column("rendered_at", sa.Integer(), nullable=True),
        sa.Column("process_started_at", sa.Integer(), nullable=True),
        sa.Column("api_revision", sa.Text(), nullable=True),
        sa.Column("last_own_revision", sa.Text(), nullable=True),
        sa.Column("traffic_proc_started_at", sa.Integer(), nullable=True),
        sa.Column("clock_skew_s", sa.REAL(), nullable=True),
        sa.Column("last_fast_poll_ok_at", sa.Integer(), nullable=True),
        sa.Column("last_full_poll_ok_at", sa.Integer(), nullable=True),
        sa.Column("fast_fail_streak", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("last_poll_error", sa.Text(), nullable=True),
        sa.Column("maintenance_until", sa.Integer(), nullable=True),
        sa.Column("sync_paused", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("sync_paused_reason", sa.Text(), nullable=True),
        sa.Column("paused_at", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_nodes")),
        sa.CheckConstraint(
            "status IN ('new', 'provisioning', 'active', 'paused', 'error', 'removed')",
            name=op.f("ck_nodes_status"),
        ),
        sa.CheckConstraint("mode IN ('observe', 'managed')", name=op.f("ck_nodes_mode")),
        sa.CheckConstraint("layout IN ('legacy', 'managed')", name=op.f("ck_nodes_layout")),
        sa.UniqueConstraint("name", name=op.f("uq_nodes_name")),
        sa.UniqueConstraint("awg_ip", name=op.f("uq_nodes_awg_ip")),
        sa.ForeignKeyConstraint(
            ["ssh_key_id"], ["ssh_keys.id"], name=op.f("fk_nodes_ssh_key_id_ssh_keys")
        ),
    )

    op.create_table(
        "entry_points",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("port", sa.Integer(), server_default=sa.text("443"), nullable=False),
        sa.Column("tls_domain", sa.Text(), nullable=False),
        sa.Column("mirror_source_ip", sa.Text(), nullable=True),
        sa.Column("sort_order", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("in_links", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("probe_enabled", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        sa.Column("retired_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_entry_points")),
        sa.CheckConstraint("kind IN ('direct', 'mirror')", name=op.f("ck_entry_points_kind")),
        sa.ForeignKeyConstraint(
            ["node_id"], ["nodes.id"], name=op.f("fk_entry_points_node_id_nodes")
        ),
    )
    op.create_index(
        op.f("ux_entry_host_port"),
        "entry_points",
        ["host", "port"],
        unique=True,
        sqlite_where=sa.text("retired_at IS NULL"),
    )

    op.create_table(
        "node_user_state",
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("applied_rev", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("applied_hash", sa.Text(), nullable=True),
        sa.Column("obs_present", sa.Integer(), nullable=True),
        sa.Column("obs_enabled", sa.Integer(), nullable=True),
        sa.Column("obs_expires_at", sa.Integer(), nullable=True),
        sa.Column("obs_secret_fp", sa.Text(), nullable=True),
        sa.Column("obs_limits_hash", sa.Text(), nullable=True),
        sa.Column("obs_in_runtime", sa.Integer(), nullable=True),
        sa.Column("obs_at", sa.Integer(), nullable=True),
        sa.Column("not_in_runtime_since", sa.Integer(), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("next_attempt_at", sa.Integer(), nullable=True),
        sa.Column("last_attempt_at", sa.Integer(), nullable=True),
        sa.Column("last_applied_at", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_error_class", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("node_id", "user_id", name=op.f("pk_node_user_state")),
        sa.ForeignKeyConstraint(
            ["node_id"], ["nodes.id"], name=op.f("fk_node_user_state_node_id_nodes")
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_node_user_state_user_id_users")
        ),
        sqlite_with_rowid=False,
    )
    op.create_index(
        op.f("ix_nus_retry"), "node_user_state", ["node_id", "next_attempt_at"], unique=False
    )
    op.create_index(op.f("ix_nus_user"), "node_user_state", ["user_id"], unique=False)

    op.create_table(
        "telemt_releases",
        sa.Column("version", sa.Text(), nullable=False),
        sa.Column("asset", sa.Text(), nullable=False),
        sa.Column("tar_sha256", sa.Text(), nullable=False),
        sa.Column("bin_sha256", sa.Text(), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("local_path", sa.Text(), nullable=False),
        sa.Column("in_repo_lock", sa.Integer(), nullable=False),
        sa.Column("downloaded_at", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("version", "asset", name=op.f("pk_telemt_releases")),
        sqlite_with_rowid=False,
    )

    op.create_table(
        "rollouts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("from_version", sa.Text(), nullable=False),
        sa.Column("to_version", sa.Text(), nullable=False),
        sa.Column("state", sa.Text(), nullable=False),
        sa.Column("node_ids_json", sa.Text(), nullable=False),
        sa.Column("current_idx", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("halted_reason", sa.Text(), nullable=True),
        sa.Column("not_before", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.Column("finished_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rollouts")),
        sa.CheckConstraint(
            "state IN ('running', 'halted', 'succeeded', 'cancelled', 'rolled_back')",
            name=op.f("ck_rollouts_state"),
        ),
    )
    op.create_index(
        op.f("ux_rollout_active"),
        "rollouts",
        [sa.text("(1)")],
        unique=True,
        sqlite_where=sa.text("state IN ('running', 'halted')"),
    )

    op.create_table(
        "jobs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("dedup_key", sa.Text(), nullable=True),
        sa.Column("node_id", sa.Integer(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("step", sa.Text(), nullable=True),
        sa.Column("run_after", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_attempts", sa.Integer(), server_default=sa.text("3"), nullable=False),
        sa.Column("locked_by", sa.Text(), nullable=True),
        sa.Column("locked_until", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("log", sa.Text(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.Column("started_at", sa.Integer(), nullable=True),
        sa.Column("finished_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_jobs")),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
            name=op.f("ck_jobs_status"),
        ),
    )
    op.create_index(op.f("ix_jobs_node"), "jobs", ["node_id", "created_at"], unique=False)
    op.create_index(op.f("ix_jobs_ready"), "jobs", ["status", "run_after"], unique=False)
    op.create_index(
        op.f("ux_jobs_dedup_active"),
        "jobs",
        ["dedup_key"],
        unique=True,
        sqlite_where=sa.text("status IN ('queued', 'running')"),
    )

    # ----------------------------------------------------------------------------
    # Design section 4.4 Statistics and devices
    # ----------------------------------------------------------------------------
    op.create_table(
        "ip_presence",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("ip", sa.Text(), nullable=False),
        sa.Column("ip_key", sa.Text(), nullable=False),
        sa.Column("first_seen", sa.Integer(), nullable=False),
        sa.Column("last_seen", sa.Integer(), nullable=False),
        sa.Column("ticks", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ip_presence")),
    )
    op.create_index(op.f("ix_ipp_ipkey_last"), "ip_presence", ["ip_key", "last_seen"], unique=False)
    op.create_index(op.f("ix_ipp_last"), "ip_presence", ["last_seen"], unique=False)
    op.create_index(op.f("ix_ipp_user_last"), "ip_presence", ["user_id", "last_seen"], unique=False)

    op.create_table(
        "device_runs",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("start_ts", sa.Integer(), nullable=False),
        sa.Column("end_ts", sa.Integer(), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("partial", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.PrimaryKeyConstraint("user_id", "start_ts", name=op.f("pk_device_runs")),
        sqlite_with_rowid=False,
    )

    op.create_table(
        "user_live",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("ts", sa.Integer(), nullable=False),
        sa.Column("ip_count", sa.Integer(), nullable=False),
        sa.Column("sustained", sa.Integer(), nullable=True),
        sa.Column("ips_json", sa.Text(), nullable=False),
        sa.Column("per_node_json", sa.Text(), nullable=False),
        sa.Column("connections", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_user_live")),
    )

    op.create_table(
        "traffic_cursor",
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("last_octets", sa.Integer(), nullable=False),
        sa.Column("process_started_at", sa.Integer(), nullable=False),
        sa.Column("ts", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("node_id", "user_id", name=op.f("pk_traffic_cursor")),
        sqlite_with_rowid=False,
    )

    op.create_table(
        "user_node_daily",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("day", sa.Text(), nullable=False),
        sa.Column("bytes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("active_minutes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_ips", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_connections", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.PrimaryKeyConstraint("user_id", "node_id", "day", name=op.f("pk_user_node_daily")),
        sqlite_with_rowid=False,
    )
    op.create_index(op.f("ix_und_node_day"), "user_node_daily", ["node_id", "day"], unique=False)

    op.create_table(
        "user_daily",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("day", sa.Text(), nullable=False),
        sa.Column("bytes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("active_minutes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_instant", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_sustained", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("sustained_at", sa.Integer(), nullable=True),
        sa.Column("sustained_ips_json", sa.Text(), nullable=True),
        sa.Column("allowed_devices", sa.Integer(), nullable=True),
        sa.Column("minutes_over", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("distinct_ips", sa.Integer(), nullable=True),
        sa.Column("partial_minutes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.PrimaryKeyConstraint("user_id", "day", name=op.f("pk_user_daily")),
        sqlite_with_rowid=False,
    )
    op.create_index(op.f("ix_ud_day"), "user_daily", ["day"], unique=False)

    op.create_table(
        "node_daily",
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("day", sa.Text(), nullable=False),
        sa.Column("bytes", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_users_online", sa.Integer(), nullable=True),
        sa.Column("max_ips_online", sa.Integer(), nullable=True),
        sa.Column("max_connections", sa.Integer(), nullable=True),
        sa.Column("polls_ok", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("polls_failed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("restarts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.PrimaryKeyConstraint("node_id", "day", name=op.f("pk_node_daily")),
        sqlite_with_rowid=False,
    )

    op.create_table(
        "device_overages",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.Integer(), nullable=False),
        sa.Column("ended_at", sa.Integer(), nullable=True),
        sa.Column("allowed", sa.Integer(), nullable=False),
        sa.Column("max_sustained", sa.Integer(), nullable=False),
        sa.Column("alerted_max", sa.Integer(), nullable=True),
        sa.Column("below_since", sa.Integer(), nullable=True),
        sa.Column("acknowledged_at", sa.Integer(), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_device_overages")),
    )
    op.create_index(
        op.f("ux_overage_open"),
        "device_overages",
        ["user_id"],
        unique=True,
        sqlite_where=sa.text("ended_at IS NULL"),
    )

    # ----------------------------------------------------------------------------
    # Design section 4.5 Alerts, notifications, probe, backups
    # ----------------------------------------------------------------------------
    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("rule", sa.Text(), nullable=False),
        sa.Column("subject_key", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=False),
        sa.Column("state", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=True),
        sa.Column("first_at", sa.Integer(), nullable=False),
        sa.Column("last_at", sa.Integer(), nullable=False),
        sa.Column("fired_at", sa.Integer(), nullable=True),
        sa.Column("resolved_at", sa.Integer(), nullable=True),
        sa.Column("ok_streak", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("transitions", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("last_notified_at", sa.Integer(), nullable=True),
        sa.Column("notify_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("acked_at", sa.Integer(), nullable=True),
        sa.Column("muted_until", sa.Integer(), nullable=True),
        sa.Column("tg_message_id", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
        sa.CheckConstraint(
            "severity IN ('info', 'warning', 'critical')", name=op.f("ck_alerts_severity")
        ),
        sa.CheckConstraint(
            "state IN ('pending', 'firing', 'resolved')", name=op.f("ck_alerts_state")
        ),
    )
    op.create_index(
        op.f("ix_alerts_subject"), "alerts", ["rule", "subject_key", "resolved_at"], unique=False
    )
    op.create_index(
        op.f("ux_alert_open"),
        "alerts",
        ["rule", "subject_key"],
        unique=True,
        sqlite_where=sa.text("state IN ('pending', 'firing')"),
    )

    op.create_table(
        "notification_templates",
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("channel", sa.Text(), nullable=False),
        sa.Column("subject", sa.Text(), nullable=True),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("is_default", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("updated_at", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("key", "channel", name=op.f("pk_notification_templates")),
        sa.CheckConstraint(
            "channel IN ('email', 'telegram')", name=op.f("ck_notification_templates_channel")
        ),
        sqlite_with_rowid=False,
    )

    op.create_table(
        "reminder_rules",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("offset_days", sa.Integer(), nullable=False),
        sa.Column("send_at_local", sa.Text(), server_default=sa.text("'12:00'"), nullable=False),
        sa.Column("audience", sa.Text(), nullable=False),
        sa.Column("template_key", sa.Text(), nullable=False),
        sa.Column(
            "plan_kinds", sa.Text(), server_default=sa.text("'paid,trial,free'"), nullable=False
        ),
        sa.Column("enabled", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reminder_rules")),
        sa.CheckConstraint(
            "audience IN ('user', 'admin')", name=op.f("ck_reminder_rules_audience")
        ),
    )

    op.create_table(
        "notifications",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("channel", sa.Text(), nullable=False),
        sa.Column("recipient", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("template_key", sa.Text(), nullable=False),
        sa.Column("context_json", sa.Text(), nullable=False),
        sa.Column("include_links", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("ref_expires_at", sa.Integer(), nullable=True),
        sa.Column("subject", sa.Text(), nullable=True),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("dedup_key", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("priority", sa.Integer(), server_default=sa.text("5"), nullable=False),
        sa.Column("not_before", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("next_attempt_at", sa.Integer(), nullable=True),
        sa.Column("claimed_at", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("sent_at", sa.Integer(), nullable=True),
        sa.Column("provider_msg_id", sa.Text(), nullable=True),
        sa.Column("reply_to_msg_id", sa.Text(), nullable=True),
        sa.Column("fallback_for", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notifications")),
        sa.CheckConstraint(
            "channel IN ('tg_admin', 'email_admin', 'email_user', 'tg_user')",
            name=op.f("ck_notifications_channel"),
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'sending', 'sent', 'failed', 'cancelled', 'suppressed', 'unknown')",
            name=op.f("ck_notifications_status"),
        ),
        sa.UniqueConstraint("dedup_key", name=op.f("uq_notifications_dedup_key")),
        sa.ForeignKeyConstraint(
            ["fallback_for"],
            ["notifications.id"],
            name=op.f("fk_notifications_fallback_for_notifications"),
        ),
    )
    op.create_index(
        op.f("ix_notif_due"), "notifications", ["status", "not_before", "priority"], unique=False
    )
    op.create_index(op.f("ix_notif_user"), "notifications", ["user_id", "created_at"], unique=False)

    op.create_table(
        "probe_agents",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("awg_ip", sa.Text(), nullable=False),
        sa.Column("agent_version", sa.Text(), nullable=True),
        sa.Column("last_seen_at", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("disabled_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_probe_agents")),
        sa.UniqueConstraint("name", name=op.f("uq_probe_agents_name")),
    )

    op.create_table(
        "probe_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("agent_id", sa.Integer(), nullable=False),
        sa.Column("run_uuid", sa.Text(), nullable=False),
        sa.Column("targets_version", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.Integer(), nullable=False),
        sa.Column("finished_at", sa.Integer(), nullable=False),
        sa.Column("received_at", sa.Integer(), nullable=False),
        sa.Column("control_ok", sa.Integer(), nullable=False),
        sa.Column("route_ok", sa.Integer(), nullable=False),
        sa.Column("n_targets", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_probe_runs")),
        sa.UniqueConstraint("run_uuid", name=op.f("uq_probe_runs_run_uuid")),
    )

    op.create_table(
        "probe_results",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.Integer(), nullable=False),
        sa.Column("entry_point_id", sa.Integer(), nullable=False),
        sa.Column("at", sa.Integer(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("level_reached", sa.Integer(), nullable=False),
        sa.Column("tcp_ms", sa.Integer(), nullable=True),
        sa.Column("tls_ms", sa.Integer(), nullable=True),
        sa.Column("mtproto_ms", sa.Integer(), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_probe_results")),
    )
    op.create_index(
        op.f("ix_probe_entry_at"), "probe_results", ["entry_point_id", "at"], unique=False
    )

    op.create_table(
        "backups",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("started_at", sa.Integer(), nullable=False),
        sa.Column("finished_at", sa.Integer(), nullable=True),
        sa.Column("local_path", sa.Text(), nullable=True),
        sa.Column("size_bytes", sa.Integer(), nullable=True),
        sa.Column("sha256", sa.Text(), nullable=True),
        sa.Column("integrity_ok", sa.Integer(), nullable=True),
        sa.Column("row_counts_json", sa.Text(), nullable=True),
        sa.Column("uploaded_at", sa.Integer(), nullable=True),
        sa.Column("gcs_uri", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_backups")),
        sa.CheckConstraint(
            "kind IN ('hourly', 'daily', 'pre_upgrade', 'hostconf')", name=op.f("ck_backups_kind")
        ),
        sa.CheckConstraint("status IN ('running', 'ok', 'failed')", name=op.f("ck_backups_status")),
    )


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
