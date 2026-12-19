"""The legacy importer: v1 files (telemt.toml, users_meta.json, notification_log.jsonl,
config.toml) -> the v2 database (design section 12.1).

Pipeline: :mod:`~mtpanel.importer.legacy` parses the files into a :class:`LegacyState`;
:mod:`~mtpanel.importer.plan` turns it plus a database snapshot into an :class:`ImportPlan`
(create/update/unchanged/skip per user, with reasons); :mod:`~mtpanel.importer.verify` checks that
the new panel builds byte-identical links; :mod:`~mtpanel.importer.apply` writes the plan inside
the caller's transaction; :mod:`~mtpanel.importer.runner` runs a dry-run (read-only) or a sync
(one write transaction); :mod:`~mtpanel.importer.report` renders the result. The command line is
``mtpanel import legacy`` (:mod:`mtpanel.cli_cmds.importer`).
"""

from __future__ import annotations

from mtpanel.importer.apply import ApplyResult, ImportApplyError, apply_plan
from mtpanel.importer.legacy import (
    LegacyConfig,
    LegacyParseError,
    LegacyState,
    load_legacy,
    parse_legacy_config,
    parse_notification_log,
    parse_telemt_toml,
    parse_users_meta,
)
from mtpanel.importer.plan import (
    Action,
    DbState,
    ImportOptions,
    ImportPlan,
    load_db_state,
    plan_import,
)
from mtpanel.importer.report import render_json, render_text, report_dict
from mtpanel.importer.runner import RunResult, run_dry_run, run_sync
from mtpanel.importer.verify import LinkVerification, verify_links

__all__ = [
    "Action",
    "ApplyResult",
    "DbState",
    "ImportApplyError",
    "ImportOptions",
    "ImportPlan",
    "LegacyConfig",
    "LegacyParseError",
    "LegacyState",
    "LinkVerification",
    "RunResult",
    "apply_plan",
    "load_db_state",
    "load_legacy",
    "parse_legacy_config",
    "parse_notification_log",
    "parse_telemt_toml",
    "parse_users_meta",
    "plan_import",
    "render_json",
    "render_text",
    "report_dict",
    "run_dry_run",
    "run_sync",
    "verify_links",
]
