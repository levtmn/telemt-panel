"""Orchestration of one import run: dry-run (read-only) and sync (one write transaction).

Dry-run
    Reads the database through :func:`mtpanel.db.engine.read_session` only (a deferred ``BEGIN``
    with ``query_only=ON``): it can neither take the write lock nor write by accident.

Sync
    One :func:`mtpanel.db.engine.write_tx` around everything: read the database state, plan,
    verify the links, apply, and re-plan as a post-check. The write lock is taken first, so the
    plan cannot go stale before it is applied. The sync is *refused* (nothing is written) when the
    plan has blockers or the link check finds a mismatch (design 12.1: "any difference aborts the
    import"), or when no ``config.toml`` was given (the link check is mandatory). A post-check
    failure raises and rolls everything back: either the plan applied would not be a fixed point,
    or the links, recomputed from the rows as they now are in the transaction (the entry points
    the database really holds, not the ones the plan modelled), are no longer identical.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.importer.apply import ApplyResult, ImportApplyError, apply_plan
from mtpanel.importer.legacy import LegacyState
from mtpanel.importer.linksync import (
    LinkSyncApplied,
    LinkSyncPlan,
    apply_link_sync,
    plan_link_sync,
)
from mtpanel.importer.plan import (
    Action,
    ImportOptions,
    ImportPlan,
    fixed_clock,
    load_db_state,
    plan_import,
)
from mtpanel.importer.verify import LinkVerification, verify_links

__all__ = ["Mode", "RunResult", "run_dry_run", "run_sync"]

Mode = Literal["dry-run", "sync"]


@dataclass(frozen=True, slots=True)
class RunResult:
    """Outcome of a run: the plan, the link check, and (sync only) what was written."""

    mode: Mode
    plan: ImportPlan
    verification: LinkVerification
    applied: ApplyResult | None = None
    refused: str | None = None
    #: The entry-point plan of ``--links-file`` (``None`` without one) and what a sync wrote.
    link_sync: LinkSyncPlan | None = None
    link_applied: LinkSyncApplied | None = None

    @property
    def exit_code(self) -> int:
        """``0`` when nothing needs attention, ``1`` on skipped users, blockers or a refusal."""
        if (
            self.refused is not None
            or self.plan.blockers
            or self.plan.skipped
            or self.verification.status == "mismatch"
            or (self.link_sync is not None and bool(self.link_sync.problems))
        ):
            return 1
        return 0


def _refusal(
    plan: ImportPlan, verification: LinkVerification, link_sync: LinkSyncPlan | None
) -> str | None:
    """Why a sync must not be applied, or ``None``."""
    if plan.blockers:
        return "the plan has blocking problems"
    if link_sync is not None and link_sync.problems:
        return "the links file has problems"
    if verification.status == "not_checked":
        return "link verification is mandatory for --sync: pass --config or --links-file"
    if verification.status == "mismatch":
        return "link verification found differences (design 12.1: any difference aborts)"
    return None


async def _plan_and_verify(
    session: AsyncSession, legacy: LegacyState, settings: Settings, options: ImportOptions
) -> tuple[ImportPlan, LinkVerification, LinkSyncPlan | None]:
    state = await load_db_state(session)
    plan = plan_import(legacy, state, settings, options)
    if options.links_file is None:
        return plan, verify_links(plan, legacy.config), None
    sample = next(
        (
            item.target.secret
            for item in plan.users
            if item.action is not Action.SKIP and item.target is not None and item.target.secret
        ),
        None,
    )
    link_sync = await plan_link_sync(
        session,
        options.links_file,
        settings,
        retire_missing=options.retire_missing_links,
        sample_secret=sample,
    )
    return plan, link_sync.verification, link_sync


async def run_dry_run(
    sm: async_sessionmaker[AsyncSession],
    legacy: LegacyState,
    settings: Settings,
    options: ImportOptions | None = None,
) -> RunResult:
    """Plan and verify without writing anything (read-only session)."""
    opts = options if options is not None else ImportOptions()
    async with read_session(sm) as session:
        plan, verification, link_sync = await _plan_and_verify(session, legacy, settings, opts)
    return RunResult("dry-run", plan, verification, link_sync=link_sync)


async def run_sync(
    sm: async_sessionmaker[AsyncSession],
    legacy: LegacyState,
    settings: Settings,
    options: ImportOptions | None = None,
) -> RunResult:
    """Plan, verify and apply in ONE write transaction (all or nothing).

    Raises :class:`~mtpanel.importer.apply.ImportApplyError` (after rolling back) when the plan
    cannot be applied, the database refuses a write (reported by type and SQLite wording, never
    with the statement parameters, which hold the secrets) or the post-check fails; returns a
    refused result (nothing written) when the plan or the link check forbids the sync.
    """
    opts = options if options is not None else ImportOptions()
    async with write_tx(sm) as session:
        plan, verification, link_sync = await _plan_and_verify(session, legacy, settings, opts)
        refusal = _refusal(plan, verification, link_sync)
        if refusal is not None:
            return RunResult("sync", plan, verification, refused=refusal, link_sync=link_sync)
        applied = await apply_plan(session, plan, settings)
        link_applied = (
            await apply_link_sync(session, link_sync, settings, clock=fixed_clock(plan.now))
            if link_sync is not None
            else None
        )
        # Post-check: planning again, at the same instant, must find nothing left to do.
        frozen = replace(opts, clock=fixed_clock(plan.now))
        after, after_verification, after_links = await _plan_and_verify(
            session, legacy, settings, frozen
        )
        if after.pending_changes or (after_links is not None and after_links.pending_changes):
            left = after.pending_changes + (
                after_links.pending_changes if after_links is not None else 0
            )
            raise ImportApplyError(
                f"post-check failed: {left} change(s) would still be made "
                "after applying the plan; nothing was written"
            )
        if after_verification.status == "mismatch":
            raise ImportApplyError(
                "post-check failed: the links of the imported state differ from the legacy "
                f"links for {len({m.username for m in after_verification.mismatches})} user(s) "
                "or the entry points do not match the legacy [[links]] or the links file; "
                "nothing was written"
            )
    return RunResult(
        "sync", plan, verification, applied=applied, link_sync=link_sync, link_applied=link_applied
    )
