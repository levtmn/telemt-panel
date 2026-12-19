"""Reports of an import run: a human-readable English text and a JSON form.

Rules (they are tested):

* **No secret ever appears.** A user's secret shows up only as ``secret_fp``
  (:func:`mtpanel.crypto.secret_fingerprint`) in the JSON form; nothing in this module reads
  ``UserTarget.secret``. Link mismatches are ``username`` + link index.
* **Printable ASCII only.** Names and paths come from files an attacker or a typo may have
  shaped; anything but printable ASCII is escaped (``ascii()``), so control characters and
  terminal escape sequences cannot reach the admin's terminal and no Russian text appears (the
  review tag is mentioned, never printed).
* Indexes of links: the text report numbers links from 1 (``link #1``, as in ``config.toml``);
  the JSON form uses 0-based indexes (``link_index``, ``unregistered``, ``entry_points[].index``).
* Long lists are capped in the text form (:data:`LIST_LIMIT` entries, then "... and N more");
  the JSON form carries them in full.
"""

from __future__ import annotations

import json
from typing import Any, Final

from mtpanel.importer.legacy import safe_name
from mtpanel.importer.plan import Action, ImportPlan, UserItem
from mtpanel.importer.runner import RunResult
from mtpanel.importer.verify import LinkVerification
from mtpanel.timeutil import msk_dt, to_telemt_rfc3339

__all__ = ["LIST_LIMIT", "render_json", "render_text", "report_dict"]

#: Entries printed per list in the text report.
LIST_LIMIT: Final = 50


def _text(value: str) -> str:
    """``value`` if it is printable ASCII, else its escaped form."""
    return value if all(" " <= char <= "~" for char in value) else ascii(value)


def _moment(ts: int | None) -> str:
    if ts is None:
        return "none"
    try:
        return f"{msk_dt(ts):%Y-%m-%d %H:%M:%S} MSK ({to_telemt_rfc3339(ts)})"
    except ValueError:
        return f"epoch {ts}"


def _capped(lines: list[str], indent: str = "    ") -> list[str]:
    out = [f"{indent}{line}" for line in lines[:LIST_LIMIT]]
    if len(lines) > LIST_LIMIT:
        out.append(f"{indent}... and {len(lines) - LIST_LIMIT} more")
    return out


def _names(names: list[str]) -> str:
    shown = [safe_name(name) for name in names[:LIST_LIMIT]]
    more = f" ... and {len(names) - LIST_LIMIT} more" if len(names) > LIST_LIMIT else ""
    return ", ".join(shown) + more


# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------


def _nothing_written(result: RunResult) -> bool:
    """A sync that found the database already matching the legacy files (it wrote nothing)."""
    return result.applied is not None and not result.applied.changed


def _header(result: RunResult) -> list[str]:
    if result.mode == "dry-run":
        title = "DRY RUN: nothing was written to the database"
    elif result.refused is not None:
        title = f"SYNC REFUSED: nothing was written ({result.refused})"
    elif _nothing_written(result):
        title = "SYNC: nothing to write, the database already matches the legacy files"
    else:
        title = "SYNC: applied in one transaction"
    return [f"mtpanel legacy import - {title}", ""]


def _sources(result: RunResult) -> list[str]:
    lines = ["Sources"]
    for file in result.plan.notes.files:
        where = f"  {_text(file.path)}" if file.path else ""
        state: str = file.state
        if state == "missing" and file.role != "config.toml":
            state = "missing (treated as empty)"
        lines.append(f"  {file.role:<24}{state}{where}")
    return [*lines, ""]


def _users_section(result: RunResult) -> list[str]:
    plan = result.plan
    counts = plan.counts()
    total = len(plan.users)
    verb = "applied" if result.applied is not None else "planned"
    lines = [f"Users ({total} in telemt.toml, {verb})"]
    lines += [f"  {name:<10}{counts[name]}" for name in ("create", "update", "unchanged", "skip")]
    if result.applied is not None:
        a = result.applied
        lines.append(
            f"  written: created {a.created}, updated {a.updated}, deleted {a.deleted}, "
            f"node registered {'yes' if a.node_created else 'no'}, "
            f"entry points created {a.entry_points_created}"
        )
        if not a.changed:
            lines.append("  nothing was written: the database already matches the legacy files")
    elif result.mode == "dry-run" and plan.pending_changes == 0:
        lines.append("  nothing to change: the database already matches the legacy files")
    deletions = plan.deletions
    kept = [m for m in plan.missing if m.action == "keep"]
    if deletions:
        lines.append(f"  no longer in the legacy files, marked deleted: {len(deletions)}")
        lines += _capped([safe_name(m.username) for m in deletions])
    if kept:
        by_reason: dict[str, int] = {}
        for item in kept:
            by_reason[item.reason] = by_reason.get(item.reason, 0) + 1
        for reason, count in sorted(by_reason.items()):
            lines.append(f"  panel users not in the legacy files, kept ({reason}): {count}")
    return [*lines, ""]


def _expiry_section(plan: ImportPlan) -> list[str]:
    kept = [i for i in plan.users if i.action is not Action.SKIP and i.target is not None]
    nonstandard = [i for i in kept if i.target and i.target.expiry_nonstandard]
    no_expiry = [i for i in kept if i.no_expiry]
    expired = [i for i in kept if i.expired]
    lines = ["Expiry"]
    lines.append(
        f"  non-standard expiry (not 23:59 Moscow), imported unchanged and flagged: "
        f"{len(nonstandard)}"
    )
    lines += _capped(
        [
            f"{safe_name(i.username)}: {_moment(i.target.expires_at)}"
            for i in nonstandard
            if i.target
        ]
    )
    lines.append(f"  without expiry (system plan 'import', tagged for review): {len(no_expiry)}")
    lines += _capped([safe_name(i.username) for i in no_expiry])
    lines.append(f"  already expired (cut marked as applied): {len(expired)}")
    lines += _capped(
        [f"{safe_name(i.username)}: {_moment(i.target.expires_at)}" for i in expired if i.target]
    )
    return [*lines, ""]


def _skipped_section(plan: ImportPlan) -> list[str]:
    skipped = plan.skipped
    lines = [f"Skipped users: {len(skipped)}"]
    for item in skipped[:LIST_LIMIT]:
        lines.append(f"  {safe_name(item.username)}: " + "; ".join(_text(r) for r in item.reasons))
    if len(skipped) > LIST_LIMIT:
        lines.append(f"  ... and {len(skipped) - LIST_LIMIT} more")
    return [*lines, ""]


def _warnings_section(plan: ImportPlan) -> list[str]:
    per_user: list[tuple[UserItem, str]] = [(i, w) for i in plan.users for w in i.warnings]
    if not plan.warnings and not per_user:
        return []
    lines = ["Warnings"]
    lines += [f"  {_text(w)}" for w in plan.warnings]
    lines += _capped([f"{safe_name(i.username)}: {_text(w)}" for i, w in per_user], "  ")
    return [*lines, ""]


def _limits_section(plan: ImportPlan) -> list[str]:
    notes = plan.notes
    if not notes.limit_counts and not notes.users_with_limits:
        return []
    lines = ["Limits found in telemt.toml (reported; the panel never limits connections)"]
    for table, count in sorted(notes.limit_counts.items()):
        lines.append(f"  {table}: {count} user(s)")
    lines.append(
        f"  {notes.users_with_limits} user(s) have a per-user limit; the reconciler will clear it"
    )
    return [*lines, ""]


def _extras_section(plan: ImportPlan) -> list[str]:
    notes = plan.notes
    lines = ["Unknown and extra"]
    found = False

    def add(text: str) -> None:
        nonlocal found
        found = True
        lines.append(f"  {text}")

    if notes.telemt_only:
        add(
            f"in telemt.toml but not in users_meta.json ({len(notes.telemt_only)}; "
            f"defaults used): {_names(list(notes.telemt_only))}"
        )
    if notes.meta_only:
        add(
            f"in users_meta.json but not in telemt.toml ({len(notes.meta_only)}; ignored): "
            f"{_names(list(notes.meta_only))}"
        )
    if notes.other_access_keys:
        add(
            "[access] keys not imported: "
            + ", ".join(safe_name(k) for k in notes.other_access_keys)
        )
    if notes.other_sections:
        add(
            "telemt.toml tables other than [access] (stay on the node): "
            + ", ".join(safe_name(k) for k in notes.other_sections)
        )
    for table, names in sorted(notes.orphans.items()):
        add(
            f"{table} entries for users not in [access.users] ({len(names)}): {_names(list(names))}"
        )
    if notes.meta_unknown_keys:
        add(
            "users_meta.json user keys not imported: "
            + ", ".join(map(safe_name, notes.meta_unknown_keys))
        )
    if notes.meta_unknown_top_level:
        add(
            "users_meta.json top-level keys not imported: "
            + ", ".join(map(safe_name, notes.meta_unknown_top_level))
        )
    if notes.template_names:
        add(
            "users_meta.json message templates not imported: "
            + ", ".join(map(safe_name, notes.template_names))
        )
    if notes.users_with_sent_flags:
        add(f"{notes.users_with_sent_flags} user(s) have legacy 'sent' flags (not imported)")
    if notes.users_with_last_seen:
        add(
            f"{notes.users_with_last_seen} user(s) have a legacy last_seen time (not imported; "
            "the panel records activity itself)"
        )
    for entry in notes.config_reported_only:
        add(f"config.toml: {_text(entry)}")
    for key, value in notes.config_paths:
        add(f"config.toml [telemt] {key} = {_text(value)}")
    log = notes.log
    if log is not None:
        add(
            f"notification log: {log.entries} entries for {len(log.by_user)} user(s), "
            f"{log.malformed_lines} malformed line(s); {notes.log_unknown_users} user(s) "
            "not in telemt.toml (informational, not imported)"
        )
        for kind, count in sorted(log.by_kind.items()):
            add(f"  notification log {kind}: {count}")
    if notes.uppercase_secrets:
        add(f"{notes.uppercase_secrets} secret(s) with upper-case hex kept as is")
    if notes.shared_secret_users:
        add(f"{notes.shared_secret_users} user(s) share a secret with another user")
    if not found:
        lines.append("  none")
    return [*lines, ""]


def _entry_points_section(plan: ImportPlan) -> list[str]:
    if not plan.entry_points and plan.node is None:
        return []
    lines = ["Entry points (legacy [[links]])"]
    if plan.node is not None:
        node = plan.node
        if node.action == "create":
            lines.append(
                f"  node {safe_name(node.name)}: will be registered (layout legacy, observe)"
            )
        else:
            lines.append(f"  node {safe_name(node.name)}: existing node is reused")
    for item in plan.entry_points:
        number = item.index + 1
        label = _text(item.label)
        if item.action == "unregistered":
            lines.append(f"  link #{number} {label}: NOT REGISTERED - {_text(item.reason or '')}")
        else:
            lines.append(f"  link #{number} {label}: {item.action}")
    return [*lines, ""]


def _link_sync_section(result: RunResult) -> list[str]:
    sync = result.link_sync
    if sync is None:
        return []
    lines = ["Entry points (links file)"]
    verb = "written" if result.link_applied is not None else "planned"
    for problem in sync.problems:
        lines.append(f"  PROBLEM: {_text(problem)}")
    entries: list[str] = []
    for item in sync.items:
        spec = item.spec
        detail = f" ({', '.join(item.changes)})" if item.changes else ""
        entries.append(
            f"link #{spec.index + 1} "
            f"{_text(spec.label)} {spec.host}:{spec.port} [{spec.kind}, node {_text(spec.node)}"
            f"{', not for Russia' if spec.ru_blocked else ''}]: {item.action}{detail}"
        )
    lines += _capped(entries, "  ")
    for extra in sync.extras:
        text = f"{extra.host}:{extra.port} ({_text(extra.tls_domain)}) {_text(extra.label)}"
        if extra.action == "retire":
            lines.append(f"  not in the file, will be retired: {text}")
        else:
            shown = "visible in links" if extra.in_links else "hidden"
            lines.append(
                f"  not in the file, kept ({shown}; --retire-missing-links retires it): {text}"
            )
    if not sync.problems:
        lines.append(
            f"  {verb}: create {sync.count('create')}, update {sync.count('update')}, "
            f"unchanged {sync.count('unchanged')}, retire {len(sync.retiring)}"
        )
        if sync.pending_changes == 0:
            lines.append("  nothing to change: the entry points already match the links file")
    return [*lines, ""]


def _verification_section(verification: LinkVerification) -> list[str]:
    if verification.source == "links_file":
        return _file_verification_section(verification)
    lines = ["Link verification (legacy formula vs the new panel, byte for byte)"]
    if verification.status == "not_checked":
        lines.append("  NOT CHECKED: " + "; ".join(verification.notes))
        return [*lines, ""]
    lines.append(f"  {verification.summary} ({verification.legacy_link_count} link(s) per user)")
    lines.append(f"  result: {verification.status.upper()}")
    lines += [f"  {_text(note)}" for note in verification.notes]
    if verification.unregistered:
        numbers = ", ".join(f"#{i + 1}" for i in verification.unregistered)
        lines.append(f"  links without an entry point: {numbers}")
    for mismatch in verification.mismatches[:LIST_LIMIT]:
        lines.append(
            f"  mismatch: user {safe_name(mismatch.username)}, link #{mismatch.link_index + 1}"
        )
    if len(verification.mismatches) > LIST_LIMIT:
        lines.append(f"  ... and {len(verification.mismatches) - LIST_LIMIT} more mismatches")
    return [*lines, ""]


def _file_verification_section(verification: LinkVerification) -> list[str]:
    lines = ["Link verification (links file vs the links the new panel would give)"]
    if verification.status == "not_checked":
        lines.append("  NOT CHECKED: " + "; ".join(verification.notes))
        return [*lines, ""]
    lines.append(f"  result: {verification.status.upper()}")
    lines.append(f"  {verification.legacy_link_count} link(s) per user in the file")
    lines += [f"  {_text(note)}" for note in verification.notes]
    lines += [f"  {_text(difference)}" for difference in verification.differences[:LIST_LIMIT]]
    if len(verification.differences) > LIST_LIMIT:
        lines.append(f"  ... and {len(verification.differences) - LIST_LIMIT} more")
    return [*lines, ""]


def render_text(result: RunResult) -> str:
    """The human-readable report (English, printable ASCII, no secrets)."""
    plan = result.plan
    lines = _header(result)
    lines += _sources(result)
    lines += _users_section(result)
    lines += _expiry_section(plan)
    lines += _skipped_section(plan)
    lines += _warnings_section(plan)
    lines += _limits_section(plan)
    lines += _extras_section(plan)
    lines += _entry_points_section(plan)
    lines += _link_sync_section(result)
    lines += _verification_section(result.verification)
    if plan.blockers:
        lines.append("Blocking problems (a sync will refuse to run)")
        lines += [f"  {_text(b)}" for b in plan.blockers]
        lines.append("")
    if result.exit_code == 0:
        suffix = " (nothing was written)" if _nothing_written(result) else ""
        lines.append(f"Result: OK{suffix}")
    else:
        lines.append(
            f"Result: ATTENTION NEEDED (exit code {result.exit_code}): "
            f"{len(plan.skipped)} skipped user(s), "
            f"{len(plan.blockers) + (len(result.link_sync.problems) if result.link_sync else 0)} "
            "blocking problem(s), "
            f"link check {result.verification.status}"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def _user_dict(item: UserItem) -> dict[str, Any]:
    target = item.target
    return {
        "username": item.username,
        "action": item.action.value,
        "reasons": list(item.reasons),
        "changes": list(item.changes),
        "warnings": list(item.warnings),
        "secret_fp": item.secret_fp,
        "plan": target.plan_code if target else None,
        "status": target.status if target else None,
        "expires_at": target.expires_at if target else None,
        "expiry_nonstandard": bool(target and target.expiry_nonstandard),
        "no_expiry": item.no_expiry,
        "expired": item.expired,
        "review_tag": item.review_tag,
        "limits": list(item.limits),
    }


def _link_sync_dict(result: RunResult) -> dict[str, Any] | None:
    sync = result.link_sync
    if sync is None:
        return None
    applied = result.link_applied
    return {
        "problems": list(sync.problems),
        "pending_changes": sync.pending_changes,
        "retire_missing": sync.retire_missing,
        "entries": [
            {
                "index": item.spec.index,
                "label": item.spec.label,
                "host": item.spec.host,
                "port": item.spec.port,
                "kind": item.spec.kind,
                "node": item.spec.node,
                "ru_blocked": item.spec.ru_blocked,
                "action": item.action,
                "changes": list(item.changes),
            }
            for item in sync.items
        ],
        "extras": [
            {
                "host": e.host,
                "port": e.port,
                "label": e.label,
                "in_links": e.in_links,
                "action": e.action,
            }
            for e in sync.extras
        ],
        "applied": None
        if applied is None
        else {"created": applied.created, "updated": applied.updated, "retired": applied.retired},
    }


def report_dict(result: RunResult) -> dict[str, Any]:
    """The report as plain JSON-serialisable data (secrets only as ``secret_fp``)."""
    plan = result.plan
    verification = result.verification
    applied = result.applied
    return {
        "mode": result.mode,
        "exit_code": result.exit_code,
        "refused": result.refused,
        "generated_at": plan.now,
        "pending_changes": plan.pending_changes,
        "files": [{"role": f.role, "path": f.path, "state": f.state} for f in plan.notes.files],
        "counts": plan.counts(),
        "applied": None
        if applied is None
        else {
            "created": applied.created,
            "updated": applied.updated,
            "deleted": applied.deleted,
            "node_created": applied.node_created,
            "entry_points_created": applied.entry_points_created,
            "sync_rows_created": applied.sync_rows_created,
            "changed": applied.changed,
        },
        "users": [_user_dict(item) for item in plan.users],
        "missing": [
            {"username": m.username, "action": m.action, "reason": m.reason} for m in plan.missing
        ],
        "node": None
        if plan.node is None
        else {
            "name": plan.node.name,
            "action": plan.node.action,
            "node_id": plan.node.node_id,
        },
        "entry_points": [
            {
                "index": e.index,
                "label": e.label,
                "action": e.action,
                "reason": e.reason,
                "host": e.host,
                "port": e.port,
                "node": e.node_name,
            }
            for e in plan.entry_points
        ],
        "link_verification": {
            "status": verification.status,
            "summary": verification.summary,
            "users_checked": verification.users_checked,
            "users_identical": verification.users_identical,
            "legacy_link_count": verification.legacy_link_count,
            "unregistered": list(verification.unregistered),
            "extra_entry_points": list(verification.extra_entry_points),
            "order_ok": verification.order_ok,
            "mismatches": [
                {"username": m.username, "link_index": m.link_index}
                for m in verification.mismatches
            ],
            "notes": list(verification.notes),
            "source": verification.source,
            "differences": list(verification.differences),
        },
        "links_file": _link_sync_dict(result),
        "blockers": list(plan.blockers),
        "warnings": list(plan.warnings),
        "extras": {
            "telemt_only": list(plan.notes.telemt_only),
            "meta_only": list(plan.notes.meta_only),
            "limit_counts": dict(plan.notes.limit_counts),
            "users_with_limits": plan.notes.users_with_limits,
            "users_with_sent_flags": plan.notes.users_with_sent_flags,
            "users_with_last_seen": plan.notes.users_with_last_seen,
            "other_access_keys": list(plan.notes.other_access_keys),
            "other_sections": list(plan.notes.other_sections),
            "orphans": {k: list(v) for k, v in plan.notes.orphans.items()},
            "meta_unknown_keys": list(plan.notes.meta_unknown_keys),
            "config_reported_only": list(plan.notes.config_reported_only),
            "notification_log": None
            if plan.notes.log is None
            else {
                "entries": plan.notes.log.entries,
                "malformed_lines": plan.notes.log.malformed_lines,
                "users": len(plan.notes.log.by_user),
                "by_kind": dict(plan.notes.log.by_kind),
                "unknown_users": plan.notes.log_unknown_users,
            },
        },
    }


def render_json(result: RunResult) -> str:
    """:func:`report_dict` as indented JSON (ASCII-escaped, key-sorted)."""
    return json.dumps(report_dict(result), indent=2, sort_keys=True, ensure_ascii=True) + "\n"
