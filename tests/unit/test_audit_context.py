"""The audit request context: defaults for ip/request_id, explicit values win, always reset."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.domain import audit


async def test_record_without_context_has_no_ip_or_request_id(session: AsyncSession) -> None:
    row = await audit.record(session, actor="cli", action="t.none")
    assert (row.ip, row.request_id) == (None, None)


async def test_record_uses_the_context_and_explicit_values_win(session: AsyncSession) -> None:
    token = audit.set_audit_context(ip="198.51.100.4", request_id="req1")
    try:
        implicit = await audit.record(session, actor="cli", action="t.implicit")
        explicit = await audit.record(
            session, actor="cli", action="t.explicit", ip="203.0.113.1", request_id="req2"
        )
        half = await audit.record(session, actor="cli", action="t.half", ip="203.0.113.2")
    finally:
        audit.reset_audit_context(token)
    assert (implicit.ip, implicit.request_id) == ("198.51.100.4", "req1")
    assert (explicit.ip, explicit.request_id) == ("203.0.113.1", "req2")
    assert (half.ip, half.request_id) == ("203.0.113.2", "req1")
    assert audit.current_audit_context() is None


async def test_nested_contexts_restore_the_outer_one() -> None:
    outer = audit.set_audit_context(ip="198.51.100.1", request_id="outer")
    inner = audit.set_audit_context(ip="198.51.100.2", request_id="inner")
    assert audit.current_audit_context() == audit.AuditContext("198.51.100.2", "inner")
    audit.reset_audit_context(inner)
    assert audit.current_audit_context() == audit.AuditContext("198.51.100.1", "outer")
    audit.reset_audit_context(outer)
    assert audit.current_audit_context() is None
