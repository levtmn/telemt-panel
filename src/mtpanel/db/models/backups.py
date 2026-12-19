"""Backup journal (design section 4.5)."""

from __future__ import annotations

from sqlalchemy import CheckConstraint
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base
from mtpanel.db.enums import BackupKind, BackupStatus, check_in


class Backup(Base):
    """One backup attempt: where it went, whether the copy passed ``integrity_check``."""

    __tablename__ = "backups"
    __table_args__ = (
        CheckConstraint(check_in("kind", BackupKind), name="kind"),
        CheckConstraint(check_in("status", BackupStatus), name="status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str]
    started_at: Mapped[int]
    finished_at: Mapped[int | None]
    local_path: Mapped[str | None]
    size_bytes: Mapped[int | None]
    sha256: Mapped[str | None]
    integrity_ok: Mapped[bool | None]
    row_counts_json: Mapped[str | None]
    uploaded_at: Mapped[int | None]
    gcs_uri: Mapped[str | None]
    status: Mapped[str]
    error: Mapped[str | None]
