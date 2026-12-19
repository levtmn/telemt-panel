"""Announcements (broadcasts to users, migration 0008).

One row per send. ``token`` is a one-time form token: the same token cannot create a second
announcement (a double click, a repeated POST). ``subject`` and ``body`` are the template text of
this one send (links are never stored: they are rendered at send time). The counts are the numbers
of outbox rows queued per channel.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base


class Announcement(Base):
    __tablename__ = "announcements"

    id: Mapped[int] = mapped_column(primary_key=True)
    token: Mapped[str] = mapped_column(unique=True)
    subject: Mapped[str]
    body: Mapped[str]
    include_expired: Mapped[bool] = mapped_column(server_default=text("0"))
    include_telegram: Mapped[bool] = mapped_column(server_default=text("0"))
    email_count: Mapped[int] = mapped_column(server_default=text("0"))
    telegram_count: Mapped[int] = mapped_column(server_default=text("0"))
    actor: Mapped[str]
    created_at: Mapped[int]
