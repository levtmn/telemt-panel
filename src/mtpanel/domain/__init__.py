"""Domain layer: business rules over the panel database, no I/O to nodes.

Every function takes the caller's ``AsyncSession`` first and never commits (the caller owns
``db.engine.write_tx``); every mutation writes an audit row (:mod:`mtpanel.domain.audit`).

Modules: ``users``, ``plans``, ``entry_points``, ``nodes`` (CRUD of the registry), ``auth``
(administrator accounts and sessions), ``audit``. Only the error types are re-exported here;
import the rest from its module (``from mtpanel.domain import users``).
"""

from __future__ import annotations

from mtpanel.domain.errors import Conflict, DomainError, Forbidden, NotFound, ValidationError

__all__ = ["Conflict", "DomainError", "Forbidden", "NotFound", "ValidationError"]
