"""Route modules of the web unit, discovered automatically.

Every module (or package) in ``mtpanel.web.routes`` whose name does not start with ``_`` is
imported by :func:`mtpanel.web.app.create_app`. If it exposes

* ``router``: an ``fastapi.APIRouter``: it is included in the app;
* ``NAV``: a ``list[mtpanel.web.nav.NavItem]``: the entries are added to the sidebar.

Nothing else needs registering. All routes are protected by default (login required, CSRF on
non-safe methods): see ``mtpanel.web.deps``. Use ``@public`` only for pages that must work without a
session.
"""
