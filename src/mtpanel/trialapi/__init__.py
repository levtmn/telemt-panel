"""The trial API: a narrow, separate HTTP app for the website form (T16).

Only ``POST /api/trial/request`` and ``POST /api/trial/verify`` (also served as ``/request`` and
``/verify``). See :mod:`mtpanel.trialapi.app` and ``docs/design/trial-api.md``.
"""

from mtpanel.trialapi.app import MAX_BODY_BYTES, create_app

__all__ = ["MAX_BODY_BYTES", "create_app"]
