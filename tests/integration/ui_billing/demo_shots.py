"""Seed payments on top of ``scripts/ui_demo.py``'s demo database and screenshot the billing pages.

    .venv/bin/python tests/integration/ui_billing/demo_shots.py --out /tmp/billing-shots

Prints a JSON list of results (status, overflow, console/CSP problems per page and viewport);
exit status 1 when any page has a problem. The demo database is a temporary one.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))

import ui_demo  # noqa: E402

_original_seed = ui_demo._seed
PAYMENT_IDS: dict[str, int] = {}


async def _seed_billing(cfg: Path, n_users: int, with_stats: bool = True) -> None:
    await _original_seed(cfg, n_users, with_stats)
    from mtpanel.config import load_settings
    from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
    from mtpanel.db.models import User
    from mtpanel.domain import billing, plans
    from mtpanel.timeutil import SystemClock, expiry_ts, today_msk

    settings = load_settings(cfg)
    engine = make_engine(settings.paths.db_path)
    sm = make_sessionmaker(engine)
    clock = SystemClock()
    today = today_msk(clock)
    try:
        async with write_tx(sm) as s:
            month = (await plans.list_plans(s, active_only=True))[0]
            for i in range(60):
                await billing.record_payment(
                    s,
                    7 + i % 20,
                    amount_minor=30000 + i,
                    method=("cash", "sbp", "card")[i % 3],
                    paid_on=today - timedelta(days=i),
                    actor="admin:1",
                    clock=clock,
                    payer_note=f"Плательщик {i}",
                )
            renewed = await billing.renew(
                s,
                7,
                plan_id=month.id,
                new_date=today + timedelta(days=90),
                amount_minor=30000,
                method="transfer",
                paid_on=today,
                comment="Оплатил <b>переводом</b>",
                actor="admin:1",
                clock=clock,
            )
            assert renewed.payment_id is not None
            PAYMENT_IDS["renewal"] = renewed.payment_id
            row = await billing.record_payment(
                s, 6, amount_minor=15050, method="card", actor="admin:1", clock=clock
            )
            await billing.void_payment(
                s, row.id, comment="Ошибка ввода", actor="admin:1", clock=clock
            )
            PAYMENT_IDS["voided"] = row.id
            await billing.renew(
                s,
                3,
                plan_id=month.id,
                new_date=today + timedelta(days=30),
                no_payment=True,
                actor="admin:1",
                clock=clock,
            )
            nonstandard = await s.get(User, 9)
            assert nonstandard is not None
            nonstandard.expires_at = expiry_ts(today + timedelta(days=200)) - 3 * 3600
            nonstandard.expiry_nonstandard = True
    finally:
        await engine.dispose()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("billing-shots"))
    args = ap.parse_args()
    ui_demo._seed = _seed_billing
    proc, base, tmp = ui_demo._start(40)
    try:
        paths = [
            "/users/6",
            "/users/6/renew",
            "/users/2/renew",
            "/users/9/expiry",
            "/users/7/payments/new",
            "/payments",
            "/payments?status=void",
            f"/payments/{PAYMENT_IDS.get('renewal', 1)}",
            f"/payments/{PAYMENT_IDS.get('voided', 1)}",
            "/users/7",
        ]
        results = ui_demo._shots(base, paths, args.out, set())
    finally:
        proc.kill()
        tmp.cleanup()
    print(json.dumps(results, ensure_ascii=False, indent=1))
    bad = [
        r for r in results if r["problems"] or r["horizontal_overflow"] or (r["status"] or 0) >= 400
    ]
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
