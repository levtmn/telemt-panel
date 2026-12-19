"""The Traffic screen ("Трафик", design 6.5 and 6.6) and the JSON behind its chart.

====================================================  =============================================
``GET /traffic``                                      period totals, per-node table, top users
``GET /traffic/data/daily``                           JSON for the stacked chart (``?days=N``)
====================================================  =============================================

Decisions where the design is silent (the safer option was taken):

* **The period is an allowlist** (``days`` = 7, 30, 90 or 365 Moscow days ending today); anything
  else falls back to 30. The JSON endpoint uses the same allowlist, so the chart and the page can
  never disagree about the range.
* **Gaps are not zeros.** A day (or a node on a day) without a ``node_daily`` row is "нет данных";
  a day on which a poll failed on some node is marked "неполные данные" (the bytes are a lower
  bound). Today is not over yet and says so.
* **Counters are deltas.** Bytes are the per-interval deltas of telemt's ``total_octets``
  (design 6.5); a node restart or a 24 h idle reset can lose at most one 5-minute interval.
* **Shares are of the period's total traffic** (all nodes, all users including the system probe
  user), so the top-20 list adds up to at most 100 %. The probe user itself is never listed.
* **Everything on the page is a text table too** (``<details>`` under the chart): per day and node,
  newest day first, rendered by the server, so nothing depends on the chart script.
* **Long periods stay fast.** The ranking of users over a year reads 365k ``user_daily`` rows at
  1000 users; ``stats_query.top_users`` does that as one primary-key scan (about 40 ms measured).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Final

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from mtpanel.domain import stats_query
from mtpanel.domain.stats_query import TrafficPeriod
from mtpanel.timeutil import expiry_date
from mtpanel.web.deps import CurrentAdmin, DbSession, render
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.devices import freshness_view

__all__ = ["NAV", "router"]

router = APIRouter()
NAV = [NavItem("Трафик", "/traffic", order=17)]

DEFAULT_DAYS: Final = 30
TOP_USERS: Final = 20
WEEKDAYS: Final = ("пн", "вт", "ср", "чт", "пт", "сб", "вс")


def parse_days(params: Mapping[str, str]) -> int:
    """``days`` from the query string: one of 7/30/90/365, else 30."""
    raw = params.get("days", "")
    if (
        raw.isascii()
        and raw.isdigit()
        and len(raw) <= 4
        and int(raw) in stats_query.TRAFFIC_PERIODS
    ):
        return int(raw)
    return DEFAULT_DAYS


def period_bounds(now: int, days: int) -> tuple[date, date]:
    """First and last Moscow day of a period of ``days`` days ending today."""
    last = expiry_date(now)
    return last - timedelta(days=days - 1), last


@dataclass(frozen=True, slots=True)
class NodeTotalView:
    name: str
    slot: int
    bytes: int
    share_text: str
    share_class: str
    days_with_data: int
    days_incomplete: int


@dataclass(frozen=True, slots=True)
class TopUserView:
    rank: int
    user_id: int
    username: str
    display_name: str
    user_link: bool
    bytes: int
    share_text: str
    share_class: str


@dataclass(frozen=True, slots=True)
class DayRowView:
    label: str
    weekday: str
    cells: list[int | None]
    total: int | None
    incomplete: bool
    is_today: bool


def share_of(part: int, total: int) -> tuple[str, str]:
    """``('12,5 %', 'progress-w-10')``: the share text and the width class of a small bar.

    The bar is decoration (the text is exact): its width is the share rounded to the nearest ten
    percent, and any positive share draws at least the first step. A bar rounded *down* showed an
    empty track next to "5,5 %" for every user of the top list, which reads as zero.
    """
    if total <= 0:
        return "—", "progress-w-0"
    percent = min(100.0, max(0.0, part * 100.0 / total))
    text = f"{percent:.1f}".replace(".", ",") + " %"
    bucket = 0 if part <= 0 else min(100, max(10, int(percent / 10 + 0.5) * 10))
    return text, f"progress-w-{bucket}"


def _node_totals(period: TrafficPeriod) -> list[NodeTotalView]:
    position = {node_id: i for i, (node_id, _) in enumerate(period.nodes)}
    total = period.total_bytes
    result: list[NodeTotalView] = []
    for item in period.node_totals():
        share_text, share_class = share_of(item.bytes, total)
        result.append(
            NodeTotalView(
                name=item.name,
                slot=stats_query.slot_for(position[item.node_id], len(period.nodes)),
                bytes=item.bytes,
                share_text=share_text,
                share_class=share_class,
                days_with_data=item.days_with_data,
                days_incomplete=item.days_incomplete,
            )
        )
    return result


def _day_rows(period: TrafficPeriod, today: date) -> list[DayRowView]:
    rows: list[DayRowView] = []
    for day in reversed(period.days):  # newest first
        cells = [
            None if (c := period.cell(node_id, day)) is None else c.bytes
            for node_id, _ in period.nodes
        ]
        rows.append(
            DayRowView(
                label=f"{day:%d.%m.%Y}",
                weekday=WEEKDAYS[day.weekday()],
                cells=cells,
                total=period.day_total(day),
                incomplete=period.day_incomplete(day),
                is_today=day == today,
            )
        )
    return rows


@router.get("/traffic")
async def traffic_page(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    now: int = request.app.state.clock.now()
    days = parse_days(request.query_params)
    first, last = period_bounds(now, days)
    fresh = await stats_query.freshness(db, now)
    period = await stats_query.load_traffic_period(db, first=first, last=last)
    top = await stats_query.top_users(db, first=first, last=last, limit=TOP_USERS)
    updated = await stats_query.traffic_updated_at(db)
    total = period.total_bytes
    top_views: list[TopUserView] = []
    for rank, item in enumerate(top, start=1):
        share_text, share_class = share_of(item.bytes, total)
        top_views.append(
            TopUserView(
                rank=rank,
                user_id=item.user_id,
                username=item.username,
                display_name=item.display_name,
                user_link=not item.deleted,
                bytes=item.bytes,
                share_text=share_text,
                share_class=share_class,
            )
        )
    nodes_with_data = {n for (n, _day) in period.cells}
    return render(
        request,
        "traffic/index.html",
        {
            "fresh": freshness_view(fresh),
            "days": days,
            "periods": [(n, f"{n} дн.", f"/traffic?days={n}") for n in stats_query.TRAFFIC_PERIODS],
            "first_label": f"{first:%d.%m.%Y}",
            "last_label": f"{last:%d.%m.%Y}",
            "has_data": period.has_data,
            "total_bytes": total,
            "node_totals": _node_totals(period),
            "nodes_with_data": len(nodes_with_data),
            "incomplete_days": sum(1 for d in period.days if period.day_incomplete(d)),
            "day_nodes": [
                (name, stats_query.slot_for(i, len(period.nodes)))
                for i, (_, name) in enumerate(period.nodes)
            ],
            "day_rows": _day_rows(period, last),
            "top_users": top_views,
            "top_limit": TOP_USERS,
            "traffic_updated_at": updated,
            "chart_url": f"/traffic/data/daily?days={days}",
        },
    )


@router.get("/traffic/data/daily")
async def traffic_daily_json(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    """The stacked daily chart: one series per node, bytes per Moscow day (see ``charts.js``)."""
    now: int = request.app.state.clock.now()
    days = parse_days(request.query_params)
    first, last = period_bounds(now, days)
    period = await stats_query.load_traffic_period(db, first=first, last=last)
    return JSONResponse(
        stats_query.build_traffic_chart(period).as_json(), headers={"Cache-Control": "no-store"}
    )
