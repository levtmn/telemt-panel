"""Seed a demo database, run the panel against it and take screenshots (visual + CSP QA).

Development tool, not part of the product. It never touches a real database: everything lives in
a temporary directory with an obviously fake admin password.

    .venv/bin/python scripts/ui_demo.py shots --out /tmp/shots /users /plans /servers
    .venv/bin/python scripts/ui_demo.py serve            # keep the demo app running (Ctrl-C)

``shots`` logs in through a real headless Chromium and, for each path, at a desktop (1280x900)
and a phone (390x844) viewport: saves a full-page PNG, and reports console errors/warnings (this
includes Content-Security-Policy violations), uncaught page errors, failed or >=400 requests,
and horizontal overflow. Exit status 1 when any problem is found, so it can gate a review.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import timedelta
from pathlib import Path
from typing import Any


def _find_chromium() -> str:
    """``$MTPANEL_CHROMIUM``, else the newest Chromium under /opt/pw-browsers."""
    if os.environ.get("MTPANEL_CHROMIUM"):
        return os.environ["MTPANEL_CHROMIUM"]
    found = sorted(Path("/opt/pw-browsers").glob("chromium-*/chrome-linux*/chrome"))
    return str(found[-1]) if found else "chromium"


CHROMIUM = _find_chromium()
ADMIN_USER = "admin"
ADMIN_PASSWORD = "demo-password-123"  # noqa: S105  (demo database only)
VIEWPORTS = {"desktop": (1280, 900), "phone": (390, 844)}

_FIRST = ["Иван", "Мария", "Алексей", "Ольга", "Дмитрий", "Екатерина", "Сергей", "Анна"]
_LAST = ["Петров", "Иванова", "Смирнов", "Кузнецова", "Попов", "Соколова", "Лебедев", "Морозова"]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_config(root: Path, port: int) -> Path:
    cfg = root / "mtpanel.toml"
    cfg.write_text(
        f"""env = "dev"
base_url = "http://127.0.0.1:{port}"

[paths]
state_dir = "{root / "state"}"
run_dir = "{root / "run"}"
web_socket = "{root / "run" / "web.sock"}"
ingest_dir = "{root / "ingest"}"
upload_dir = "{root / "upload"}"

[access]
allowed_admin_ips = ["127.0.0.1"]
"""
    )
    (root / "state").mkdir()
    (root / "run").mkdir()
    return cfg


async def _seed(cfg: Path, n_users: int, with_stats: bool = True) -> None:
    from mtpanel.config import load_settings
    from mtpanel.db.engine import init_db, make_engine, make_sessionmaker, write_tx
    from mtpanel.db.seed import ensure_system_plans
    from mtpanel.domain import auth, entry_points, nodes, plans, users
    from mtpanel.timeutil import SystemClock, today_msk

    settings = load_settings(cfg)
    init_db(settings.paths.db_path)
    engine = make_engine(settings.paths.db_path)
    sm = make_sessionmaker(engine)
    clock = SystemClock()
    try:
        async with write_tx(sm) as s:
            await ensure_system_plans(s)
            await auth.create_admin(
                s, username=ADMIN_USER, password=ADMIN_PASSWORD, actor="cli", now=clock.now()
            )
            demo_plans = {}
            for code, name, kind, devices, unit, count, price in (
                ("m1d2", "Месяц, 2 устройства", "paid", 2, "month", 1, 30000),
                ("m3d3", "3 месяца, 3 устройства", "paid", 3, "month", 3, 80000),
                ("y1d5", "Год, 5 устройств", "paid", 5, "month", 12, 270000),
                ("free", "Бесплатный", "free", None, None, None, 0),
                ("trial", "Пробный (3 дня)", "trial", 1, "day", 3, 0),
            ):
                demo_plans[code] = await plans.create_plan(
                    s,
                    actor="cli",
                    code=code,
                    name=name,
                    kind=kind,
                    devices=devices,
                    period_unit=unit,
                    period_count=count,
                    price_minor=price,
                    clock=clock,
                )
            node_a = await nodes.create_node(
                s,
                actor="cli",
                name="node-1",
                public_ipv4="93.184.216.34",
                awg_ip="10.66.0.11",
                tls_domain="a.example.com",
                settings=settings,
                clock=clock,
            )
            node_b = await nodes.create_node(
                s,
                actor="cli",
                name="node-2",
                public_ipv4="1.1.1.1",
                awg_ip="10.66.0.12",
                tls_domain="b.example.com",
                settings=settings,
                clock=clock,
            )
            for node, host in ((node_a, "proxy1.example.com"), (node_b, "proxy2.example.com")):
                await entry_points.create_entry_point(
                    s,
                    actor="cli",
                    node_id=node.id,
                    kind="direct",
                    label=f"{node.name} прямой",
                    host=host,
                    tls_domain=node.tls_domain,
                    clock=clock,
                )
            await entry_points.create_entry_point(
                s,
                actor="cli",
                node_id=node_a.id,
                kind="mirror",
                label="node-1 зеркало",
                host="mirror1.example.com",
                tls_domain=node_a.tls_domain,
                mirror_source_ip="198.51.100.7",
                clock=clock,
            )
            today = today_msk(clock)
            offsets = [-20, -3, 0, 2, 6, 12, 30, 90, 200, None]
            codes = ["m1d2", "m3d3", "y1d5", "free", "m1d2"]
            for i in range(n_users):
                first, last = _FIRST[i % len(_FIRST)], _LAST[(i // 2) % len(_LAST)]
                off = offsets[i % len(offsets)]
                user = await users.create_user(
                    s,
                    actor="cli",
                    username=f"user{i:03d}",
                    display_name=f"{first} {last}",
                    plan_id=demo_plans[codes[i % len(codes)]].id,
                    expires_on=None if off is None else today + timedelta(days=off),
                    email=f"user{i:03d}@example.com" if i % 3 == 0 else None,
                    category=["друзья", "коллеги", "семья"][i % 3],
                    notes="Тестовая запись <b>не HTML</b>" if i == 1 else None,
                    clock=clock,
                )
                if i % 17 == 5:
                    await users.set_status(s, user.id, actor="cli", status="disabled", clock=clock)
        if with_stats:
            from demo_stats import seed_stats

            await seed_stats(sm, clock.now())
    finally:
        await engine.dispose()


def _wait_healthy(base: str, proc: subprocess.Popen[bytes]) -> None:
    deadline = time.time() + 40
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"app exited early with status {proc.returncode}")
        try:
            with urllib.request.urlopen(base + "/healthz", timeout=2) as r:  # noqa: S310
                if r.status == 200:
                    return
        except Exception:  # noqa: S110
            pass
        time.sleep(0.4)
    raise SystemExit("app did not become healthy in 40 s")


def _start(n_users: int) -> tuple[subprocess.Popen[bytes], str, tempfile.TemporaryDirectory[str]]:
    tmp = tempfile.TemporaryDirectory(prefix="mtpanel-demo-")
    root = Path(tmp.name)
    port = _free_port()
    cfg = _write_config(root, port)
    key = root / "master.key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o400)
    os.environ["MTPANEL_CONFIG"] = str(cfg)
    os.environ["MTPANEL_MASTER_KEY_FILE"] = str(key)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    asyncio.run(_seed(cfg, n_users))
    proc = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            "-m",
            "uvicorn",
            "mtpanel.web.app:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--no-access-log",
            "--no-proxy-headers",
            "--no-server-header",
            "--log-level",
            "warning",
        ],
        env=os.environ.copy(),
    )
    base = f"http://127.0.0.1:{port}"
    try:
        _wait_healthy(base, proc)
    except BaseException:
        proc.kill()
        raise
    return proc, base, tmp


def _slug(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", path).strip("_") or "root"


def _shots(base: str, paths: list[str], out: Path, allow: set[int]) -> list[dict[str, Any]]:
    from playwright.sync_api import sync_playwright

    out.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=CHROMIUM, args=["--no-sandbox"])
        try:
            for vp, (w, h) in VIEWPORTS.items():
                ctx = browser.new_context(viewport={"width": w, "height": h}, locale="ru-RU")
                page = ctx.new_page()
                problems: list[str] = []
                page.on(
                    "console",
                    lambda m, p=problems: (
                        p.append(f"console.{m.type}: {m.text}")
                        if m.type in ("error", "warning")
                        else None
                    ),
                )
                page.on("pageerror", lambda e, p=problems: p.append(f"pageerror: {e}"))
                page.on(
                    "requestfailed",
                    lambda r, p=problems: p.append(f"requestfailed: {r.url} {r.failure}"),
                )
                page.on(
                    "response",
                    lambda r, p=problems: (
                        p.append(f"http {r.status}: {r.url}")
                        if r.status >= 400 and r.status not in allow
                        else None
                    ),
                )
                page.goto(base + "/login")
                page.fill("input[name=username]", ADMIN_USER)
                page.fill("input[name=password]", ADMIN_PASSWORD)
                page.click("button[type=submit]")
                page.wait_for_load_state("networkidle")
                for path in paths:
                    problems.clear()
                    resp = page.goto(base + path)
                    page.wait_for_load_state("networkidle")
                    if resp is not None and resp.status in allow:
                        # Chrome's own text-document viewer injects an inline style into plain
                        # text responses (e.g. the deliberate "Not Found" 404); the CSP refuses it.
                        problems[:] = [
                            p for p in problems if "Refused to apply inline style" not in p
                        ]
                    shot = out / f"{vp}__{_slug(path)}.png"
                    page.screenshot(path=str(shot), full_page=True)
                    overflow = page.evaluate(
                        "document.documentElement.scrollWidth"
                        " > document.documentElement.clientWidth + 1"
                    )
                    results.append(
                        {
                            "viewport": vp,
                            "path": path,
                            "status": resp.status if resp else None,
                            "final_url": page.url.replace(base, ""),
                            "title": page.title(),
                            "horizontal_overflow": bool(overflow),
                            "problems": list(problems),
                            "screenshot": str(shot),
                        }
                    )
                ctx.close()
        finally:
            browser.close()
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    shots = sub.add_parser("shots", help="screenshot pages and report browser-side problems")
    shots.add_argument("paths", nargs="+", help="URL paths such as /users /users/1")
    shots.add_argument("--out", type=Path, default=Path("ui-shots"))
    shots.add_argument("--users", type=int, default=40, help="demo users to seed")
    shots.add_argument(
        "--allow-status", type=int, nargs="*", default=[], help="HTTP statuses that are expected"
    )
    serve = sub.add_parser("serve", help="seed and keep the demo app running")
    serve.add_argument("--users", type=int, default=40)
    args = ap.parse_args()

    proc, base, tmp = _start(args.users)
    try:
        if args.cmd == "serve":
            print(f"demo panel: {base}  login: {ADMIN_USER} / {ADMIN_PASSWORD}  (Ctrl-C to stop)")
            proc.wait()
            return 0
        results = _shots(base, args.paths, args.out, set(args.allow_status))
        print(json.dumps(results, ensure_ascii=False, indent=1))
        bad = [r for r in results if r["problems"] or r["horizontal_overflow"]]
        for r in bad:
            print(
                f"PROBLEM {r['viewport']} {r['path']}: overflow={r['horizontal_overflow']} "
                f"{r['problems']}",
                file=sys.stderr,
            )
        return 1 if bad else 0
    finally:
        proc.terminate()
        with __import__("contextlib").suppress(Exception):
            proc.wait(timeout=10)
        tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
