#!/usr/bin/env python3
"""ShellSense 2.0 CLI Entrypoint."""

from __future__ import annotations

import argparse
import sys

from core.html_exporter import HTMLExporter
from core.storage import LocalStorage
from demo.simulate_events import run_demo_simulation
from tui.app import run_tui


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shellsense",
        description="ShellSense 2.0 — Local Terminal Security & Behavior Analyzer",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Populate safe simulated events and launch the TUI",
    )
    parser.add_argument(
        "--simulate-only",
        action="store_true",
        help="Run safe demo simulation into ~/.shellsense/events.jsonl and exit",
    )
    parser.add_argument(
        "--export",
        action="store_true",
        help="Export standalone HTML report from local logs and exit",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    storage = LocalStorage()

    if args.simulate_only:
        results = run_demo_simulation(storage=storage, clear_existing=True, resolve_dns=False)
        alerts = sum(1 for r in results if r.get("is_alert"))
        print(f"Simulated {len(results)} events ({alerts} alerts) -> {storage.events_path}")
        return 0

    if args.export:
        if not storage.load_events(limit=1) and args.demo:
            run_demo_simulation(storage=storage, clear_existing=False, resolve_dns=False)
        out = HTMLExporter(storage=storage).export_report()
        print(f"Exported standalone HTML report: {out}")
        return 0

    if args.demo:
        run_demo_simulation(storage=storage, clear_existing=True, resolve_dns=False)

    run_tui(start_in_demo=args.demo)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
