"""G5.3 tests: lazy-loading Matrix/QA tabs and 5,000-row log pagination with full-scope export."""

from __future__ import annotations

import asyncio
import csv
import json
from pathlib import Path
import time
from types import SimpleNamespace

from textual.widgets import Button

from cli import session
from cli.log_filter import ALL
from qa.generate_load_5k import build_synthetic_rows
from tui import app as tui_app
from tui.views import local_qa, matrix, studio


def test_matrix_and_qa_do_not_query_until_opened(tmp_path, monkeypatch):
    """G5.3-AC2: Matrix DB query and QA health/corpus scan must not run before opening those tabs."""
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    session._save_session_logs([])
    monkeypatch.setattr(tui_app.WAFBenchTUI, "refresh_telemetry_status", lambda self, target_id=None: 0)
    monkeypatch.setattr(studio.PostingStudioView, "_schedule_audit_refresh", lambda self: None)

    matrix_calls = 0
    qa_health_calls = 0

    def spy_fetch(limit=2000):
        nonlocal matrix_calls
        matrix_calls += 1
        return ([], {}, "PostgreSQL event-db")

    def spy_qa_get(*args, **kwargs):
        nonlocal qa_health_calls
        qa_health_calls += 1
        return SimpleNamespace(status_code=200)

    monkeypatch.setattr(matrix, "fetch_events_and_config", spy_fetch)
    monkeypatch.setattr(local_qa.requests, "get", spy_qa_get)

    async def scenario():
        app = tui_app.WAFBenchTUI(initial_view="view1")
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause(0.1)
            # Startup on Studio -> 0 Matrix queries and 0 QA health checks
            assert matrix_calls == 0
            assert qa_health_calls == 0

            # Open Matrix tab -> triggers Matrix load
            app.action_switch_view("view2")
            await pilot.pause(0.2)
            assert matrix_calls >= 1
            assert qa_health_calls == 0

            # Open QA tab -> triggers QA health check
            app.action_switch_view("view3")
            await pilot.pause(0.2)
            assert qa_health_calls >= 1

    asyncio.run(scenario())


def test_logs_5000_rows_paginated_fast_and_exports_all_5000_ids(tmp_path, monkeypatch):
    """G5.3-AC1 & AC2: 5,000 rows render first 100 fast (<=0.50s), page cleanly, export all 5,000 unique IDs."""
    rows_5k = build_synthetic_rows(count=5000, target="juiceshop")
    # Match Studio's session row schema (status_code)
    for r in rows_5k:
        r["status_code"] = r["http_status"]

    session_file = tmp_path / "session_5k.json"
    session_file.write_text(json.dumps(rows_5k), encoding="utf-8")
    monkeypatch.setattr(session, "SESSION_FILE", str(session_file))
    monkeypatch.setattr(session, "REPO_ROOT", str(tmp_path))
    monkeypatch.setattr(tui_app.WAFBenchTUI, "refresh_telemetry_status", lambda self, target_id=None: 0)
    monkeypatch.setattr(studio.PostingStudioView, "_schedule_audit_refresh", lambda self: None)
    monkeypatch.setattr(studio.PostingStudioView, "_switch_target_worker", lambda self, prof: None)

    async def scenario():
        app = tui_app.WAFBenchTUI(initial_view="view1")
        async with app.run_test(size=(150, 42)) as pilot:
            view = app.query_one(studio.PostingStudioView)
            # Widen scope to all targets/runs/modes so all 5,000 rows match
            view.log_scope["target"] = ALL
            view.log_scope["run"] = ALL
            view.log_scope["mode"] = ALL

            t0 = time.monotonic()
            view.query_one("#response-tabs").active = "tab-resp-logs"
            view._refresh_logs(latest=True)
            await pilot.pause(0.05)
            elapsed_s = time.monotonic() - t0

            assert len(view._log_shown) == 5000
            assert view._log_rendered_limit == 100
            assert view.query_one("#btn-log-more", Button).display is True
            assert elapsed_s <= 0.50, f"Opening 5,000-row Logs took {elapsed_s:.3f}s (> 0.50s)"

            # Click Load more (+100) -> extends page to 200 without duplicating or changing snapshot
            view._load_more_logs()
            assert view._log_rendered_limit == 200
            assert len(view._log_shown) == 5000

            # Export must contain all 5,000 unique IDs exactly once
            chosen = view._select_rows()
            assert len(chosen.rows) == 5000
            csv_path, count = session.export_session_csv(selection=chosen, review_legacy=False)
            assert count == 5000
            with Path(csv_path).open("r", encoding="utf-8", newline="") as handle:
                exported_ids = [row["correlation_id"] for row in csv.DictReader(handle)]
            expected_ids = [r["correlation_id"] for r in rows_5k]
            assert len(exported_ids) == 5000
            assert len(set(exported_ids)) == 5000
            assert set(exported_ids) == set(expected_ids)

            # Changing filter resets page limit and drops old filter rows
            view._set_log_scope("mode", "Blocking")
            assert view._log_rendered_limit == 100
            assert all(r["state"] == "Blocking" for r in view._log_shown)

    asyncio.run(scenario())
