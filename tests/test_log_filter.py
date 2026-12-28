"""G4.1: history shows only the selected target, run and mode. Synthetic rows, no lab needed."""

import asyncio
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from textual.widgets import Button, Select

from cli import session
from cli.log_filter import ACTIVE, ALL, LEGACY_RUN, LogFilter, count_new, filter_rows, list_runs, resolve
from tui import app as tui_app
from tui.views import studio
from tui.views.confirm import ConfirmScreen

# Same group sizes as reference set A in the G4 guide. The rows themselves are simulated.
GROUPS = {
    ("juiceshop", "Direct-to-App"): 150, ("juiceshop", "Blocking"): 50,
    ("lab_express", "Direct-to-App"): 19, ("lab_express", "DetectionOnly"): 18, ("lab_express", "Blocking"): 18,
}


def make(target="lab_express", state="DetectionOnly", **extra):
    return dict({"correlation_id": str(uuid4()), "target": target, "state": state, "case_id": "QA-01",
                 "status_code": 200, "timestamp": "2026-12-22 14:29:38"}, **extra)


@pytest.fixture
def history():
    return [make(t, s) for (t, s), n in GROUPS.items() for _ in range(n)]


def test_each_group_is_exact_and_all_widens_one_dimension(history):
    def size(**f):
        return len(filter_rows(history, LogFilter(run=LEGACY_RUN, **f)))

    for (target, mode), expected in GROUPS.items():
        assert size(target=target, mode=mode) == expected
    assert size(target="juiceshop", mode="DetectionOnly") == 0
    assert size(target="lab_express") == 55
    assert size(mode="Blocking") == 68
    assert size() == 255


def test_unknown_runs_are_never_mixed_with_recorded_runs():
    rows = [make(), make(run_id="run-a"), make(run_id="run-b"), make(run_id="")]
    assert len(filter_rows(rows, LogFilter(run=ALL))) == 2
    assert len(filter_rows(rows, LogFilter(run=LEGACY_RUN))) == 2
    assert filter_rows(rows, LogFilter(run="run-a")) == [rows[1]]
    assert [run for _, run in list_runs(rows)] == ["run-b", "run-a"]


def test_time_range_includes_start_and_excludes_end():
    start = datetime(2026, 12, 28, 8, 0, tzinfo=timezone.utc)
    rows = [make(timestamp=(start + timedelta(minutes=m)).isoformat()) for m in (-1, 0, 59, 60)]
    rows.append(make(timestamp=""))
    assert filter_rows(rows, LogFilter(since=start, until=start + timedelta(hours=1))) == rows[1:3]


@pytest.mark.parametrize("wanted,codes", [("200", [200, "200"]), ("403", [403]), ("other", [500, 0, "", None])])
def test_http_groups(wanted, codes):
    rows = [make(status_code=c) for c in (200, "200", 403, 500, 0, "", None)]
    assert [r["status_code"] for r in filter_rows(rows, LogFilter(http=wanted))] == codes


def test_scope_follows_active_values_unless_widened():
    assert resolve({"run": ACTIVE}, "lab_express", "Blocking", "run-a") == LogFilter("lab_express", "run-a", "Blocking")
    assert resolve({"run": ACTIVE, "mode": ALL}, "lab_express", "Blocking", "run-a") == LogFilter("lab_express", "run-a")


def test_new_rows_are_counted_by_uuid():
    a, b, c = make(), make(), make()
    assert count_new([a, b], [a, c]) == 1
    assert count_new([a, b], [a, b]) == 0


def test_append_records_the_run_without_touching_old_rows(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    path.write_text(json.dumps([make()]), encoding="utf-8")
    monkeypatch.setattr(session, "SESSION_FILE", str(path))
    session.append_session_rows([make(), make(run_id="run-a")])
    saved = session.load_session_logs()
    assert "run_id" not in saved[0]
    assert [r["run_id"] for r in saved[1:]] == [session.SESSION_RUN_ID, "run-a"]


@pytest.fixture
def drive(tmp_path, monkeypatch, history):
    """Run a scenario against the real Studio widget with Docker, network and DB calls removed."""
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    session._save_session_logs(history)
    monkeypatch.setattr(tui_app.WAFBenchTUI, "refresh_telemetry_status", lambda self: None)
    monkeypatch.setattr(studio, "detect_live_waf_mode", lambda *a, **k: ("DetectionOnly", ""))
    monkeypatch.setattr(studio, "set_waf_mode", lambda mode: (True, ""))
    monkeypatch.setattr(studio.PostingStudioView, "_switch_target_worker", lambda self, prof: None)
    monkeypatch.setattr(studio.PostingStudioView, "_schedule_audit_refresh", lambda self: None)

    def run(scenario):
        async def main():
            app = tui_app.WAFBenchTUI()
            async with app.run_test(size=(120, 36)) as pilot:
                view = app.query_one(studio.PostingStudioView)
                view.query_one("#response-tabs").active = "tab-resp-logs"
                await pilot.pause(0.1)
                await scenario(view, pilot)
        asyncio.run(main())
    return run


async def until(pilot, ready):
    """Wait for the widget to catch up instead of assuming how fast this machine is."""
    for _ in range(100):
        await pilot.pause(0.05)
        if ready():
            return
    raise AssertionError("Studio did not reach the expected state")


def count(view):
    return Counter((r["target"], r["state"]) for r in view._log_shown)


async def choose(view, pilot, selector, value):
    view.query_one(selector, Select).value = value
    key = selector.removeprefix("#log-")
    await until(pilot, lambda: value in (view.log_scope.get(key), view.active_state, view.active_target_id))


def test_studio_opens_on_this_run_and_keeps_old_rows_reachable(drive):
    async def scenario(view, pilot):
        assert view._log_shown == []
        assert len(view.run_history) == 255
        await choose(view, pilot, "#log-run", LEGACY_RUN)
        for mode, expected in (("Direct-to-App", 19), ("DetectionOnly", 18), ("Blocking", 18)):
            await choose(view, pilot, "#state-select", mode)
            assert count(view) == {("lab_express", mode): expected}
        await choose(view, pilot, "#log-mode", ALL)
        assert {target for target, _ in count(view)} == {"lab_express"}
        assert len(view._log_shown) == 55
        # An explicit All stays wide when the active mode changes. A pinned mode does not.
        await choose(view, pilot, "#state-select", "DetectionOnly")
        assert len(view._log_shown) == 55
        await choose(view, pilot, "#log-mode", "Blocking")
        await choose(view, pilot, "#state-select", "Direct-to-App")
        assert count(view) == {("lab_express", "Direct-to-App"): 19}

    drive(scenario)


def test_reading_position_holds_and_no_new_row_is_lost(drive):
    async def scenario(view, pilot):
        session.append_session_rows([make() for _ in range(40)])
        view.refresh_data()
        scroll = view.query_one("#resp-logs-scroll")
        await until(pilot, lambda: scroll.max_scroll_y > 20)
        scroll.scroll_to(y=20, animate=False)
        await until(pilot, lambda: scroll.scroll_y == 20)
        shown = list(view._log_shown)
        added = [make() for _ in range(3)]
        session.append_session_rows(added + [make(state="Blocking")])
        view.refresh_data()
        await pilot.pause(0.1)
        assert scroll.scroll_y == 20
        assert view._log_shown == shown
        assert view.query_one("#btn-log-latest", Button).display
        await pilot.click("#btn-log-latest")
        await until(pilot, lambda: scroll.scroll_y == 0)
        ids = [r["correlation_id"] for r in view._log_shown]
        assert ids == [r["correlation_id"] for r in shown + added]

    drive(scenario)


def test_lookup_started_before_a_target_or_run_change_is_dropped(drive):
    async def scenario(view, pilot):
        for selector, value in (("#target-select", "juiceshop"), ("#log-run", LEGACY_RUN)):
            epoch, before = view._log_epoch, view.run_history
            await choose(view, pilot, selector, value)
            view._apply_audit_refresh(session.load_session_logs(), [], epoch)
            assert view.run_history is before

    drive(scenario)


def test_studio_deletes_only_the_filtered_rows_after_a_yes(drive):
    async def scenario(view, pilot):
        await choose(view, pilot, "#log-run", LEGACY_RUN)
        path = Path(session.SESSION_FILE)
        before = path.read_bytes()
        assert str(view.query_one("#btn-clear-logs", Button).label) == "Clear Logs (18)"

        view.action_clear_logs()
        await until(pilot, lambda: isinstance(view.app.screen, ConfirmScreen))
        assert "Delete 18 of 255 log rows?" in view.app.screen.question
        assert view.app.focused.id == "confirm-cancel"
        await pilot.press("b", "q")  # shortcuts of the page below stay inactive
        assert isinstance(view.app.screen, ConfirmScreen)
        await pilot.press("enter")
        await until(pilot, lambda: not isinstance(view.app.screen, ConfirmScreen))
        assert path.read_bytes() == before

        view.action_clear_logs()
        await until(pilot, lambda: isinstance(view.app.screen, ConfirmScreen))
        await pilot.click("#confirm-ok")
        await until(pilot, lambda: len(view.run_history) == 237)
        left = Counter((r["target"], r["state"]) for r in session.load_session_logs())
        assert left == {k: n for k, n in GROUPS.items() if k != ("lab_express", "DetectionOnly")}

    drive(scenario)


def test_studio_exports_the_filtered_rows(drive, tmp_path, monkeypatch):
    monkeypatch.setattr(session, "REPO_ROOT", str(tmp_path))
    monkeypatch.setattr(studio, "REPO_ROOT", str(tmp_path))
    monkeypatch.setattr("cli.report_pdf._render_pdf_chromium", lambda *args: False)
    monkeypatch.setattr(studio, "review_session", lambda rows, lookup=None: rows)
    monkeypatch.setattr(session, "review_session", lambda rows, lookup=None: rows)
    results = tmp_path / "runner" / "results"

    async def scenario(view, pilot):
        view.export_report_results()  # this run is still empty
        await pilot.pause(0.2)
        assert not results.exists() and not view.is_exporting

        await choose(view, pilot, "#log-run", LEGACY_RUN)
        wanted = [r["correlation_id"] for r in view._log_shown]
        view.export_report_results()
        await until(pilot, lambda: list(results.glob("*.pdf")) and not view.is_exporting)
        record = json.loads(next(results.glob("*.snapshot.json")).read_text(encoding="utf-8"))
        assert (len(wanted), record["ids"], record["total_count"]) == (18, wanted, 255)

    drive(scenario)
