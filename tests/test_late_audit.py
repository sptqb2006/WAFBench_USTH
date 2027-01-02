"""An audit that arrives late must still reach the log table. No lab needed."""

import asyncio
from uuid import uuid4

import pytest

from cli import session
from tui import app as tui_app
from tui.views import studio


def row(run=session.SESSION_RUN_ID, status="expired"):
    return {"correlation_id": str(uuid4()), "target": "lab_express", "state": "DetectionOnly", "case_id": "QA-01",
            "status_code": 200, "timestamp": "2027-01-01 10:00:00", "schema_version": 2, "audit_status": status,
            "run_id": run, "run_type": "burst", "method": "GET", "endpoint": "/", "latency_ms": 5.0}


@pytest.fixture
def open_studio(tmp_path, monkeypatch):
    """Runs a scenario on a Studio whose audit source answers only from the given lookup on."""
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    monkeypatch.setattr(tui_app.WAFBenchTUI, "refresh_telemetry_status", lambda *a, **k: None)
    monkeypatch.setattr(studio, "detect_live_waf_mode", lambda *a, **k: ("DetectionOnly", ""))
    monkeypatch.setattr(studio, "AUDIT_RETRY_S", (0.02,) * 4)

    def run(rows, scenario, arrives_at=None):
        session._save_session_logs(rows)
        lookups = []

        def refresh():
            lookups.append(1)
            if arrives_at and len(lookups) >= arrives_at:
                session._save_session_logs([dict(r, audit_status="matched") for r in session.load_session_logs()])
            return 0

        monkeypatch.setattr(studio, "refresh_session_audits", refresh)

        async def main():
            app = tui_app.WAFBenchTUI()
            async with app.run_test(size=(120, 36)) as pilot:
                await scenario(app.query_one(studio.PostingStudioView), pilot, lookups)
        asyncio.run(main())
    return run


async def settle(pilot, lookups):
    """Wait until no new lookup has started for a while."""
    quiet = 0
    for _ in range(200):
        before = len(lookups)
        await pilot.pause(0.05)
        quiet = quiet + 1 if len(lookups) == before else 0
        if quiet >= 10:
            return


def test_late_audit_is_picked_up_without_a_keypress(open_studio):
    async def scenario(view, pilot, lookups):
        await settle(pilot, lookups)
        assert [r["audit_status"] for r in view.run_history] == ["matched"] * 2
        assert len(lookups) == 3, "asking stops once every audit is there"
    open_studio([row(), row()], scenario, arrives_at=3)


def test_asking_stops_when_the_audit_never_comes(open_studio):
    async def scenario(view, pilot, lookups):
        await settle(pilot, lookups)
        assert len(lookups) == len(studio.AUDIT_RETRY_S)
        view._schedule_audit_refresh()
        await settle(pilot, lookups)
        assert len(lookups) == 2 * len(studio.AUDIT_RETRY_S), "a new request or Refresh starts over"
    open_studio([row()], scenario)


def test_rows_of_an_older_run_are_asked_for_once(open_studio):
    async def scenario(view, pilot, lookups):
        await settle(pilot, lookups)
        assert len(lookups) == 1
    open_studio([row(run="ses-old")], scenario)


@pytest.mark.parametrize("status, warned", [("expired", True), ("matched", False)])
def test_export_says_when_audits_are_missing(open_studio, monkeypatch, status, warned):
    async def scenario(view, pilot, lookups):
        said = []
        monkeypatch.setattr(view, "notify", lambda text, **k: said.append(text))
        monkeypatch.setattr(view, "_export_report_worker", lambda chosen: None)
        view.export_report_results()
        assert any("1 of 2 rows have no audit record" in text for text in said) is warned
    monkeypatch.setattr(studio, "AUDIT_RETRY_S", (60,))
    open_studio([row(status="matched"), row(status=status)], scenario)
