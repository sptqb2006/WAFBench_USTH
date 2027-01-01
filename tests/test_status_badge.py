"""G4.2: a request that did not run, or failed, must never look like a successful one."""

import asyncio

import pytest
from textual.widgets import Label

from cli import session
from tui import app as tui_app
from tui.views import studio


@pytest.mark.parametrize("status, expected", [
    (200, "status-200"), ("200 (12.5 ms)", "status-200"), (302, "status-200"),
    (403, "status-403"), ("403 (8.1 ms)", "status-403"),
    ("200 (403.2 ms)", "status-200"),  # the latency is not a status code
    (500, "status-error"), ("502 (30 ms)", "status-error"), (404, "status-error"),
    (None, "status-error"), ("None", "status-error"), ("", "status-error"),
    ("Not executed", "status-idle"), ("NOT EXECUTED", "status-idle"),
])
def test_only_a_successful_answer_is_green(status, expected):
    assert studio.status_badge_class(status) == expected


def test_badge_keeps_one_colour_through_every_state(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    monkeypatch.setattr(tui_app.WAFBenchTUI, "refresh_telemetry_status", lambda *a, **k: None)
    monkeypatch.setattr(studio, "detect_live_waf_mode", lambda *a, **k: ("DetectionOnly", ""))

    async def main():
        app = tui_app.WAFBenchTUI()
        async with app.run_test(size=(120, 36)) as pilot:
            view = app.query_one(studio.PostingStudioView)
            await pilot.pause(0.1)
            badge = view.query_one("#resp-status-badge", Label)

            def look():
                return str(badge.renderable), [c for c in studio.BADGE_CLASSES if badge.has_class(c)]

            def burst(**counts):
                view._update_burst_badges(dict({"total": 50, "state": "Direct-to-App"}, **counts))

            assert look() == ("NOT EXECUTED", ["status-idle"])
            view._set_status_badge("SENDING", "status-waiting")
            assert look() == ("SENDING", ["status-waiting"])
            view._update_response_badges({"client_status": "500 (9.0 ms)"})
            assert look() == ("500 (9.0 MS)", ["status-error"])
            view._update_response_badges({"client_status": "200 (9.0 ms)"})
            assert look()[1] == ["status-200"]
            burst(c_200=48, c_failed=2)
            assert look() == ("BURST 50, 2 FAILED", ["status-error"])
            burst(c_200=50, c_failed=0)
            assert look() == ("BURST 50", ["status-200"])
            view._abort_dispatch_offline("app is offline")
            assert look() == ("OFFLINE", ["status-error"])

            await pilot.pause(0.1)
            colours = {}
            for name in studio.BADGE_CLASSES:
                view._set_status_badge("x", name)
                await pilot.pause(0.05)
                colours[name] = badge.styles.background.hex
            assert len(set(colours.values())) == len(studio.BADGE_CLASSES), colours

    asyncio.run(main())
