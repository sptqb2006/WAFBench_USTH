"""G5.2 tests: non-blocking readiness worker, stale-result rejection, and mode-based dispatch locking."""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

from textual.widgets import Button

from cli import session
from tui import app as tui_app
from tui.views import local_qa, matrix, studio


def test_studio_mounts_fast_when_docker_and_mode_are_slow(tmp_path, monkeypatch):
    """G5.2-AC2: +2s slow Docker/mode checks must not block Studio mount or local log reading."""
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    session._save_session_logs([])
    monkeypatch.setattr(matrix, "fetch_events_and_config", lambda limit=2000: ([], {}, "mock"))
    monkeypatch.setattr(local_qa.requests, "get", lambda *a, **k: SimpleNamespace(status_code=200))
    monkeypatch.setattr(studio.PostingStudioView, "_schedule_audit_refresh", lambda self: None)

    def slow_docker(*args, **kwargs):
        time.sleep(2.0)
        return SimpleNamespace(returncode=1, stdout=b"", stderr=b"timeout")

    def slow_mode(*args, **kwargs):
        time.sleep(2.0)
        return ("Blocking", "slow-mock")

    monkeypatch.setattr(tui_app.manager, "_run_docker_cmd", slow_docker)
    monkeypatch.setattr(tui_app.manager, "detect_live_waf_mode", slow_mode)

    async def scenario():
        t0 = time.monotonic()
        app = tui_app.WAFBenchTUI()
        async with app.run_test(size=(120, 36)) as pilot:
            view = app.query_one(studio.PostingStudioView)
            mount_elapsed = time.monotonic() - t0
            # Studio must render and be interactive long before the 2s Docker/mode delay finishes
            assert mount_elapsed < 1.5
            assert view.mode_verification_state == "checking"
            assert view.query_one("#send-button", Button).disabled is True
            assert view.query_one("#burst-button", Button).disabled is True
            # Local log tab switching still works while readiness is checking
            view.query_one("#response-tabs").active = "tab-resp-logs"
            await pilot.pause(0.05)
            assert view.query_one("#response-tabs").active == "tab-resp-logs"
            # Clean quit cancels background workers without hanging
            app.action_clean_quit()

    asyncio.run(scenario())


def test_stale_result_from_target_a_does_not_overwrite_target_b(tmp_path, monkeypatch):
    """G5.2-AC1: switching target A -> B drops late readiness result from A."""
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    session._save_session_logs([])
    monkeypatch.setattr(tui_app.WAFBenchTUI, "refresh_telemetry_status", lambda self, target_id=None: 0)
    monkeypatch.setattr(studio.PostingStudioView, "_schedule_audit_refresh", lambda self: None)

    async def scenario():
        app = tui_app.WAFBenchTUI()
        async with app.run_test(size=(120, 36)) as pilot:
            view = app.query_one(studio.PostingStudioView)
            view.begin_mode_verification(seq=1, target_id="lab_express")
            assert view.mode_verification_state == "checking"

            # Operator switches to target B before A returns
            view.active_target_id = "juiceshop"
            view.begin_mode_verification(seq=2, target_id="juiceshop")

            # Stale result from A (seq=1) arrives late -> MUST be dropped
            applied_stale = view.apply_mode_verification(
                seq=1,
                target_id="lab_express",
                revision="C0",
                mode="Blocking",
                verified=True,
            )
            assert applied_stale is False
            assert view.mode_verification_state == "checking"
            assert view._mode_verified_target is None
            assert view._is_mode_action_allowed() is False

            # Current result for B (seq=2) arrives -> accepted and unlocks dispatch
            applied_curr = view.apply_mode_verification(
                seq=2,
                target_id="juiceshop",
                revision="C0",
                mode="DetectionOnly",
                verified=True,
            )
            assert applied_curr is True
            assert view.mode_verification_state == "verified"
            assert view._mode_verified_target == "juiceshop"
            assert view._is_mode_action_allowed() is True
            await pilot.pause(0.05)

    asyncio.run(scenario())


def test_unverified_mode_locks_send_and_burst_without_blocking_direct(tmp_path, monkeypatch):
    """G5.2-AC1 / S2: unverified mode blocks Send/Burst for WAF modes, allows Direct-to-App."""
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    session._save_session_logs([])
    monkeypatch.setattr(tui_app.WAFBenchTUI, "refresh_telemetry_status", lambda self, target_id=None: 0)
    monkeypatch.setattr(studio.PostingStudioView, "_schedule_audit_refresh", lambda self: None)

    dispatched = []
    monkeypatch.setattr(
        studio.PostingStudioView,
        "_dispatch_probe_worker",
        lambda self, *a, **k: dispatched.append("probe"),
    )
    monkeypatch.setattr(
        studio.PostingStudioView,
        "_dispatch_burst_worker",
        lambda self, *a, **k: dispatched.append("burst"),
    )

    async def scenario():
        app = tui_app.WAFBenchTUI()
        async with app.run_test(size=(120, 36)) as pilot:
            view = app.query_one(studio.PostingStudioView)
            view.begin_mode_verification(seq=1, target_id="lab_express")
            view.apply_mode_verification(
                seq=1,
                target_id="lab_express",
                revision="C0",
                mode=None,
                verified=False,
                reason="gateway timeout",
            )
            assert view.mode_verification_state == "unverified"
            assert view.query_one("#send-button", Button).disabled is True
            assert view.query_one("#burst-button", Button).disabled is True

            # Direct calls to action_send_probe / action_run_burst must refuse while unverified
            view.action_send_probe()
            view.action_run_burst()
            assert dispatched == []

            # Switching to Direct-to-App does not depend on WAF mode and unlocks
            view._apply_unified_state("Direct-to-App", update_status_bar=True)
            assert view._is_mode_action_allowed() is True
            assert view.query_one("#send-button", Button).disabled is False
            await pilot.pause(0.05)

    asyncio.run(scenario())


def test_non_live_fallback_sources_keep_mode_unverified(tmp_path, monkeypatch):
    """G5.2: fallback sources ('default', 'event-db') must NOT be treated as verified live mode."""
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "session.json"))
    session._save_session_logs([])
    monkeypatch.setattr(studio.PostingStudioView, "_schedule_audit_refresh", lambda self: None)

    class _DownDocker:
        returncode = 1
        stdout = b""
        stderr = b"Cannot connect to the Docker daemon"

    monkeypatch.setattr(tui_app.manager, "_run_docker_cmd", lambda *a, **k: _DownDocker())

    for fallback in (("DetectionOnly", "default"), ("Blocking", "event-db")):
        monkeypatch.setattr(tui_app.manager, "detect_live_waf_mode", lambda *a, _fb=fallback, **k: _fb)

        async def scenario():
            app = tui_app.WAFBenchTUI()
            async with app.run_test(size=(120, 36)) as pilot:
                await pilot.pause(0.35)
                view = app.query_one(studio.PostingStudioView)
                assert view.mode_verification_state == "unverified"
                assert view.query_one("#send-button", Button).disabled is True
                assert view.query_one("#burst-button", Button).disabled is True

        asyncio.run(scenario())
