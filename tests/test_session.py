"""Exercise only local session, rendering and export functions with synthetic data."""

import csv
from io import StringIO
from types import SimpleNamespace

import pytest
from rich.console import Console
from rich.text import Text

from cli import session
from cli.severity import format_severity
from tui.views.matrix import OverviewMatrixView
from tui.views.studio import PostingStudioView


@pytest.fixture
def local_log(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    monkeypatch.setattr(session, "SESSION_FILE", str(path))
    return path


def test_explicit_all_export_preserves_ids_and_states(local_log, rows, tmp_path):
    session.append_session_rows(rows)
    output = tmp_path / "all.csv"
    _, count = session.export_session_csv(str(output), include_db_fallback=False)
    with output.open(encoding="utf-8", newline="") as stream:
        exported = list(csv.DictReader(stream))
    assert count == len(rows)
    assert [(r["correlation_id"], r["state"]) for r in exported] == [
        (r["correlation_id"], r["state"]) for r in rows
    ]


def test_empty_session_does_not_substitute_database(local_log, tmp_path, monkeypatch):
    def unexpected_db(*args, **kwargs):
        pytest.fail("An empty local export must not query the event database")

    monkeypatch.setattr(session, "fetch_events_and_config", unexpected_db)
    output = tmp_path / "empty.csv"
    assert session.export_session_csv(str(output), include_db_fallback=False) == ("", 0)
    assert not output.exists()


def test_metrics_keep_modes_separate_and_include_valid_error_durations(rows):
    invalid = [{"state": "Direct-to-App", "latency_ms": v} for v in (None, "NaN", -1, "inf")]
    result = session.compute_session_metrics(rows + invalid, inbound_threshold=5)
    assert (result["lat_min"], result["lat_p50"], result["lat_avg"], result["lat_p95"],
            result["lat_max"]) == (10, 25, 25, 38.5, 40)
    assert result["http_200_direct"] == 1
    assert result["by_state"]["Blocking"]["c_403"] == 1
    assert result["by_state"]["DetectionOnly"]["flagged"] == 1


@pytest.mark.parametrize("score,expected", [
    (None, "-"), (0, "NORMAL"), (4, "WARNING"), (5, "CRITICAL"), (10, "CRITICAL"),
])
def test_severity_boundaries(score, expected):
    label = format_severity({"anomaly_score": score}, inbound_threshold=5)
    assert Text.from_markup(label).plain == expected


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="G0-03 / G2.2: missing audit is not a negative")
def test_unknown_score_is_not_unflagged(rows):
    missing = dict(rows[1], anomaly_score=None)
    metrics = session.compute_session_metrics([missing], inbound_threshold=5)
    assert metrics["http_200_waf_unflagged"] == 0


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="G0-04 / G2.3: preserve the recorded threshold")
def test_history_keeps_capture_threshold(rows):
    # The operator opens an old session after increasing the current threshold.
    old = session.compute_session_metrics([rows[1]], inbound_threshold=5)
    reopened = session.compute_session_metrics([rows[1]], inbound_threshold=10)
    assert reopened["waf_flagged"] == old["waf_flagged"] == 1


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="G0-05 / G4.1: Studio includes other modes")
def test_studio_uses_selected_mode_by_default(rows, monkeypatch):
    observed = []
    original = session.compute_session_metrics

    def capture(selected, **kwargs):
        observed.extend(r["correlation_id"] for r in selected)
        return original(selected, **kwargs)

    monkeypatch.setattr("tui.views.studio.compute_session_metrics", capture)
    view = SimpleNamespace(
        run_history=rows[:3], active_target_id="qa-a", active_state="DetectionOnly",
        _get_policy_defaults=lambda: (5, "C0"),
    )
    PostingStudioView._render_logs_view(view)
    assert observed == [rows[1]["correlation_id"]]


def matrix_events(rows, other_run):
    base = dict(batch_id="batch-a", run_id="run-a", case_id="QA-01", repetition=1,
                target_id="qa-a", profile="C0", validity="VALID")
    return [
        dict(base, state=rows[0]["state"], client_status=200, backend_effect=True),
        dict(base, state=rows[2]["state"], client_status=403, run_id=other_run),
    ]


def test_same_run_can_share_a_matrix_row(rows):
    result = OverviewMatrixView._build_matrix_records(matrix_events(rows, "run-a"))
    assert len(result) == 1
    assert "200" in result[0]["direct_summary"]
    assert "403" in result[0]["blocking_summary"]


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="G0-06 / G4.2: Matrix merges different runs")
def test_matrix_never_joins_different_runs(rows):
    result = OverviewMatrixView._build_matrix_records(matrix_events(rows, "run-b"))
    assert len(result) == 2


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="G0-07 / G2.1: 403 alone is not confirmed blocking")
def test_http_only_session_does_not_claim_a_block(rows):
    buffer = StringIO()
    session.render_session_logs(Console(file=buffer, width=160, color_system=None), logs=[rows[2]])
    assert "HTTP 403 (Blocked)" not in buffer.getvalue()
