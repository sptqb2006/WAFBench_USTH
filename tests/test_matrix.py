"""G4.2: a Matrix row is one repetition of one case in one run. Synthetic events, no database."""

from io import StringIO

import pytest
from rich.console import Console

from cli.ui.theme import WAFBENCH_THEME
from runner.sync import _resolve_batch_config_revision
from tui.views.matrix import OverviewMatrixView

BASE = {"batch_id": "batch-a", "run_id": "run-a", "target_id": "qa-a", "profile": "c0_baseline",
        "case_id": "QA-01", "repetition": 1, "label": "malicious", "validity": "VALID", "request_sha256": "f1"}
RESULTS = {
    "Direct-to-App": {"client_status": 200, "backend_effect": True, "metric_cell": "BASELINE"},
    "DetectionOnly": {"client_status": 200, "inbound_score": 5, "metric_cell": "TP_D"},
    "Blocking": {"client_status": 403, "disruptive_action": "block", "metric_cell": "TP_B"},
}


def event(state, uuid="", **changes):
    return {**BASE, "state": state, **RESULTS[state], "correlation_id": f"{state}{uuid}", **changes}


def three_states(**changes):
    return [event(s, uuid=str(changes), **changes) for s in RESULTS]


build = OverviewMatrixView._build_matrix_records


def screen(events):
    out = StringIO()
    Console(file=out, width=200, color_system=None, theme=WAFBENCH_THEME).print(
        OverviewMatrixView()._render_matrix_widget(events))
    return out.getvalue()


def test_complete_set_is_one_clean_row():
    (row,) = build(three_states())
    assert (row["case_id"], row["issues"], row["missing"]) == ("QA-01 #1", [], [])
    assert (row["validity"], row["verdict"]) == ("VALID", "TP_B")
    assert row["direct_summary"] == "HTTP 200 | Effect=True"
    assert row["detection_summary"] == "HTTP 200 | Score=5 (TP_D)"
    assert row["blocking_summary"] == "HTTP 403 | block (TP_B)"


@pytest.mark.parametrize("part,other", [
    ("batch_id", "batch-b"), ("run_id", "run-b"), ("target_id", "qa-b"),
    ("profile", "c1_tuned"), ("case_id", "QA-02"), ("repetition", 2),
])
def test_changing_any_key_part_splits_the_row(part, other):
    records = build(three_states() + three_states(**{part: other}))
    assert len(records) == 2
    assert all(not r["issues"] and not r["missing"] for r in records)


def test_missing_state_leaves_only_its_cell_empty():
    (row,) = build([event("Direct-to-App"), event("Blocking")])
    assert row["detection_summary"] == "Not executed"
    assert row["missing"] == ["DetectionOnly"]
    assert "200" in row["direct_summary"] and "403" in row["blocking_summary"]


def test_conflicting_results_are_both_shown():
    missed = event("Blocking", "2", client_status=200, disruptive_action="none", metric_cell="FN_B")
    for events in ([event("Blocking"), missed], [missed, event("Blocking")]):
        (row,) = build(events)
        assert row["issues"] == ["CONFLICT", "DUPLICATE"]
        assert row["validity"] == "REVIEW"
        assert "TP_B" in row["blocking_summary"] and "FN_B" in row["blocking_summary"]


def test_duplicate_is_flagged_but_one_stored_request_is_not():
    (row,) = build([event("Blocking"), event("Blocking", "2")])
    assert row["issues"] == ["DUPLICATE"]
    assert row["blocking_summary"].startswith("DUPLICATE x2")
    (row,) = build([event("Blocking"), event("Blocking")])
    assert row["issues"] == []


def test_different_input_is_not_compared_silently():
    (row,) = build([event("Direct-to-App"), event("Blocking", request_sha256="f2")])
    assert row["issues"] == ["INPUT DIFFERS"]
    (row,) = build([event("Direct-to-App"), event("Blocking", request_sha256=None)])
    assert row["issues"] == [] and row["unverified_input"]


@pytest.mark.parametrize("part", ["batch_id", "run_id", "case_id", "repetition", "state"])
def test_event_without_a_full_key_is_counted_and_not_placed(part):
    broken = dict(event("Blocking"), **{part: None})
    assert build([broken]) == []
    assert "1 events not shown" in screen([event("Blocking", "2"), broken])


def test_config_comes_from_the_batch_and_not_from_the_environment(monkeypatch):
    monkeypatch.setenv("WAF_PROFILE", "c1_tuned")
    stored = [dict(e, profile=None, target_id=None) for e in three_states()]
    saved = {"batch_id": "batch-a", "config_revision": "C0"}
    assert build(stored, saved)[0]["group"] == ("batch-a", "run-a", "unknown", "C0")
    assert build(stored, dict(saved, batch_id="batch-b"))[0]["group"][3] == "unknown"
    assert build(stored)[0]["group"][3] == "unknown"
    try:
        from dashboard.data_loader import resolve_policy_metadata
    except ImportError:
        return
    assert resolve_policy_metadata(saved)["config_revision"] == "C0"
    assert resolve_policy_metadata(None)["config_revision"] == "unknown"


@pytest.mark.parametrize("profiles,expected", [
    (["c0_baseline"], "C0"), (["juiceshop_c1"], "C1"), (["c0_baseline", "c1_tuned"], "mixed"), ([None], "unknown"),
])
def test_synced_batch_is_labelled_only_from_its_rows(profiles, expected):
    assert _resolve_batch_config_revision([{"profile": p} for p in profiles], "unknown") == expected


def test_empty_matrix_explains_where_session_rows_are():
    assert "Studio > Logs" in screen([])
