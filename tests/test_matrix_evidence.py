"""G4.5: the Matrix says what its KPIs rest on. Synthetic events, no database."""

from io import StringIO

from rich.console import Console

from cli.ui.evidence import compare_with_saved, summarize_evidence
from cli.ui.theme import WAFBENCH_THEME
from tui.views.matrix import OverviewMatrixView

CELLS = {("malicious", True): ("TP_D", "TP_B"), ("malicious", False): ("FN_D", "FN_B"),
         ("benign", True): ("FP_D", "FP_B"), ("benign", False): ("TN_D", "TN_B")}
SAVED = {"batch_id": "b", "detection_rate": 50.0, "blocking_rate": 50.0}


def case(case_id, label="malicious", caught=True, reps=1, **extra):
    """One case in both WAF modes, caught or not caught in each of them."""
    return [
        {"batch_id": "b", "run_id": "r", "target_id": "qa", "profile": "c0", "case_id": case_id, "label": label,
         "family": "SQLi", "state": state, "repetition": rep, "validity": "VALID", "metric_cell": cell,
         "correlation_id": f"{case_id}-{state}-{rep}-{extra.get('run_id', '')}", "inbound_score": 5 if caught else 0,
         "inbound_threshold": 5, "outbound_threshold": 4, "score_source": "measured", **extra}
        for state, cell in zip(("DetectionOnly", "Blocking"), CELLS[label, caught])
        for rep in range(1, reps + 1)
    ]


def screen(events, saved=None, limit=2000, shown=None):
    view = OverviewMatrixView()
    view.events, view.metrics_cfg, view.load_limit = events, saved or {}, limit
    out = StringIO()
    Console(file=out, width=150, color_system=None, theme=WAFBENCH_THEME).print(
        view._render_evidence_widget(events if shown is None else shown))
    return out.getvalue()


def test_missing_evidence_is_named():
    clean = summarize_evidence(case("A"))
    assert (clean["sources"], clean["limits"]) == ({"measured": 2}, {(5, 4): 2})
    assert (clean["pending"], clean["no_limit"], clean["undetected_unproven"], clean["scopes"]) == (0, 0, 0, 1)
    gaps = summarize_evidence(
        case("A", caught=False, inbound_threshold=None) + case("B", score_source=None)
        + case("C", inbound_score=None, score_source=None) + case("D", metric_cell="PENDING_TELEMETRY"))
    assert gaps["sources"] == {"measured": 4, "not recorded": 2, "none": 2}
    assert (gaps["pending"], gaps["no_limit"], gaps["undetected_unproven"]) == (2, 2, 1)


def test_exclusions_and_holdout_count_cases_not_repeats():
    ev = summarize_evidence(case("A", reps=3) + case("HOLD-A", reps=3)
                            + case("E", reps=3, validity="E_MODE", metric_cell=None))
    assert (ev["requests"], ev["holdout"], ev["left_out"]) == (18, 2, {"E_MODE": 2})


def test_saved_kpis_are_compared_only_with_their_own_batch():
    events = case("A") + case("B", caught=False)
    assert compare_with_saved(events, SAVED) == []
    assert compare_with_saved(events, dict(SAVED, detection_rate=75)) == ["DR saved 75.00%, recount 50.00%"]
    assert compare_with_saved(events, dict(SAVED, batch_id="other")) is None
    assert compare_with_saved(events, {}) is None


def test_one_run_is_not_compared_with_the_whole_batch():
    events = case("A") + case("A", caught=False, run_id="r2")
    whole, part = screen(events, SAVED), screen(events, SAVED, shown=events[:2])
    assert "2 sets of run, app and config are added together" in whole and "same as a recount" in whole
    assert "added together" not in part and "they cover more than this run" in part


def test_reaching_the_row_limit_is_not_silent():
    assert "older rows of this batch may be missing" in screen(case("A"), limit=2)
    assert "older rows" not in screen(case("A"), limit=3)


def test_no_events_shows_no_panel():
    assert "EVIDENCE" not in screen([]) and "EVIDENCE" in screen(case("A"))


def test_cell_shows_limit_and_marks_an_estimate():
    def cell(**extra):
        event = dict(case("A")[0], client_status=200, **extra)
        return OverviewMatrixView._build_matrix_records([event])[0]["detection_summary"]

    assert cell() == "HTTP 200 | Score=5/5 (TP_D)"
    assert cell(score_source="estimated", inbound_score=3) == "HTTP 200 | Score=~3/5 (TP_D)"
    assert cell(inbound_score=None, inbound_threshold=None) == "HTTP 200 | Score=- (TP_D)"
