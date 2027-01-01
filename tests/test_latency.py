"""G4.4: every screen reports the same latency for the same rows. Synthetic values, no lab needed."""

import random
from io import StringIO

import pytest
from rich.console import Console

from cli import session
from cli.report_pdf import _build_html_report, _is_valid_pdf, _render_pdf_pil, compute_report_metrics
from runner.csv_utils import quantile
from runner.latency import LatencyProfiler, percentile


def make(value, code=200, state="Blocking", **extra):
    return dict({"target": "qa-a", "state": state, "case_id": "QA-01", "run_type": "burst",
                 "status_code": code, "latency_ms": value}, **extra)


def stats(rows):
    return session.compute_session_metrics(rows)["latency"]


ONE_TO_FIFTY = [make(v) for v in range(1, 51)]


def by_hand(values, q):
    """The definition from the G4 guide, written without the product code."""
    x = sorted(values)
    h = (len(x) - 1) * q
    i = int(h // 1)
    return (1 - (h - i)) * x[i] + (h - i) * x[min(i + 1, len(x) - 1)]


def test_reference_values():
    every = stats(ONE_TO_FIFTY)["all"]
    assert (every["valid"], every["min"], every["p50"], every["avg"], every["max"]) == (50, 1, 25.5, 25.5, 50)
    assert every["p95"] == pytest.approx(47.55)


def test_timeouts_and_audit_wait_do_not_move_the_percentiles():
    extra = [make(5000, code=None), make(5000, code=0), make(None), make("NaN"), make(-1), make("inf")]
    waited = [dict(r, audit_wait_ms=1500, audit_status="matched", schema_version=2) for r in ONE_TO_FIFTY]
    before, after = stats(ONE_TO_FIFTY)["all"], stats(waited + extra)
    assert {k: v for k, v in after["all"].items() if k != "total"} == {k: v for k, v in before.items() if k != "total"}
    assert (after["all"]["valid"], after["all"]["total"]) == (50, 56)
    assert (after["audit_wait"]["valid"], after["audit_wait"]["p50"]) == (50, 1500)
    assert after["by_http"]["No response"] == dict.fromkeys(("min", "p50", "avg", "p95", "max"), None) | {"valid": 0, "total": 2}


def test_empty_and_single_sample():
    assert stats([])["all"]["p50"] is None
    assert session.latency_rows(stats([])) == [["All", "0/0"] + ["N/A"] * 5]
    assert session.latency_rows(stats([make(7)])) == [["All", "1/1"] + ["7.00"] * 5]


def test_groups_split_modes_and_http_classes():
    rows = [make(1, state="Direct-to-App"), make(2, code=403), make(3, code=500), make(4, code=404), make(5, code=302)]
    result = stats(rows)
    assert {k: v["valid"] for k, v in result["by_state"].items()} == {"Blocking": 4, "Direct-to-App": 1}
    assert {k: v["p50"] for k, v in result["by_http"].items()} == {
        "HTTP 2xx": 1, "HTTP 3xx": 5, "HTTP 403": 2, "HTTP 5xx": 3, "Other 4xx": 4}


def test_every_implementation_matches_the_definition():
    rng = random.Random(7)
    values = [round(rng.uniform(3, 60), 2) for _ in range(150)]
    result = stats([make(v) for v in values])["all"]
    try:
        import pandas as pd
        from dashboard.data_loader import valid_latency
    except ImportError:
        pd = None
        valid_latency = None
    frame = pd.DataFrame({"latency_ms": values, "client_status": 200}) if pd is not None else None
    for q, key in ((0.50, "p50"), (0.95, "p95")):
        expected = pytest.approx(by_hand(values, q), abs=1e-9)
        assert result[key] == expected
        assert quantile(values, q) == expected
        assert percentile(values, q * 100) == expected
        if frame is not None and valid_latency is not None:
            assert valid_latency(frame).quantile(q) == expected


@pytest.mark.dashboard
def test_dashboard_drops_unusable_values_and_shows_na():
    pd = pytest.importorskip("pandas")
    from dashboard.data_loader import format_latency, valid_latency
    frame = pd.DataFrame({"latency_ms": [1, -1, None, float("inf"), 9], "client_status": [200, 200, 200, 200, None]})
    assert valid_latency(frame).dropna().tolist() == [1]
    assert format_latency(valid_latency(frame.iloc[1:]).quantile(0.5)) == "N/A"


def test_runner_counts_attempts_and_survives_a_state_without_samples(capsys):
    from runner import report
    profiler = LatencyProfiler()
    for value in (10.0, None, float("nan"), -1):
        profiler.record_request("Direct-to-App", value)
    profiler.record_request("Blocking", None)
    states = profiler.summary()["states"]
    assert (states["Direct-to-App"]["count"], states["Direct-to-App"]["attempts"], states["Direct-to-App"]["p50_ms"]) == (1, 4, 10)
    assert (states["Blocking"]["p50_ms"], states["Blocking"]["overhead_p50_ms"]) == (None, None)
    report.print_summary({}, [], profiler.summary())
    assert "N/A (0/1 valid)" in capsys.readouterr().out


@pytest.mark.parametrize("change,expected", [
    ({}, ""), ({"target": "qa-b"}, "2 apps"), ({"run_type": "probe"}, "different load (burst, probe)"),
    ({"state": "Direct-to-App", "case_id": "QA-02"}, "modes did not send the same cases"),
])
def test_unfair_comparison_is_flagged(change, expected):
    warning = session.latency_warning(stats([make(1), make(2, **change)]))
    assert expected in warning and bool(warning) == bool(expected)


def test_same_numbers_on_screen_and_in_both_pdf_layouts(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "s.json"))
    rows = [dict(r, correlation_id=str(i), timestamp="2026-12-28 10:00:00") for i, r in enumerate(ONE_TO_FIFTY)]
    session.append_session_rows(rows + [make(900, code=None, correlation_id="t", state="DetectionOnly")])
    path, _ = session.export_session_csv(str(tmp_path / "out.csv"))
    metrics = compute_report_metrics(path)
    expected = ["Blocking", "50/50", "1.00", "25.50", "25.50", "47.55", "50.00"]
    assert expected in session.latency_rows(metrics["latency"])

    out = StringIO()
    Console(file=out, width=170, color_system=None).print(session.latency_table(stats(session.load_session_logs())))
    page = _build_html_report(metrics)
    for text in ("47.55", "50/51", "p95: 95% did"):
        assert text in out.getvalue() and text in page

    drawn = []
    from PIL import ImageDraw
    original = ImageDraw.ImageDraw.text
    monkeypatch.setattr(ImageDraw.ImageDraw, "text", lambda self, xy, text, *a, **k: (drawn.append(text), original(self, xy, text, *a, **k))[1])
    _render_pdf_pil(metrics, tmp_path / "out.pdf")
    assert _is_valid_pdf(tmp_path / "out.pdf")
    assert {"25.50 ms / 47.55 ms", "47.55", "50/51"} <= set(drawn)
