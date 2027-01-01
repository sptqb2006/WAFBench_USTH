"""G4.3: exports and deletes cover the filtered rows only. Synthetic rows, no lab needed."""

import csv
import hashlib
import json
import sys
from io import StringIO
from pathlib import Path
from uuid import uuid4

import pandas as pd
import pytest
from rich.console import Console
from streamlit.testing.v1 import AppTest

from cli import session
from cli.log_filter import LEGACY_RUN, LogFilter, Selection, filter_record, filter_rows
from cli.report_pdf import _build_html_report, compute_report_metrics
from telemetry.export_snapshot import snapshot_path

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard"


def make(target, state, **extra):
    return dict({"correlation_id": str(uuid4()), "target": target, "state": state, "case_id": "QA-01",
                 "status_code": 200, "latency_ms": 5, "timestamp": "2026-12-22 14:29:38"}, **extra)


@pytest.fixture
def log(tmp_path, monkeypatch):
    path = tmp_path / "session.json"
    monkeypatch.setattr(session, "SESSION_FILE", str(path))
    session._save_session_logs(
        [make("juiceshop", "Direct-to-App") for _ in range(150)]
        + [make("juiceshop", "Blocking") for _ in range(50)]
        + [make("lab_express", "DetectionOnly") for _ in range(18)])
    return path


@pytest.fixture
def no_database(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("An export must not switch to event-db by itself")
    monkeypatch.setattr(session, "fetch_events_and_config", unexpected)


def select(target, mode):
    rows = session.load_session_logs()
    chosen = LogFilter(target=target, mode=mode, run=LEGACY_RUN)
    return Selection(filter_rows(rows, chosen), len(rows), filter_record(chosen))


def ids(rows):
    return [r["correlation_id"] for r in rows]


def exported_ids(path):
    with open(path, encoding="utf-8", newline="") as stream:
        return ids(csv.DictReader(stream))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def test_export_has_every_matching_id_and_ignores_later_rows(log, tmp_path, no_database):
    chosen = select("juiceshop", "Direct-to-App")
    session.append_session_rows([make("juiceshop", "Direct-to-App")])
    path, count = session.export_session_csv(str(tmp_path / "out.csv"), selection=chosen)
    assert count == 150
    assert exported_ids(path) == ids(session.load_session_logs()[:150])

    record = json.loads(snapshot_path(path).read_text(encoding="utf-8"))
    assert record["ids"] == exported_ids(path)
    assert (record["matched_count"], record["total_count"], record["repeated_ids"]) == (150, 218, {})
    assert record["filters"] == {"app": "juiceshop", "run": "unknown", "mode": "Direct-to-App", "http": "all",
                                 "since_utc": None, "until_utc": None}
    assert record["data_sha256"] == digest(path)


def test_repeated_id_is_recorded(log, tmp_path):
    row = make("qa", "Blocking")
    path, _ = session.export_session_csv(str(tmp_path / "out.csv"), selection=Selection([row, row], 2, {}))
    assert json.loads(snapshot_path(path).read_text())["repeated_ids"] == {row["correlation_id"]: 2}


def test_empty_filter_and_empty_session_export_nothing(log, tmp_path, no_database):
    out = tmp_path / "out.csv"
    assert session.export_session_csv(str(out), selection=select("juiceshop", "DetectionOnly"), include_db_fallback=True) == ("", 0)
    log.unlink()
    assert session.export_session_csv(str(out)) == ("", 0)
    assert not out.exists() and not snapshot_path(out).exists()


def test_database_is_used_only_on_request_and_is_named(log, tmp_path, monkeypatch):
    log.unlink()
    event = {"correlation_id": "x", "state": "Blocking", "client_status": 403, "run_id": "run-a"}
    monkeypatch.setattr(session, "fetch_events_and_config", lambda limit: ([event], {}, "PostgreSQL event-db"))
    path, count = session.export_session_csv(str(tmp_path / "out.csv"), include_db_fallback=True)
    record = json.loads(snapshot_path(path).read_text())
    assert (count, record["source"], record["ids"]) == (1, "event-db", ["x"])


def test_report_uses_the_same_rows_and_names_the_scope(log, tmp_path):
    path, _ = session.export_session_csv(str(tmp_path / "out.csv"), selection=select("lab_express", "DetectionOnly"))
    metrics = compute_report_metrics(path)
    assert metrics["total"] == 18
    assert "app=lab_express" in metrics["scope"] and "18 of 218 rows" in metrics["scope"]
    assert _build_html_report(metrics).count("18 of 218 rows") == 2
    with open(path, "a", encoding="utf-8") as stream:
        stream.write("\n")
    assert "changed after it was exported" in compute_report_metrics(path)["scope"]
    snapshot_path(path).unlink()
    assert "not recorded" in compute_report_metrics(path)["scope"]


def test_clear_removes_only_the_named_rows(log):
    chosen = select("juiceshop", "Blocking")
    late = make("juiceshop", "Blocking")
    session.append_session_rows([late])
    before = session.load_session_logs()
    assert session.clear_session_logs(chosen.rows) == 50
    gone = set(ids(chosen.rows))
    assert session.load_session_logs() == [r for r in before if r["correlation_id"] not in gone]
    assert late["correlation_id"] in ids(session.load_session_logs())
    assert session.clear_session_logs(chosen.rows) == 0
    assert session.clear_session_logs([]) == 0


@pytest.mark.parametrize("answer", [False, EOFError])
def test_unconfirmed_clear_keeps_the_file_byte_for_byte(log, monkeypatch, answer):
    def ask(*args, **kwargs):
        if answer is EOFError:
            raise EOFError
        return answer
    monkeypatch.setattr(session.Confirm, "ask", ask)
    before = digest(log)
    assert session.confirm_and_clear(Console(file=StringIO())) == 0
    assert digest(log) == before


def test_confirmed_clear_reports_the_count(log, monkeypatch):
    monkeypatch.setattr(session.Confirm, "ask", lambda *args, **kwargs: True)
    assert session.confirm_and_clear(Console(file=StringIO())) == 218
    assert session.load_session_logs() == []


@pytest.fixture
def dashboard(monkeypatch):
    events = pd.DataFrame([{
        "correlation_id": f"id-{state}-{n}", "run_id": "run-a", "batch_id": "batch-a", "case_id": f"QA-{n:02}",
        "family_id": "SQL Injection", "label": "malicious", "state": state, "verdict": "PASS", "validity": "VALID",
        "metric_cell": "TP_B", "method": "GET", "endpoint": "/", "client_status": 200, "disruptive_action": "none",
        "root_rule_id": 942100, "inbound_score": 5,
    } for state in ("Direct-to-App", "DetectionOnly", "Blocking") for n in range(30)])
    monkeypatch.syspath_prepend(str(DASHBOARD))
    import data_loader
    monkeypatch.setattr(data_loader, "load_dashboard_data", lambda *args, **kwargs: (events, False, None))
    yield lambda page: AppTest.from_file(str(DASHBOARD / "pages" / page), default_timeout=30).run()
    sys.modules.pop("data_loader", None)


def pick(app, label, value):
    next(s for s in app.selectbox if s.label == label).set_value(value)
    app.run()
    assert not app.exception
    return app


def test_dashboard_export_counts_all_filtered_rows_and_not_the_page(dashboard):
    app = pick(dashboard("2_Case_Explorer.py"), "Filter by Execution State", "Blocking")
    pick(app, "Cases per page:", 10)
    assert any("mode=Blocking" in c.value and "30 of 90 rows" in c.value for c in app.caption)


def test_evidence_page_does_not_replace_an_empty_result(dashboard):
    app = dashboard("3_Evidence_Viewer.py")
    assert any(s.label.startswith("Select Transaction") for s in app.selectbox)
    app.text_input[0].set_value("no such request")
    app.run()
    assert not app.exception
    assert any("0 of 90 transactions" in w.value for w in app.warning)
    assert not any(s.label.startswith("Select Transaction") for s in app.selectbox)
