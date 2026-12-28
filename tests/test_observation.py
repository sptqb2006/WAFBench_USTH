"""Contract tests only. Inputs here are fixtures, never live measurements."""

import json
from uuid import uuid4

import pytest
from rich.text import Text

from cli import session
from cli.observation import probe_row, reconcile, snapshot
from cli.report_pdf import compute_report_metrics
from cli.severity import format_severity
from telemetry import db
from telemetry.log_parser import parse_audit_record


def client(**overrides):
    row = dict(target="lab_express", state="Blocking", status_code=403, latency_ms=9.1,
               correlation_id=str(uuid4()), timestamp="2026-01-01 01:02:03")
    row.update(overrides)
    return row


def evidence(row, **overrides):
    audit = dict(correlation_id=row["correlation_id"], inbound_score=5, outbound_score=0,
                 disruptive_action="block", score_source="measured", found=True)
    audit.update(overrides)
    return audit


def test_late_records_preserve_counts_latency_and_exports(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "logs.json"))
    rows = [snapshot(client(), (5, 4)) for _ in range(50)]
    assert all(row["audit_status"] == "pending" and row["waf_action"] == "unknown" for row in rows)
    records = {r["correlation_id"]: evidence(r) for r in rows}
    reconcile(rows, lookup=lambda ids: {i: records[i] for i in ids[:47]})
    assert session.append_session_rows(rows) == 50
    summary = session.compute_session_metrics(rows)
    assert (summary["c_403"], summary["audit_coverage"], summary["flagged_ratio"],
            summary["score_unknown"], summary["br"]) == (50, "47/50", "47/47", 3, None)
    assert summary["audit_counts"] == {"matched": 47, "expired": 3}
    assert summary["action_block"] == 47
    csv = tmp_path / "before.csv"
    session.export_session_csv(str(csv))
    before = csv.read_bytes()
    assert session.refresh_session_audits(lambda ids: {i: records[i] for i in ids}) == 3
    assert session.refresh_session_audits(lambda _: pytest.fail("duplicate lookup")) == 0
    final = session.load_session_logs()
    assert [r["correlation_id"] for r in final] == list(records)
    assert all(r["latency_ms"] == 9.1 and r["audit_wait_ms"] >= 0 for r in final)
    assert session.compute_session_metrics(final)["audit_coverage"] == "50/50"
    assert csv.read_bytes() == before and compute_report_metrics(csv)["flagged_ratio"] == "47/47"
    with pytest.raises(FileExistsError):
        session.export_session_csv(str(csv))


def test_source_error_is_not_timeout(monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError("unavailable")
    monkeypatch.setattr(db, "_execute", unavailable)
    r = snapshot(client(), (5, 4))
    reconcile([r])
    assert r["audit_status"] == "source_error"
    assert r["waf_action"] == "unknown"
    reconcile([r], lookup=lambda _: {})
    assert r["audit_status"] == "expired"


@pytest.mark.parametrize("change", [
    {"correlation_id": None}, {"correlation_id": "wrong"}, {"waf_http_code": 200},
    {"matched_rule_ids": "malformed"},
])
def test_conflicts_never_confirm_a_block(change):
    raw = client()
    r = probe_row(raw, evidence(raw, **change), (5, 4))
    assert (r["waf_action"], r["audit_status"], r["inbound_score"]) == ("unknown", "source_error", None)


@pytest.mark.parametrize("raw", [client(state="Direct-to-App"), client(target="Website")])
def test_inapplicable_rows_do_not_query_audit(raw):
    r = snapshot(raw, (5, 4))
    reconcile([r], lookup=lambda _: pytest.fail("no local audit"))
    assert r["audit_status"] == "not_applicable"
    assert Text.from_markup(format_severity(r, 5)).plain == "N/A"
    assert session.compute_session_metrics([r])["flagged_ratio"] == "N/A"


@pytest.mark.parametrize("score,band", [
    (None, "UNKNOWN"), (0, "NORMAL"), (1, "WARNING"), (4, "WARNING"),
    (5, "CRITICAL"), (10, "CRITICAL"), (-1, "UNKNOWN"), ("nan", "UNKNOWN"),
])
def test_measured_score_and_threshold_are_distinct_from_http(score, band):
    raw = client(status_code=200, state="DetectionOnly")
    row = probe_row(raw, evidence(raw, inbound_score=score, disruptive_action="allow"), (5, 4))
    assert Text.from_markup(format_severity(row, 15)).plain == band
    summary = session.compute_session_metrics([row], 15)
    assert summary["audit_matched"] == 1
    assert summary["http_200_unknown"] == int(band == "UNKNOWN")
    assert summary["http_200_waf_unflagged"] == int(band in ("NORMAL", "WARNING"))


def test_outbound_limit_is_separate():
    raw = client()
    row = probe_row(raw, evidence(raw, inbound_score=1, outbound_score=4), (5, 4))
    result = session.compute_session_metrics([row])
    assert (result["flagged_ratio"], result["outbound_ratio"], result["either_hits"]) == ("0/1", "1/1", 1)


def test_missing_threshold_is_not_replaced_with_current_value():
    legacy = client(anomaly_score=8, waf_action="block")
    result = session.compute_session_metrics([legacy], 5)
    assert result["legacy_count"] == 1 and result["score_unknown"] == 1
    assert result["action_block"] == 0


def test_403_allow_and_no_oracle():
    raw = client(state="DetectionOnly", metric_cell="TP_B")
    r = probe_row(raw, evidence(raw, disruptive_action="allow"), (5, 4))
    assert r["http_status"] == 403 and r["waf_action"] == "allow" and r["metric_cell"] is None


def test_parser_source_and_zero_preserved():
    def parse(messages):
        return parse_audit_record(json.dumps({"transaction": {"messages": messages}}))
    rule = {"message": "notice", "details": {"ruleId": "942100", "severity": "2"}}
    assert parse([rule])["score_source"] == "estimated"
    zero = parse([rule, {"message": "Total Score: 0", "details": {"ruleId": "949110"}}])
    assert (zero["inbound_score"], zero["score_source"]) == (0, "measured")
    outbound = parse([{"message": "Total Score: 4", "details": {"ruleId": "959100"}}])
    assert (outbound["outbound_score"], outbound["outbound_score_source"]) == (4, "measured")
    missing = parse_audit_record(json.dumps({"transaction": {"request": {}}}))
    assert (missing["inbound_score"], missing["score_source"]) == (None, "unknown")


def test_refresh_does_not_restore_cleared_session(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "log.json"))
    row = snapshot(client(), (5, 4))
    session.append_session_rows([row])

    def late(ids):
        session.clear_session_logs()
        return {ids[0]: evidence(row)}

    assert session.refresh_session_audits(late) == 0
    assert session.load_session_logs() == []


def test_legacy_review_does_not_assign_new_threshold_or_mutate_history():
    row = client(anomaly_score=5, waf_action="block")
    original = dict(row)
    reviewed = session.review_session([row], lookup=lambda ids: {ids[0]: evidence(row)})
    metrics = session.compute_session_metrics(reviewed, 10)
    assert (metrics["audit_coverage"], metrics["flagged_ratio"], metrics["action_block"]) == ("1/1", "N/A", 1)
    assert row == original


def test_mixed_limits_survive_csv_and_pdf_metrics(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "SESSION_FILE", str(tmp_path / "logs.json"))
    a, b = client(), client()
    session.append_session_rows([probe_row(a, evidence(a), (5, 4)), probe_row(b, evidence(b), (10, 4))])
    path, _ = session.export_session_csv(str(tmp_path / "session.csv"))
    m = compute_report_metrics(path, 2)
    assert (m["threshold_label"], m["flagged_ratio"]) == ("5/10", "1/2")
    assert sum(b["flagged"] for b in m["buckets"]) == 1


def test_mode_conflict_rejects_metric_cell():
    raw = client(backend_effect=False, metric_cell="TP_B", validity="VALID")
    reviewed = probe_row(raw, evidence(raw, waf_engine_mode="DetectionOnly"), (5, 4))
    assert reviewed["audit_reason"] == "mode_mismatch"
    assert reviewed["metric_cell"] is None and reviewed["waf_action"] == "unknown"


def test_missing_audit_and_http_500():
    r = probe_row(client(status_code=500), {"found": False}, (5, 4))
    assert r["validity"] == "E_HEALTH" and r["verdict"] == "INVALID"
    assert r["waf_action"] == "unknown" and r["metric_cell"] is None
