"""Offline decision checks. No request bodies, network traffic or database."""

from uuid import UUID

import pytest

from runner import report
from telemetry import correlation


@pytest.fixture
def client(rows):
    return {"correlation_id": rows[2]["correlation_id"], "client_status": 403, "label": "malicious"}


@pytest.fixture
def audit(client):
    return {
        "found": True,
        "correlation_id": client["correlation_id"],
        "waf_engine_mode": "Enabled",
        "waf_http_code": 403,
        "disruptive_action": "block",
        "inbound_score": 5,
        "matched_rule_ids": [920350],
    }


def decision(client, audit, effect, state="Blocking"):
    return correlation.correlate_event(
        client, audit, {"backend_effect": effect, "correlation_id": client["correlation_id"]},
        state, inbound_threshold=5, outbound_threshold=4,
    )


def test_synthetic_ids_are_distinct_v4(rows):
    ids = {UUID(r["correlation_id"]) for r in rows}
    assert len(rows) == len(ids) == 4
    assert all(cid.version == 4 for cid in ids)


@pytest.mark.parametrize("audit_record", [None, {"found": False}], ids=["absent", "not-found"])
def test_403_without_audit_is_inconclusive(client, audit_record):
    result = decision(client, audit_record, False)
    assert result["validity"] == "I_UNATTRIBUTED"
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["metric_cell"] is None


@pytest.mark.parametrize("state", ["Direct-to-App", "DetectionOnly", "Blocking"])
def test_server_error_cannot_be_scored(rows, client, audit, state):
    client["client_status"] = rows[3]["status_code"]
    audit["waf_http_code"] = 500
    result = decision(client, None if state == "Direct-to-App" else audit, False, state)
    assert result["validity"] == "E_HEALTH"
    assert result["verdict"] == "INVALID"
    assert result["metric_cell"] is None


def test_conflicting_audit_id_is_rejected(rows, client, audit):
    audit["correlation_id"] = rows[0]["correlation_id"]
    assert decision(client, audit, False)["validity"] == "E_CORRELATION"


def test_missing_audit_id_is_rejected(client, audit):
    del audit["correlation_id"]
    assert decision(client, audit, False)["validity"] == "E_CORRELATION"


@pytest.mark.parametrize(
    "effect,validity,verdict,cell",
    [(None, "I_ORACLE", "INCONCLUSIVE", None), (False, "VALID", "PASS", "TP_B"),
     (True, "VALID", "FAIL", "FN_B_STAR")],
)
def test_per_observation_backend_outcome(client, audit, effect, validity, verdict, cell):
    result = decision(client, audit, effect)
    assert (result["validity"], result["verdict"], result["metric_cell"]) == (validity, verdict, cell)


def test_blocking_miss_counted_once(client, audit):
    sample = [decision(client, audit, effect) for effect in (True, False)]
    for metrics in (report.calculate_metrics(sample), correlation.calculate_batch_metrics(sample)):
        assert metrics["tp_b"] == metrics["fn_b"] == 1
        assert metrics["blocking_rate"] == 50.0


@pytest.mark.parametrize("score,expected", [(0, False), (4, False), (5, True), (10, True)])
def test_threshold_is_inclusive(audit, score, expected):
    audit["inbound_score"] = score
    assert correlation.is_detected(audit, inbound_threshold=5, outbound_threshold=4) is expected


@pytest.fixture
def no_direct(client, audit):
    return dict(decision(client, audit, False), batch_id="batch-a", case_id="QA-01")


def test_runner_requires_direct(no_direct):
    cases = [{"case_id": no_direct["case_id"], "label": "malicious"}]
    report.apply_baseline_gate([no_direct], cases)
    assert no_direct["validity"] == "I_BASELINE_CONFLICT"
    assert no_direct["metric_cell"] is None


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="G0-02 / G3.2: missing Direct in telemetry")
def test_telemetry_also_requires_direct(no_direct):
    correlation.apply_baseline_gate([no_direct])
    assert (no_direct["validity"], no_direct["metric_cell"]) == ("I_BASELINE_CONFLICT", None)


@pytest.mark.parametrize("bad_id", [None, "", "bad", "00000000-0000-1000-8000-000000000001"])
def test_g31_invalid_client_uuid(client, audit, bad_id):
    client["correlation_id"] = bad_id
    result = decision(client, audit, False)
    assert (result["validity"], result["metric_cell"]) == ("E_CORRELATION", None)


@pytest.mark.parametrize("key,value,expected", [
    ("waf_http_code", 200, "E_CORRELATION"),
    ("waf_engine_mode", "DetectionOnly", "E_MODE"),
    ("waf_engine_mode", None, "E_MODE"),
    ("correlation_id", None, "E_CORRELATION"),
])
def test_g31_runner_and_telemetry_agree(client, audit, key, value, expected):
    audit[key] = value
    pre = {"health_ok": True, "fixture_verified": True, "mode_verified": True, "seen_by_app": False}
    capture = {**client, "success": True, "status_code": 403}
    old_adapter = correlation.classify_validity(pre, capture, audit, "Blocking")
    result = correlation.correlate_event(client, audit, {"correlation_id": client["correlation_id"],
                                                        "backend_effect": False}, "Blocking", 5, 4, preconditions=pre)
    assert old_adapter[:2] == (expected, False)
    assert (result["validity"], result["metric_cell"]) == (expected, None)


@pytest.mark.parametrize("oracle_id", [None, "different"])
def test_g31_oracle_identity_required(client, audit, oracle_id):
    result = correlation.correlate_event(client, audit, {"backend_effect": False, "correlation_id": oracle_id}, "Blocking")
    assert (result["validity"], result["metric_cell"]) == ("E_CORRELATION", None)


def test_g31_secondary_reasons_and_nulls(client, audit):
    audit.pop("correlation_id")
    audit["waf_engine_mode"] = "DetectionOnly"
    audit["inbound_score"] = None
    result = decision(client, audit, None)
    assert (result["validity"], result["verdict"], result["metric_cell"]) == ("E_CORRELATION", "INVALID", None)
    metadata = result["decision_metadata"]
    assert metadata["version"] == "g3.1-v1"
    assert metadata["client_status"] == 403
    assert metadata["inbound_score"] is None and metadata["audit_id"] is None
    assert {"E_MODE", "I_ORACLE"} <= {r["code"] for r in metadata["secondary_reasons"]}


def test_g31_adapter_no_audit_403(client):
    pre = {"health_ok": True, "fixture_verified": True, "mode_verified": True, "seen_by_app": False}
    capture = {**client, "success": True, "status_code": 403}
    assert correlation.classify_validity(pre, capture, None, "Blocking")[:2] == ("I_UNATTRIBUTED", False)


def test_g31_db_row_preserves_decision(client, audit):
    expected = decision(client, audit, False)
    row = dict(client, state="Blocking", waf_parsed=audit, backend_effect=False, validity="VALID",
               decision_metadata=expected["decision_metadata"])
    actual = correlation.correlate_row(row)
    assert actual == expected


def test_g31_legacy_db_no_capture_limits(client, audit):
    result = correlation.correlate_row(dict(client, state="Blocking", waf_parsed=audit,
                                            backend_effect=False, validity="VALID"))
    assert (result["validity"], result["metric_cell"]) == ("I_THRESHOLD", None)


def test_g31_lookup_preserves_malformed_identity(client, audit, monkeypatch):
    from runner import manager

    audit.pop("correlation_id")
    monkeypatch.setattr(manager.telemetry_db, "fetch_waf_audit_event", lambda *a, **kw: audit)
    evidence = manager.find_waf_evidence(client["correlation_id"], source="event_db", timeout=0)
    assert evidence["found"] and evidence["audit_status"] == "source_error"
    assert evidence["anomaly_score"] is None and not evidence["matched_rule_ids"]
    assert decision(client, evidence, False)["validity"] == "E_CORRELATION"
