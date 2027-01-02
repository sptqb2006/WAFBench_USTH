"""Offline decision checks. No request bodies, network traffic or database."""

from uuid import UUID

import pytest

from runner import report, sync
from runner.oracle import validity_oracle
from telemetry import correlation, stage4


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
    result = decision(client, audit, False)
    assert result["validity"] == "E_CORRELATION"
    assert result["verdict"] == "INVALID"
    assert result["metric_cell"] is None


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


def test_telemetry_also_requires_direct(no_direct):
    correlation.apply_baseline_gate([no_direct])
    assert (no_direct["validity"], no_direct["metric_cell"]) == ("I_BASELINE_CONFLICT", None)


# --- G3.1 Decision Table (D01-D09), Purity & DB Round-Trip Tests ---


def test_g31_d01_missing_client_uuid_is_rejected(client, audit):
    client["correlation_id"] = ""
    res = stage4.correlate_event(
        client, audit, {"backend_effect": False}, "Blocking", inbound_threshold=5, outbound_threshold=4
    )
    assert (res["validity"], res["verdict"], res["metric_cell"]) == ("E_CORRELATION", "INVALID", None)


def test_g31_d02_empty_audit_uuid_rejected_even_on_403(client, audit):
    audit["correlation_id"] = "   "
    res = stage4.correlate_event(
        client, audit, {"backend_effect": False, "correlation_id": client["correlation_id"]},
        "Blocking", inbound_threshold=5, outbound_threshold=4,
    )
    assert (res["validity"], res["verdict"], res["metric_cell"]) == ("E_CORRELATION", "INVALID", None)
    assert res["ruleset_version"] == stage4.RULESET_VERSION


def test_g31_d03_connection_error_vs_5xx_distinguished(client, audit):
    no_resp = dict(client, client_status=None)
    res_conn = stage4.correlate_event(no_resp, None, {"backend_effect": False}, "Blocking", 5, 4)
    assert (res_conn["validity"], res_conn["verdict"], res_conn["http_status"]) == ("E_HEALTH", "INVALID", None)
    assert "connection" in res_conn["invalid_reason"].lower() or "no http response" in res_conn["invalid_reason"].lower()

    srv_err = dict(client, client_status=503)
    res_5xx = stage4.correlate_event(srv_err, audit, {"backend_effect": False}, "Blocking", 5, 4)
    assert (res_5xx["validity"], res_5xx["verdict"], res_5xx["http_status"]) == ("E_HEALTH", "INVALID", 503)
    assert "503" in res_5xx["invalid_reason"]


def test_g31_d05_audit_and_client_http_status_differ(client, audit):
    audit["waf_http_code"] = 200
    res = stage4.correlate_event(
        client, audit, {"backend_effect": False, "correlation_id": client["correlation_id"]},
        "Blocking", inbound_threshold=5, outbound_threshold=4,
    )
    assert (res["validity"], res["verdict"], res["metric_cell"]) == ("E_CORRELATION", "INVALID", None)
    assert res["http_status"] == 403
    assert res["audit_status"] == 200


def test_g31_d06_mode_mismatch_returns_e_mode(client, audit):
    audit["waf_engine_mode"] = "DetectionOnly"
    res = stage4.correlate_event(
        client, audit, {"backend_effect": False, "correlation_id": client["correlation_id"]},
        "Blocking", inbound_threshold=5, outbound_threshold=4,
    )
    assert (res["validity"], res["verdict"], res["metric_cell"]) == ("E_MODE", "INVALID", None)


def test_g31_secondary_reasons_captured_in_priority_order(client, audit):
    del audit["correlation_id"]
    audit["waf_engine_mode"] = "DetectionOnly"
    res = stage4.correlate_event(
        client, audit, {"backend_effect": None}, "Blocking", inbound_threshold=5, outbound_threshold=4
    )
    assert res["validity"] == "E_CORRELATION"
    assert any("E_MODE" in r for r in res["secondary_reasons"])
    assert any("I_ORACLE" in r for r in res["secondary_reasons"])


def test_g31_null_score_distinct_from_zero_and_pure_thresholds(client, audit, monkeypatch):
    # Stage 4 must ignore live env threshold changes and preserve None vs 0.
    monkeypatch.setenv("CRS_INBOUND_ANOMALY_THRESHOLD", "1")
    audit_no_score = dict(audit, inbound_score=None)
    assert stage4.is_detected(audit_no_score, inbound_threshold=5, outbound_threshold=4) is False
    res_null = stage4.correlate_event(
        dict(client, client_status=200),
        dict(audit_no_score, waf_http_code=200, waf_engine_mode="DetectionOnly", disruptive_action="allow"),
        {"backend_effect": True, "correlation_id": client["correlation_id"]},
        "DetectionOnly",
        inbound_threshold=5,
        outbound_threshold=4,
    )
    assert res_null["inbound_score"] is None
    assert res_null["outbound_score"] is None
    assert res_null["score_source"] == "none"
    assert res_null["detected"] is False
    assert res_null["metric_cell"] == "FN_D"

    audit_zero = dict(audit, inbound_score=0, waf_http_code=200, waf_engine_mode="DetectionOnly", disruptive_action="allow")
    res_zero = stage4.correlate_event(
        dict(client, client_status=200),
        audit_zero,
        {"backend_effect": True, "correlation_id": client["correlation_id"]},
        "DetectionOnly",
        inbound_threshold=5,
        outbound_threshold=4,
    )
    assert res_zero["inbound_score"] == 0
    assert res_zero["score_source"] == "waf_audit"
    assert res_zero["detected"] is False


def test_g31_parity_across_stage4_correlation_and_validity_oracle(client, audit):
    res_stage4 = stage4.correlate_event(
        client, audit, {"backend_effect": False, "correlation_id": client["correlation_id"]},
        "Blocking", inbound_threshold=5, outbound_threshold=4,
    )
    res_corr = correlation.correlate_event(
        client, audit, {"backend_effect": False, "correlation_id": client["correlation_id"]},
        "Blocking", inbound_threshold=5, outbound_threshold=4,
    )
    assert res_stage4 == res_corr

    # Missing audit UUID rejected consistently by runner.oracle.validity_oracle too
    bad_audit = dict(audit)
    del bad_audit["correlation_id"]
    pre = {"health_ok": True, "fixture_verified": True, "mode_verified": True, "seen_by_app": False}
    code, ok, _ = validity_oracle.classify_validity(
        pre, {"success": True, "status_code": 403, "correlation_id": client["correlation_id"]}, bad_audit, "Blocking"
    )
    assert (code, ok) == ("E_CORRELATION", False)


def test_g31_db_roundtrip_preserves_nulls_and_thresholds(client, audit):
    # Simulate runner CSV row -> sync._prepare_row_tuple -> DB row -> correlation.correlate_row
    row_dict = {
        "batch_id": "b1",
        "run_id": "r1",
        "case_id": "SQLI-001",
        "family": "SQL Injection",
        "label": "malicious",
        "state": "DetectionOnly",
        "repetition": 1,
        "correlation_id": client["correlation_id"],
        "method": "POST",
        "endpoint": "/login",
        "client_status": 200,
        "latency_ms": 4.2,
        "request_sha256": "abc",
        "matched_rule_ids": "",
        "anomaly_score": None,
        "outbound_score": None,
        "score_source": "none",
        "inbound_threshold": 5,
        "outbound_threshold": 4,
        "disruptive_action": "allow",
        "waf_engine_mode": "DetectionOnly",
        "waf_http_code": 200,
        "waf_detected": False,
        "app_received": True,
        "backend_effect": True,
        "oracle_observation": "unauthorized_session",
        "validity": "VALID",
        "invalid_reason": None,
        "metric_cell": "FN_D",
        "ruleset_version": stage4.RULESET_VERSION,
        "secondary_reasons": [],
    }
    tup = sync._prepare_row_tuple(row_dict)
    # Indices 15 & 16 are inbound_score & outbound_score — must remain None, never 0
    assert tup[15] is None
    assert tup[16] is None
    assert tup[17] == "none"
    assert tup[18] == 5
    assert tup[19] == 4
    assert tup[31] == stage4.RULESET_VERSION
    assert tup[32] == "[]"

    # Re-correlate from DB-like joined row using recorded thresholds (not live env)
    db_row = {
        "correlation_id": client["correlation_id"],
        "label": "malicious",
        "state": "DetectionOnly",
        "client_status": 200,
        "validity": "VALID",
        "invalid_reason": None,
        "app_received": True,
        "backend_effect": True,
        "oracle_observation": "unauthorized_session",
        "inbound_threshold": 5,
        "outbound_threshold": 4,
        "ruleset_version": stage4.RULESET_VERSION,
        "correlated_at": None,
        "waf_parsed": {
            "found": True,
            "correlation_id": client["correlation_id"],
            "waf_engine_mode": "DetectionOnly",
            "waf_http_code": 200,
            "disruptive_action": "allow",
            "inbound_score": None,
            "outbound_score": None,
            "matched_rule_ids": [],
        },
    }
    recomputed = correlation.correlate_row(db_row)
    assert recomputed["inbound_score"] is None
    assert recomputed["validity"] == "VALID"
    assert recomputed["metric_cell"] == "FN_D"
    assert recomputed["ruleset_version"] == stage4.RULESET_VERSION


# --- G3.2 Direct Baseline Gate, Repetition Policy & Holdout Separation Tests ---


def _mk_event(
    *,
    cid,
    case_id="SQLI-001",
    state="Blocking",
    label="malicious",
    rep=1,
    run_id="run-1",
    batch_id="batch-1",
    target_id="lab_express",
    profile="c0_baseline",
    validity="VALID",
    metric_cell="TP_B",
    backend_effect=False,
    client_status=403,
    request_sha256="hash-a",
    **extra,
):
    row = {
        "correlation_id": cid,
        "batch_id": batch_id,
        "run_id": run_id,
        "target_id": target_id,
        "profile": profile,
        "case_id": case_id,
        "state": state,
        "label": label,
        "repetition": rep,
        "validity": validity,
        "metric_cell": metric_cell,
        "backend_effect": backend_effect,
        "client_status": client_status,
        "request_sha256": request_sha256,
    }
    row.update(extra)
    return row


def test_g32_direct_from_another_run_never_satisfies_baseline():
    direct_run1 = _mk_event(
        cid="00000000-0000-4000-8000-000000000101",
        state="Direct-to-App",
        run_id="run-1",
        metric_cell="BASELINE",
        backend_effect=True,
        client_status=200,
    )
    block_run2 = _mk_event(
        cid="00000000-0000-4000-8000-000000000102",
        state="Blocking",
        run_id="run-2",
        metric_cell="TP_B",
        backend_effect=False,
        client_status=403,
    )
    changed = stage4.apply_baseline_gate([direct_run1, block_run2])
    assert len(changed) == 1
    assert block_run2["validity"] == "I_BASELINE_CONFLICT"
    assert block_run2["metric_cell"] is None


def test_g32_request_sha256_mismatch_fails_baseline():
    direct = _mk_event(
        cid="00000000-0000-4000-8000-000000000111",
        state="Direct-to-App",
        metric_cell="BASELINE",
        backend_effect=True,
        client_status=200,
        request_sha256="hash-direct",
    )
    block = _mk_event(
        cid="00000000-0000-4000-8000-000000000112",
        state="Blocking",
        metric_cell="TP_B",
        backend_effect=False,
        client_status=403,
        request_sha256="hash-different",
    )
    stage4.apply_baseline_gate([direct, block])
    assert block["validity"] == "I_BASELINE_CONFLICT"
    assert block["metric_cell"] is None


def test_g32_repetition_policy_3_of_3_rejects_incomplete_and_duplicate_reps():
    # Case A: complete 3/3 distinct valid reps -> eligible (1 case unit)
    case_a = [
        _mk_event(cid=f"00000000-0000-4000-8000-00000000020{r}", case_id="SQLI-A", rep=r, metric_cell="TP_B")
        for r in (1, 2, 3)
    ]
    # Case B: only 2/3 reps -> excluded (I_INCOMPLETE_REPS)
    case_b = [
        _mk_event(cid=f"00000000-0000-4000-8000-00000000021{r}", case_id="SQLI-B", rep=r, metric_cell="TP_B")
        for r in (1, 2)
    ]
    # Case C: 2 unique reps + 1 duplicate repetition index (rep=2 twice with different UUIDs) -> excluded (I_DUPLICATE_REP)
    case_c = [
        _mk_event(cid="00000000-0000-4000-8000-000000000221", case_id="SQLI-C", rep=1, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000222", case_id="SQLI-C", rep=2, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000223", case_id="SQLI-C", rep=2, metric_cell="TP_B"),
    ]

    agg = stage4.aggregate_metrics(case_a + case_b + case_c, required_reps=3)
    assert agg["unit"] == "case"
    assert agg["eligible_cases"] == 1
    assert agg["tp_b"] == 1
    assert agg["blocking_rate"] == 100.0
    assert agg["excluded_primary"]["I_INCOMPLETE_REPS"] == 1
    assert agg["excluded_primary"]["I_DUPLICATE_REP"] == 1


def test_g32_holdout_cases_separated_from_main_denominator():
    main_case = [
        _mk_event(cid=f"00000000-0000-4000-8000-00000000030{r}", case_id="SQLI-001", rep=r, metric_cell="TP_B")
        for r in (1, 2, 3)
    ]
    hold_case = [
        _mk_event(cid=f"00000000-0000-4000-8000-00000000031{r}", case_id="HOLD-SQLI-001", rep=r, metric_cell="TP_B")
        for r in (1, 2, 3)
    ]
    agg_without_hold = stage4.aggregate_metrics(main_case, required_reps=3)
    agg_with_hold = stage4.aggregate_metrics(main_case + hold_case, required_reps=3)

    assert agg_with_hold["denominators"]["br"] == agg_without_hold["denominators"]["br"] == 1
    assert agg_with_hold["cases_main"] == 1
    assert agg_with_hold["cases_holdout"] == 1
    assert agg_with_hold["regression_pass_rate"] == 100.0
    assert agg_with_hold["holdout_passed"] == 1
    assert agg_with_hold["holdout_total"] == 1


# --- G3.3 Case-Level KPI Parity, Operational Separation & Idempotency Tests ---


def test_g33_tp_b_and_fn_b_star_is_50pct_and_immune_to_burst_500_m1():
    c1 = _mk_event(cid="00000000-0000-4000-8000-000000000401", case_id="SQLI-001", metric_cell="TP_B")
    c2 = _mk_event(
        cid="00000000-0000-4000-8000-000000000402",
        case_id="SQLI-002",
        metric_cell="FN_B_STAR",
        backend_effect=True,
    )
    burst_row = _mk_event(
        cid="00000000-0000-4000-8000-000000000403",
        case_id="SQLI-003",
        metric_cell="TP_B",
        source="burst",
    )
    website_m1 = _mk_event(
        cid="00000000-0000-4000-8000-000000000404",
        case_id="SQLI-004",
        metric_cell="TP_B",
        target_id="Website",
        evidence_mode="M1_BLACKBOX",
    )
    err_500 = _mk_event(
        cid="00000000-0000-4000-8000-000000000405",
        case_id="SQLI-005",
        validity="E_HEALTH",
        metric_cell=None,
        client_status=500,
    )

    rows_all = [c1, c2, burst_row, website_m1, err_500]
    m_stage4 = stage4.aggregate_metrics(rows_all)
    m_corr = correlation.calculate_batch_metrics(rows_all)
    m_rep = report.calculate_metrics(rows_all)

    for m in (m_stage4, m_corr, m_rep):
        assert m["tp_b"] == 1
        assert m["fn_b_regular"] == 0
        assert m["fn_b_star"] == 1
        assert m["fn_b"] == 1
        assert m["blocking_rate"] == 50.0
        assert m["operational_excluded"] == 2
        assert m["denominators"]["br"] == 2


def test_g33_empty_group_is_none_and_zero_of_two_is_zero_pct():
    empty = stage4.aggregate_metrics([])
    assert empty["blocking_rate"] is None
    assert empty["detection_rate"] is None
    assert empty["blocking_fpr"] is None
    assert empty["regression_pass_rate"] is None

    two_misses = [
        _mk_event(cid="00000000-0000-4000-8000-000000000501", case_id="SQLI-001", metric_cell="FN_B", backend_effect=True, client_status=200),
        _mk_event(cid="00000000-0000-4000-8000-000000000502", case_id="SQLI-002", metric_cell="FN_B", backend_effect=True, client_status=200),
    ]
    m = stage4.aggregate_metrics(two_misses)
    assert m["tp_b"] == 0 and m["fn_b"] == 2
    assert m["blocking_rate"] == 0.0


def test_g33_idempotent_on_duplicate_uuid_reingestion():
    c1 = _mk_event(cid="00000000-0000-4000-8000-000000000601", case_id="SQLI-001", metric_cell="TP_B")
    c2 = _mk_event(cid="00000000-0000-4000-8000-000000000602", case_id="SQLI-002", metric_cell="FN_B", backend_effect=True, client_status=200)
    once = stage4.aggregate_metrics([c1, c2])
    twice = stage4.aggregate_metrics([c1, c2, dict(c1), dict(c2)])

    assert once["tp_b"] == twice["tp_b"] == 1
    assert once["fn_b"] == twice["fn_b"] == 1
    assert once["blocking_rate"] == twice["blocking_rate"] == 50.0
    assert twice["unique_requests"] == 2
    assert twice["duplicate_requests"] == 2


def test_g33_cross_layer_sync_tui_ablation_summarize_and_sync():
    from cli.ui import db_client
    from runner import ablation

    rows = [
        _mk_event(cid="00000000-0000-4000-8000-000000000701", case_id="SQLI-001", family="SQL Injection", metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000702", case_id="SQLI-002", family="SQL Injection", metric_cell="FN_B_STAR", backend_effect=True),
        _mk_event(cid="00000000-0000-4000-8000-000000000703", case_id="HOLD-SQLI-001", family="SQL Injection", metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000704", case_id="SQLI-003", family="SQL Injection", metric_cell="TP_B", source="burst"),
        _mk_event(cid="00000000-0000-4000-8000-000000000705", case_id="SQLI-004", family="SQL Injection", validity="E_HEALTH", metric_cell=None, client_status=500),
        _mk_event(cid="00000000-0000-4000-8000-000000000706", case_id="SQLI-005", family="SQL Injection", metric_cell="TP_B", target_id="Website", evidence_mode="M1_BLACKBOX"),
    ]

    s4 = stage4.aggregate_metrics(rows)
    tui_summary = db_client.compute_metrics_summary(rows)
    tui_fam = {r["family"]: r for r in db_client.compute_family_breakdown(rows)}
    rep_sum = [r for r in report.summarize(rows) if r["state"] == "Blocking" and r["family"] == "ALL"][0]
    abl_m3 = ablation.compute_four_tier_ablation(rows)[-1]
    sync_rpr = sync._compute_batch_rpr(rows)

    assert s4["blocking_rate"] == 50.0
    assert tui_summary["blocking_rate"] == 50.0
    assert tui_summary["tp_b"] == 1 and tui_summary["fn_b"] == 1
    assert tui_fam["SQL Injection"]["br"] == "50.0%"
    assert rep_sum["TP"] == 1 and rep_sum["FN"] == 1 and rep_sum["rate"] == 50.0
    assert abl_m3["blocking_or_obr_pct"] == 50.0 and abl_m3["fn_b_star_caught"] == 1
    assert sync_rpr == 100.0


def test_g31_secondary_reasons_csv_roundtrip_is_valid_jsonb(tmp_path):
    import json
    from runner import csv_utils

    row = {
        "batch_id": "b1", "run_id": "r1", "case_id": "SQLI-001", "family": "SQL Injection",
        "label": "malicious", "state": "Blocking", "repetition": 1,
        "correlation_id": "00000000-0000-4000-8000-000000000801",
        "client_status": 403, "validity": "E_CORRELATION", "metric_cell": None,
        "secondary_reasons": ["E_MODE: mismatch", "I_ORACLE: unknown"],
    }
    csv_path = tmp_path / "sec.csv"
    csv_utils.write_csv_records(str(csv_path), [row])
    read_back = csv_utils.read_csv_records(str(csv_path), empty_as_none=True)
    tup = sync._prepare_row_tuple(read_back[0])
    parsed = json.loads(tup[-1])
    assert parsed == ["E_MODE: mismatch", "I_ORACLE: unknown"]


def test_g31_classify_validity_d05_before_unattributed(client, audit):
    audit["waf_http_code"] = 200
    pre = {"health_ok": True, "fixture_verified": True, "mode_verified": True, "seen_by_app": True}
    code, ok, _ = stage4.classify_validity(
        pre, {"success": True, "status_code": 403, "correlation_id": client["correlation_id"]}, audit, "Blocking"
    )
    assert (code, ok) == ("E_CORRELATION", False)


def test_g32_duplicate_rep_index_even_when_distinct_reps_meet_required():
    reps_with_dup = [
        _mk_event(cid="00000000-0000-4000-8000-000000000901", case_id="SQLI-DUP", rep=1, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000902", case_id="SQLI-DUP", rep=2, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000903", case_id="SQLI-DUP", rep=3, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000904", case_id="SQLI-DUP", rep=3, metric_cell="TP_B"),
    ]
    agg = stage4.aggregate_metrics(reps_with_dup, required_reps=3)
    assert agg["eligible_cases"] == 0
    assert agg["blocking_rate"] is None
    assert agg["excluded_primary"]["I_DUPLICATE_REP"] == 1


def test_g31_d05_takes_precedence_over_d06_and_preserves_secondary(client, audit):
    audit["waf_http_code"] = 200
    audit["waf_engine_mode"] = "DetectionOnly"
    res = stage4.correlate_event(
        client, audit, {"backend_effect": False, "correlation_id": client["correlation_id"]},
        "Blocking", inbound_threshold=5, outbound_threshold=4,
    )
    assert (res["validity"], res["verdict"], res["metric_cell"]) == ("E_CORRELATION", "INVALID", None)
    assert any(r.startswith("E_MODE:") for r in res["secondary_reasons"])

    pre = {"health_ok": True, "fixture_verified": True, "mode_verified": True, "seen_by_app": True}
    code, ok, _ = stage4.classify_validity(
        pre, {"success": True, "status_code": 403, "correlation_id": client["correlation_id"]}, audit, "Blocking"
    )
    assert (code, ok) == ("E_CORRELATION", False)


def test_g31_null_preservation_and_family_id_fallback_in_sync():
    row = {
        "batch_id": "b1", "run_id": "r1", "case_id": "SQLI-NULL", "family_id": "SQLi",
        "label": "malicious", "state": "Blocking", "repetition": 1,
        "correlation_id": "00000000-0000-4000-8000-000000000910",
        "client_status": 403, "inbound_score": None, "outbound_score": None,
        "inbound_threshold": 5, "outbound_threshold": 4,
        "backend_effect": None, "validity": "I_ORACLE", "metric_cell": None,
        "ruleset_version": stage4.RULESET_VERSION, "secondary_reasons": [],
    }
    tup = sync._prepare_row_tuple(row)
    assert tup[3] == "SQLi"
    assert tup[15] is None  # inbound_score stays NULL, never 0
    assert tup[16] is None  # outbound_score stays NULL, never 0
    assert tup[17] == "none"  # score_source
    assert tup[18] == 5 and tup[19] == 4
    assert tup[25] is None  # backend_effect stays NULL, never False
    assert tup[30] is None  # metric_cell stays NULL
    assert tup[31] == stage4.RULESET_VERSION
    assert tup[32] == "[]"


def test_g32_holdout_respects_required_reps_and_never_alters_main():
    rows = [
        # Main case with 3/3 valid Blocking reps -> 1 TP_B
        _mk_event(cid="00000000-0000-4000-8000-000000000921", case_id="SQLI-001", rep=1, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000922", case_id="SQLI-001", rep=2, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000923", case_id="SQLI-001", rep=3, metric_cell="TP_B"),
        # Holdout case 1 with 3/3 valid Blocking reps -> eligible PASS
        _mk_event(cid="00000000-0000-4000-8000-000000000924", case_id="HOLD-SQLI-001", rep=1, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000925", case_id="HOLD-SQLI-001", rep=2, metric_cell="TP_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000926", case_id="HOLD-SQLI-001", rep=3, metric_cell="TP_B"),
        # Holdout case 2 with only 2/3 reps -> excluded from Holdout RPR
        _mk_event(cid="00000000-0000-4000-8000-000000000927", case_id="HOLD-SQLI-002", rep=1, metric_cell="FN_B"),
        _mk_event(cid="00000000-0000-4000-8000-000000000928", case_id="HOLD-SQLI-002", rep=2, metric_cell="FN_B"),
    ]
    agg = stage4.aggregate_metrics(rows, required_reps=3)
    assert agg["eligible_cases"] == 1
    assert agg["blocking_rate"] == 100.0
    assert agg["holdout_total"] == 1
    assert agg["holdout_passed"] == 1
    assert agg["regression_pass_rate"] == 100.0
