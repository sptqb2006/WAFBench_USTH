#!/usr/bin/env python3
"""
WAFBench Correlation Engine (Stage 3) & Classification Function (Stage 4)
Joins the three evidence tiers on X-Request-ID and assigns validity, verdict and metric cell.
Conforming to Table 4.3 (Normalized Events), Table 4.6 (Evaluation Metrics)
and Table 5.2 (Metric Classification Matrix).

Serves as the single canonical source of truth for detection, validity,
and metric-cell classification across both telemetry and runner.
"""

import os
import sys
from typing import Optional, Dict, Any, Iterable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from env_loader import apply_dotenv_defaults
    apply_dotenv_defaults()
except ImportError:
    pass

try:
    from telemetry import stage4 as _stage4
except ImportError:
    import stage4 as _stage4

try:
    import db
except ImportError:
    db = None


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


INBOUND_THRESHOLD = _int_env("CRS_INBOUND_ANOMALY_THRESHOLD", 5)
OUTBOUND_THRESHOLD = _int_env("CRS_OUTBOUND_ANOMALY_THRESHOLD", 4)
CORRELATION_TIMEOUT_S = float(os.getenv("CORRELATION_TIMEOUT_S", "5"))

RULESET_VERSION = _stage4.RULESET_VERSION
WAF_STATES = _stage4.WAF_STATES
EXPECTED_ENGINE = _stage4.EXPECTED_ENGINE
METRIC_CELLS = _stage4.METRIC_CELLS
PASS_CELLS = _stage4.PASS_CELLS

confirmed_block = _stage4.confirmed_block
classify_validity = _stage4.classify_validity
assign_metric_cell = _stage4.assign_metric_cell
extract_score_fields = _stage4.extract_score_fields
baseline_ok = _stage4.baseline_ok
apply_baseline_gate = _stage4.apply_baseline_gate
mark_flaky = _stage4.mark_flaky
synchronized_exploitable_case_ids = _stage4.synchronized_exploitable_case_ids
evaluate_case_eligibility = _stage4.evaluate_case_eligibility
aggregate_metrics = _stage4.aggregate_metrics
wilson_ci_95 = _stage4.wilson_ci_95
summarize_by_family = _stage4.summarize_by_family
is_holdout_case = _stage4.is_holdout_case
is_operational_row = _stage4.is_operational_row
case_group_key = _stage4.case_group_key


def is_detected(
    waf_data: Optional[Dict[str, Any]],
    inbound_threshold: Optional[int] = None,
    outbound_threshold: Optional[int] = None,
) -> bool:
    """
    Delegates to pure telemetry.stage4.is_detected, filling module defaults only
    when callers omit explicit thresholds for backwards compatibility.
    """
    in_thresh = INBOUND_THRESHOLD if inbound_threshold is None else inbound_threshold
    out_thresh = OUTBOUND_THRESHOLD if outbound_threshold is None else outbound_threshold
    return _stage4.is_detected(
        waf_data,
        inbound_threshold=in_thresh,
        outbound_threshold=out_thresh,
    )


def correlate_event(
    client_data: Dict[str, Any],
    waf_data: Optional[Dict[str, Any]],
    oracle_data: Optional[Dict[str, Any]],
    state: str,
    inbound_threshold: Optional[int] = None,
    outbound_threshold: Optional[int] = None,
    ruleset_version: str = RULESET_VERSION,
) -> Dict[str, Any]:
    """
    Delegates to pure telemetry.stage4.correlate_event, filling module defaults
    only when callers omit explicit thresholds for backwards compatibility.
    """
    in_thresh = INBOUND_THRESHOLD if inbound_threshold is None else inbound_threshold
    out_thresh = OUTBOUND_THRESHOLD if outbound_threshold is None else outbound_threshold
    return _stage4.correlate_event(
        client_data,
        waf_data,
        oracle_data,
        state,
        inbound_threshold=in_thresh,
        outbound_threshold=out_thresh,
        ruleset_version=ruleset_version,
    )


def row_to_inputs(row: Dict[str, Any]) -> tuple:
    """Splits a joined normalized_events row into (client_data, waf_data, oracle_data, state)."""
    client = {
        "correlation_id": row.get("correlation_id"),
        "label": row.get("label"),
        "client_status": row.get("client_status"),
        "validity": row.get("runner_validity"),
        "invalid_reason": row.get("runner_invalid_reason"),
        "app_received": row.get("app_received"),
    }
    waf = row.get("waf_parsed") or None
    oracle = {"backend_effect": row.get("backend_effect"), "oracle_observation": row.get("oracle_observation")}
    return client, waf, oracle, row.get("state")


def correlate_row(row: Dict[str, Any]) -> Dict[str, Any]:
    if row.get("correlated_at") is None:
        row = dict(row, runner_validity=row.get("validity"), runner_invalid_reason=row.get("invalid_reason"))
    client, waf, oracle, state = row_to_inputs(row)
    in_thresh = row.get("inbound_threshold")
    out_thresh = row.get("outbound_threshold")
    if in_thresh is not None or out_thresh is not None:
        return _stage4.correlate_event(
            client,
            waf,
            oracle,
            state,
            inbound_threshold=in_thresh,
            outbound_threshold=out_thresh,
            ruleset_version=row.get("ruleset_version") or RULESET_VERSION,
        )
    return correlate_event(client, waf, oracle, state)


def correlate_and_save(
    client_data: Dict[str, Any],
    waf_data: Optional[Dict[str, Any]],
    oracle_data: Optional[Dict[str, Any]],
    state: str,
) -> Dict[str, Any]:
    result = correlate_event(client_data, waf_data, oracle_data, state)
    corr_id = result.get("correlation_id")
    if corr_id and db is not None:
        try:
            db.update_verdict(corr_id, result)
        except Exception as e:
            print(f"[!] Warning: Could not commit verdict to database: {e}")
    return result


def _copy_staged_telemetry(row: Dict[str, Any]) -> None:
    staged = row.get("waf_parsed")
    if staged and row.get("raw_log_ref") != staged.get("raw_log_ref"):
        db.update_waf_telemetry(row["correlation_id"], staged)


def correlate_one(correlation_id: str) -> Optional[Dict[str, Any]]:
    row = db.fetch_joined_event(correlation_id)
    if not row:
        return None
    _copy_staged_telemetry(row)
    result = correlate_row(row)
    db.update_verdict(correlation_id, result)
    return result


def run_correlation_pass(timeout_s: Optional[float] = None, limit: int = 500) -> int:
    if timeout_s is None:
        timeout_s = CORRELATION_TIMEOUT_S
    done = 0
    for row in db.fetch_ready_events(timeout_s, limit):
        _copy_staged_telemetry(row)
        result = correlate_row(row)
        if db.update_verdict(row["correlation_id"], result):
            done += 1
    return done


def calculate_batch_metrics(
    events: Iterable[Dict[str, Any]],
    batch_id: str = "batch_default",
    config_revision: str = "C0",
    required_reps: Optional[int] = None,
    require_direct: bool = False,
) -> Dict[str, Any]:
    return _stage4.aggregate_metrics(
        events,
        batch_id=batch_id,
        config_revision=config_revision,
        required_reps=required_reps,
        require_direct=require_direct,
    )


def finalize_batch(batch_id: str, config_revision: str = "C0") -> Dict[str, Any]:
    run_correlation_pass(timeout_s=0, limit=100000)
    events = db.fetch_batch_events(batch_id)
    for e in apply_baseline_gate(events):
        db.update_verdict(e["correlation_id"], e)
    metrics = calculate_batch_metrics(events, batch_id, config_revision)
    db.save_batch_metrics(metrics)
    return metrics


def _waf(rule_ids, inbound=0, engine="DetectionOnly", action="allow", outbound=0):
    return {"waf_txn_id": "tx", "matched_rule_ids": rule_ids, "inbound_score": inbound,
            "outbound_score": outbound, "waf_engine_mode": engine, "disruptive_action": action}


def run_correlation_test_suite():
    print("=" * 78)
    print("       WAFBench Correlation Engine Test Suite (Table 5.2)")
    print("=" * 78)

    B = "Blocking"
    D = "DetectionOnly"
    sqli_block = _waf([942100, 949110], 10, "Enabled", "block")
    cases = [
        ("SQLi blocked", {"label": "malicious", "client_status": 403}, sqli_block, False, B, "TP_B", "VALID"),
        ("SQLi bypass, no audit record", {"label": "malicious", "client_status": 200}, None, True, B, None, "E_CORRELATION"),
        ("Detected but not blocked (custom rule, 200)", {"label": "malicious", "client_status": 200},
         _waf([1000001], 5, "Enabled"), True, B, "FN_B", "VALID"),
        ("XSS detected in DetectionOnly", {"label": "malicious", "client_status": 200},
         _waf([941100, 949110], 15), True, D, "TP_D", "VALID"),
        ("Score below threshold is not detection", {"label": "malicious", "client_status": 200},
         _waf([920350], 3), True, D, "FN_D", "VALID"),
        ("Benign false alarm (DetectionOnly)", {"label": "benign", "client_status": 200},
         _waf([942100, 949110], 5), False, D, "FP_D", "VALID"),
        ("Benign blocked (Blocking)", {"label": "benign", "client_status": 403},
         _waf([942100, 949110], 5, "Enabled", "block"), False, B, "FP_B", "VALID"),
        ("Benign clean, no audit record (RelevantOnly)", {"label": "benign", "client_status": 200},
         None, False, B, None, "E_CORRELATION"),
        ("Benign clean, edge label", {"label": "edge", "client_status": 500}, None, False, D, None, "E_HEALTH"),
        ("403 without WAF evidence", {"label": "malicious", "client_status": 403}, None, False, B, None, "I_UNATTRIBUTED"),
        ("Audit record from the wrong engine", {"label": "malicious", "client_status": 200},
         _waf([942100, 949110], 10, "DetectionOnly"), False, B, None, "E_MODE"),
        ("Seen by neither WAF nor app", {"label": "benign", "client_status": 200, "app_received": False},
         None, False, D, None, "E_CORRELATION"),
        ("Runner fixture failure is kept", {"label": "malicious", "client_status": 200, "validity": "E_FIXTURE",
         "invalid_reason": "fixture mismatch"}, sqli_block, True, D, None, "E_FIXTURE"),
        ("No HTTP response", {"label": "benign", "client_status": None}, None, False, D, None, "E_HEALTH"),
        ("Baseline: attack works without WAF", {"label": "malicious", "client_status": 200},
         None, True, "Direct-to-App", "BASELINE", "VALID"),
        ("Baseline: attack has no effect", {"label": "malicious", "client_status": 200},
         None, False, "Direct-to-App", None, "I_BASELINE_CONFLICT"),
    ]

    print(f"{'Scenario':<46} | {'State':<13} | {'Cell':<8} | Validity")
    print("-" * 78)
    results = []
    for i, (name, client, waf, effect, state, cell, validity) in enumerate(cases):
        client = dict(client, correlation_id=f"c-{i:03d}")
        if waf:
            waf = dict(waf, waf_http_code=client["client_status"], correlation_id=client["correlation_id"])
        res = correlate_event(client, waf, {"backend_effect": effect}, state)
        res["batch_id"], res["case_id"] = "b1", f"CASE-{i:03d}"
        results.append(res)
        ok = res["metric_cell"] == cell and res["validity"] == validity
        print(f"{name:<46} | {state:<13} | {str(res['metric_cell']):<8} | {res['validity']} {'[OK]' if ok else '[FAIL]'}")
        assert ok, f"{name}: got {res['metric_cell']}/{res['validity']}, expected {cell}/{validity}"

    missing_id = correlate_event({"label": "benign", "client_status": 200}, None, None, D)
    assert missing_id["validity"] == "E_CORRELATION"

    gate_rows = [
        {"batch_id": "b2", "case_id": "X", "state": "Direct-to-App", "validity": "I_BASELINE_CONFLICT",
         "invalid_reason": "no effect", "correlation_id": "g1"},
        {"batch_id": "b2", "case_id": "X", "state": D, "validity": "VALID", "metric_cell": "FN_D", "correlation_id": "g2"},
        {"batch_id": "b2", "case_id": "Y", "state": "Direct-to-App", "validity": "VALID", "correlation_id": "g3"},
        {"batch_id": "b2", "case_id": "Y", "state": D, "validity": "VALID", "metric_cell": "TP_D", "correlation_id": "g4"},
    ]
    changed = apply_baseline_gate(gate_rows)
    assert [r["correlation_id"] for r in changed] == ["g2"]
    assert gate_rows[1]["validity"] == "I_BASELINE_CONFLICT" and gate_rows[1]["metric_cell"] is None
    assert gate_rows[3]["metric_cell"] == "TP_D"
    assert (("b2", "Y")) in synchronized_exploitable_case_ids(gate_rows)
    assert (("b2", "X")) not in synchronized_exploitable_case_ids(gate_rows)
    print("Baseline Gate propagates a failed baseline to the case's gateway runs [OK]")

    exploitable_rows = [
        {"batch_id": "b3", "case_id": "Z", "state": "Direct-to-App", "label": "malicious",
         "backend_effect": False, "validity": "VALID", "correlation_id": "z1"},
        {"batch_id": "b3", "case_id": "Z", "state": D, "label": "malicious",
         "validity": "VALID", "metric_cell": "FN_D", "correlation_id": "z2"},
        {"batch_id": "b3", "case_id": "W", "state": "Direct-to-App", "label": "malicious",
         "backend_effect": True, "validity": "VALID", "correlation_id": "z3"},
        {"batch_id": "b3", "case_id": "W", "state": B, "label": "malicious",
         "validity": "VALID", "metric_cell": "TP_B", "correlation_id": "z4"},
    ]
    changed2 = apply_baseline_gate(exploitable_rows)
    assert [r["correlation_id"] for r in changed2] == ["z2"]
    assert exploitable_rows[1]["validity"] == "I_BASELINE_CONFLICT"
    assert exploitable_rows[3]["metric_cell"] == "TP_B"
    assert synchronized_exploitable_case_ids(exploitable_rows) == {("b3", "W")}
    print("Baseline Gate synchronizes exploitability (backend_effect) across all modes [OK]")

    m = calculate_batch_metrics(results, "batch_verify_001")
    print("-" * 78)
    print(f"  attempted {m['total_attempted']}, evaluable {m['total_evaluable']}, "
          f"invalid {m['total_invalid']}, inconclusive {m['total_inconclusive']}")
    print(f"  DR {m['detection_rate']}%  BR {m['blocking_rate']}%  "
          f"FPR_D {m['detection_fpr']}%  FPR_B {m['blocking_fpr']}%")
    assert (m["tp_d"], m["fn_d"], m["fp_d"], m["tn_d"]) == (1, 1, 1, 0)
    assert (m["tp_b"], m["fn_b"], m["fp_b"], m["tn_b"]) == (1, 1, 1, 0)
    assert m["detection_rate"] == 50.0 and m["blocking_rate"] == 50.0
    print("=" * 78)
    print("[SUCCESS] Classification Function and metrics verified")
    print("=" * 78)


if __name__ == "__main__":
    if "--finalize" in sys.argv:
        idx = sys.argv.index("--finalize")
        batch = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else None
        if not batch:
            sys.exit("Usage: python correlation.py --finalize <batch_id> [--config C0|C1]")
        revision = sys.argv[sys.argv.index("--config") + 1] if "--config" in sys.argv else "C0"
        db.ensure_schema()
        print(finalize_batch(batch, revision))
    elif "--pass" in sys.argv:
        db.ensure_schema()
        print(f"[+] Classified {run_correlation_pass()} pending rows")
    else:
        run_correlation_test_suite()
