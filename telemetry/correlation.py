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
from typing import Optional, Dict, Any, List, Iterable, Set
from uuid import UUID

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from env_loader import apply_dotenv_defaults
    apply_dotenv_defaults()
except ImportError:
    pass

from log_parser import is_valid_detection_rule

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

DECISION_VERSION = "g3.1-v1"

WAF_STATES = ("DetectionOnly", "Blocking")
EXPECTED_ENGINE = {"DetectionOnly": "DetectionOnly", "Blocking": "Enabled"}
METRIC_CELLS = ("TP_D", "FN_D", "FP_D", "TN_D", "TP_B", "FN_B", "FP_B", "TN_B")
PASS_CELLS = {"TP_D", "TN_D", "TP_B", "TN_B"}


def is_detected(
    waf_data: Optional[Dict[str, Any]],
    inbound_threshold: Optional[int] = None,
    outbound_threshold: Optional[int] = None,
) -> bool:
    """
    Determines whether the WAF flagged the request based on batch threshold metadata
    and presence of at least one valid (non-meta) detection rule ID.
    """
    if not waf_data:
        return False
    inbound_threshold = INBOUND_THRESHOLD if inbound_threshold is None else inbound_threshold
    outbound_threshold = OUTBOUND_THRESHOLD if outbound_threshold is None else outbound_threshold

    has_valid_rule = any(is_valid_detection_rule(r) for r in (waf_data.get("matched_rule_ids") or []))
    if not has_valid_rule:
        return False

    inbound_score = waf_data.get("inbound_score")
    if inbound_score is None:
        inbound_score = waf_data.get("anomaly_score")
    try:
        inbound_val = int(inbound_score or 0)
        outbound_val = int(waf_data.get("outbound_score") or 0)
    except (TypeError, ValueError, OverflowError):
        return False
    return inbound_val >= inbound_threshold or outbound_val >= outbound_threshold


def _valid_uuid(value):
    try:
        return isinstance(value, str) and UUID(value).version == 4 and str(UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def _evidence_issues(client, waf_data, state, preconditions=None, oracle=None):
    """Shared ordered checks. No I/O; missing audit differs from a malformed audit."""
    issues = []
    cid = client.get("correlation_id")
    status = client.get("client_status")
    waf = waf_data or {}
    present = bool(waf) and waf.get("found") is not False
    if not _valid_uuid(cid):
        issues.append(("E_CORRELATION", "Missing or invalid client UUIDv4"))
    if state in WAF_STATES and present and waf.get("correlation_id") != cid:
        issues.append(("E_CORRELATION", "Audit UUID missing or different from client"))
    if oracle is not None:
        oracle_id = oracle.get("correlation_id")
        if (oracle_id is not None or isinstance(oracle.get("backend_effect"), bool)) and oracle_id != cid:
            issues.append(("E_CORRELATION", "Oracle UUID missing or different from client"))
    if client.get("label") not in (None, "malicious", "benign", "edge") or state not in (*WAF_STATES, "Direct-to-App"):
        issues.append(("E_INPUT", "Unknown state or label"))
    if preconditions is not None:
        if not preconditions.get("health_ok"):
            issues.append(("E_HEALTH", preconditions.get("health_reason") or "Pre-flight health check failed"))
        if not preconditions.get("fixture_verified"):
            issues.append(("E_FIXTURE", preconditions.get("fixture_reason") or "Post-reset fixture assertion failed"))
        if state in WAF_STATES and not preconditions.get("mode_verified"):
            issues.append(("E_MODE", preconditions.get("mode_reason") or "WAF mode not verified"))
    if client.get("validity") and client["validity"] != "VALID":
        issues.append((client["validity"], client.get("invalid_reason") or "Runner precondition failed"))
    valid_status = type(status) is int and 100 <= status < 500
    if not valid_status:
        issues.append(("E_HEALTH", "No HTTP response" if status is None else "Invalid response or server error"))
    if state in WAF_STATES:
        if not present:
            issues.append(("I_UNATTRIBUTED" if status == 403 else "E_CORRELATION", "No audit record"))
        else:
            if waf.get("waf_engine_mode") != EXPECTED_ENGINE[state]:
                issues.append(("E_MODE", "Missing or mismatched engine"))
            if valid_status and waf.get("waf_http_code") != status:
                issues.append(("E_CORRELATION", "Audit and client status differ"))
            if valid_status and status == 403 and not confirmed_block(state, waf, {"status_code": status}):
                issues.append(("I_UNATTRIBUTED", "HTTP 403 without confirmed deny"))
            if valid_status and status != 403 and waf.get("disruptive_action") == "block":
                issues.append(("I_UNATTRIBUTED", "Audit action conflicts with response"))
    return issues


def classify_validity(preconditions: dict, client_res: dict, waf_data: Optional[dict], state: str) -> tuple:
    """Compatibility adapter for callers checking evidence before evaluating an oracle."""
    client = {"correlation_id": client_res.get("correlation_id"),
              "client_status": client_res.get("status_code") if client_res.get("success") else None}
    waf = dict(waf_data, detected=is_detected(waf_data)) if waf_data else None
    issues = _evidence_issues(client, waf, state, preconditions)
    return (issues[0][0], False, issues[0][1]) if issues else ("VALID", True, "All validation assertions satisfied")


def confirmed_block(state, waf, client):
    return (state == "Blocking" and client.get("status_code") == 403
            and waf.get("waf_engine_mode") == "Enabled" and waf.get("detected") is True
            and waf.get("disruptive_action") == "block" and waf.get("waf_http_code") == 403)


def assign_metric_cell(state, label, waf_data, client_res, backend_effect=None):
    """Return no cell for unverified outcomes. Use correlate_event for the reason."""
    waf = waf_data or {}
    malicious = label == "malicious"
    if label not in {"malicious", "benign", "edge"} or not isinstance(backend_effect, bool):
        return None
    if state == "Direct-to-App":
        return "BASELINE" if malicious == backend_effect else None
    if state not in WAF_STATES or waf.get("waf_engine_mode") != EXPECTED_ENGINE[state]:
        return None
    if client_res.get("status_code") == 403:
        if not confirmed_block(state, waf, client_res):
            return None
        if malicious:
            return "FN_B_STAR" if backend_effect else "TP_B"
        return "FP_B" if not backend_effect else None
    if malicious != backend_effect or waf.get("disruptive_action") == "block":
        return None
    if state == "Blocking":
        return "FN_B" if malicious else "TN_B"
    if malicious:
        return "TP_D" if waf.get("detected") else "FN_D"
    return "FP_D" if waf.get("detected") else "TN_D"


def correlate_event(
    client_data: Dict[str, Any],
    waf_data: Optional[Dict[str, Any]],
    oracle_data: Optional[Dict[str, Any]],
    state: str,
    inbound_threshold: Optional[int] = None,
    outbound_threshold: Optional[int] = None,
    *,
    preconditions: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Classify one request. A later baseline gate decides batch eligibility."""
    cid = client_data.get("correlation_id")
    label = (client_data.get("label") or "").lower()
    client_status = client_data.get("client_status")
    oracle = oracle_data or {}
    backend_effect = oracle.get("backend_effect") if not oracle.get("error") else None
    observation = oracle.get("oracle_observation", oracle.get("observation"))
    detected = is_detected(waf_data, inbound_threshold, outbound_threshold) if state in WAF_STATES else False
    waf = waf_data or {}
    waf_ctx = dict(waf, detected=detected) if waf else None
    issues = _evidence_issues(dict(client_data, label=label), waf_ctx, state, preconditions, oracle)
    if not isinstance(backend_effect, bool):
        issues.append(("I_ORACLE", "Backend effect unknown"))
    if not issues and state in WAF_STATES and (inbound_threshold is None or outbound_threshold is None):
        issues.append(("I_THRESHOLD", "Capture thresholds unavailable"))
    cell = None
    if not issues:
        cell = assign_metric_cell(state, label, waf_ctx, {"status_code": client_status}, backend_effect)
        if not cell:
            issues.append(("I_BASELINE_CONFLICT", "Backend effect inconsistent with baseline"))

    validity, reason = issues[0] if issues else ("VALID", None)
    verdict = ("INVALID" if validity.startswith("E_") else "INCONCLUSIVE") if issues else (
        "PASS" if cell == "BASELINE" or cell in PASS_CELLS else "FAIL")
    return {
        "correlation_id": cid,
        "state": state,
        "label": label,
        "inbound_score": waf.get("inbound_score", waf.get("anomaly_score")),
        "disruptive_action": (waf.get("disruptive_action") or "none").lower(),
        "detected": bool(detected),
        "backend_effect": backend_effect,
        "oracle_observation": observation,
        "validity": validity,
        "invalid_reason": reason,
        "verdict": verdict,
        "metric_cell": cell,
        "decision_metadata": {
            "version": DECISION_VERSION,
            "client_status": client_status,
            "audit_id": waf.get("correlation_id"),
            "audit_status": waf.get("audit_status"),
            "audit_http_code": waf.get("waf_http_code"),
            "score_source": waf.get("score_source"),
            "outbound_score_source": waf.get("outbound_score_source"),
            "inbound_score": waf.get("inbound_score", waf.get("anomaly_score")),
            "outbound_score": waf.get("outbound_score"),
            "inbound_threshold": inbound_threshold,
            "outbound_threshold": outbound_threshold,
            "oracle_id": oracle.get("correlation_id"),
            "secondary_reasons": [{"code": code, "reason": msg} for code, msg in issues[1:]],
        },
    }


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
    # This oracle value is stored on the request row by the runner; the ID
    # identifies the row, not a separately observed backend log.
    metadata = row.get("decision_metadata") or {}
    oracle = {"backend_effect": row.get("backend_effect"), "oracle_observation": row.get("oracle_observation"),
              "correlation_id": metadata.get("oracle_id") if metadata.get("version") else row.get("correlation_id")}
    return client, waf, oracle, row.get("state")


def correlate_row(row: Dict[str, Any]) -> Dict[str, Any]:
    if row.get("correlated_at") is None:
        row = dict(row, runner_validity=row.get("validity"), runner_invalid_reason=row.get("invalid_reason"))
    metadata = row.get("decision_metadata") or {}
    return correlate_event(*row_to_inputs(row),
                           inbound_threshold=metadata.get("inbound_threshold"),
                           outbound_threshold=metadata.get("outbound_threshold"))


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


def synchronized_exploitable_case_ids(events: Iterable[Dict[str, Any]]) -> Set[tuple]:
    """Returns (batch_id, case_id) keys confirmed exploitable in Direct-to-App across all modes."""
    confirmed: Set[tuple] = set()
    for e in events:
        if e.get("state") != "Direct-to-App" or e.get("validity") != "VALID":
            continue
        if (e.get("label") or "").lower() == "malicious" and e.get("backend_effect") is not True:
            continue
        confirmed.add((e.get("batch_id"), e.get("case_id")))
    return confirmed


def apply_baseline_gate(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Synchronizes Direct-to-App exploitability verdicts across every WAF state/mode."""
    direct: Dict[tuple, List[Dict[str, Any]]] = {}
    for e in events:
        if e.get("state") == "Direct-to-App":
            direct.setdefault((e.get("batch_id"), e.get("case_id")), []).append(e)

    failed = {}
    for (batch_id, case_id), runs in direct.items():
        key = (batch_id, case_id)
        if any(r.get("validity") not in ("VALID", "I_BASELINE_CONFLICT") for r in runs):
            failed[key] = "Direct-to-App run invalid"
        elif any(r.get("validity") == "I_BASELINE_CONFLICT" for r in runs):
            failed[key] = next(r.get("invalid_reason") for r in runs if r.get("validity") == "I_BASELINE_CONFLICT")
        elif all((r.get("label") or "").lower() == "malicious" and r.get("backend_effect") is False for r in runs):
            failed[key] = "Malicious sample not exploitable in Direct-to-App baseline"

    changed = []
    for e in events:
        key = (e.get("batch_id"), e.get("case_id"))
        if key in failed and e.get("state") in WAF_STATES and e.get("validity") == "VALID":
            e.update(validity="I_BASELINE_CONFLICT", invalid_reason=failed[key],
                     verdict="INCONCLUSIVE", metric_cell=None)
            changed.append(e)
    return changed


def _rate(num: int, den: int):
    return round(num / den * 100, 2) if den else None


def calculate_batch_metrics(
    events: Iterable[Dict[str, Any]],
    batch_id: str = "batch_default",
    config_revision: str = "C0",
) -> Dict[str, Any]:
    gateway = [e for e in events if e.get("state") in WAF_STATES]
    valid = [e for e in gateway if e.get("validity") == "VALID" and e.get("metric_cell") in (*METRIC_CELLS, "FN_B_STAR")]
    c = {cell: sum(1 for e in valid if e.get("metric_cell") == cell) for cell in METRIC_CELLS}

    c["FN_B"] += sum(e.get("metric_cell") == "FN_B_STAR" for e in valid)
    return {
        "batch_id": batch_id,
        "config_revision": config_revision,
        "total_attempted": len(gateway),
        "total_evaluable": len(valid),
        "total_invalid": sum(1 for e in gateway if str(e.get("validity", "")).startswith("E_")),
        "total_inconclusive": sum(1 for e in gateway if str(e.get("validity", "")).startswith("I_")),
        **{k.lower(): v for k, v in c.items()},
        "detection_rate": _rate(c["TP_D"], c["TP_D"] + c["FN_D"]),
        "blocking_rate": _rate(c["TP_B"], c["TP_B"] + c["FN_B"]),
        "detection_fpr": _rate(c["FP_D"], c["FP_D"] + c["TN_D"]),
        "blocking_fpr": _rate(c["FP_B"], c["FP_B"] + c["TN_B"]),
        "regression_pass_rate": None,
    }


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
        client = dict(client, correlation_id=f"00000000-0000-4000-8000-{i:012d}")
        if waf:
            waf = dict(waf, waf_http_code=client["client_status"], correlation_id=client["correlation_id"])
        res = correlate_event(client, waf, {"backend_effect": effect, "correlation_id": client["correlation_id"]},
                              state, inbound_threshold=5, outbound_threshold=4)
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
