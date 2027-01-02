"""
Pure Stage 4 Decision Engine for WAFBench (G3.1).

This module is strictly pure: no database access, no filesystem/network I/O,
and no environment-variable reads inside decision functions. All thresholds
and evidence inputs must be passed explicitly so runner, telemetry, DB, and
CLI produce identical per-request decisions.
"""

from collections import Counter
import math
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    from telemetry.log_parser import is_valid_detection_rule
except ImportError:
    from log_parser import is_valid_detection_rule

RULESET_VERSION = "stage4-v1"

WAF_STATES = ("DetectionOnly", "Blocking")
EXPECTED_ENGINE = {"DetectionOnly": "DetectionOnly", "Blocking": "Enabled"}
METRIC_CELLS = ("TP_D", "FN_D", "FP_D", "TN_D", "TP_B", "FN_B", "FP_B", "TN_B")
PASS_CELLS = {"TP_D", "TN_D", "TP_B", "TN_B"}
VALID_LABELS = ("malicious", "benign", "edge")
BENIGN_LABELS = ("benign", "edge")
OPERATIONAL_SOURCES = frozenset({"burst", "probe", "send", "session", "website", "live_demo"})


def _clean_id(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


def _opt_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            return None
    return None


def _has_audit_record(waf_data: Optional[Dict[str, Any]]) -> bool:
    return isinstance(waf_data, dict) and bool(waf_data) and waf_data.get("found") is not False


def extract_score_fields(
    waf_data: Optional[Dict[str, Any]],
) -> Tuple[Optional[int], Optional[int], str]:
    """
    Returns (inbound_score, outbound_score, score_source) while keeping None
    distinct from 0. Never fabricates scores when absent.
    """
    if not _has_audit_record(waf_data):
        return None, None, "none"

    raw_in = waf_data.get("inbound_score")
    if raw_in is None:
        raw_in = waf_data.get("anomaly_score")
    inbound_score = _opt_int(raw_in)
    outbound_score = _opt_int(waf_data.get("outbound_score"))

    explicit_source = waf_data.get("score_source")
    if isinstance(explicit_source, str) and explicit_source.strip():
        score_source = explicit_source.strip()
    elif inbound_score is not None or outbound_score is not None:
        score_source = "waf_audit"
    else:
        score_source = "none"

    return inbound_score, outbound_score, score_source


def is_detected(
    waf_data: Optional[Dict[str, Any]],
    inbound_threshold: Optional[int] = None,
    outbound_threshold: Optional[int] = None,
) -> bool:
    """
    Pure detection check: requires at least one valid (non-meta) detection rule
    and a score meeting or exceeding the recorded threshold in the same direction.
    Never reads live environment thresholds and never sums inbound + outbound.
    """
    if not _has_audit_record(waf_data):
        return False

    has_valid_rule = any(
        is_valid_detection_rule(r) for r in (waf_data.get("matched_rule_ids") or [])
    )
    if not has_valid_rule:
        return False

    inbound_score, outbound_score, _ = extract_score_fields(waf_data)
    in_thresh = _opt_int(inbound_threshold)
    out_thresh = _opt_int(outbound_threshold)

    inbound_hit = (
        inbound_score is not None and in_thresh is not None and inbound_score >= in_thresh
    )
    outbound_hit = (
        outbound_score is not None and out_thresh is not None and outbound_score >= out_thresh
    )
    return bool(inbound_hit or outbound_hit)


def confirmed_block(state: str, waf: Dict[str, Any], client: Dict[str, Any]) -> bool:
    return (
        state == "Blocking"
        and client.get("status_code") == 403
        and waf.get("waf_engine_mode") == "Enabled"
        and waf.get("detected") is True
        and waf.get("disruptive_action") == "block"
        and waf.get("waf_http_code") == 403
    )


def classify_validity(
    preconditions: Dict[str, Any],
    client_res: Dict[str, Any],
    waf_data: Optional[Dict[str, Any]],
    state: str,
) -> Tuple[str, bool, str]:
    """
    Canonical Table 5.1 Validity & Inconclusive classifier.
    Returns (validity_code, is_valid, reason).
    """
    if not preconditions.get("health_ok", False):
        return (
            "E_HEALTH",
            False,
            preconditions.get("health_reason", "Pre-flight health check failed"),
        )
    if not client_res.get("success"):
        return ("E_HEALTH", False, f"No HTTP response: {client_res.get('error')}")

    status_code = client_res.get("status_code")
    if isinstance(status_code, int) and not isinstance(status_code, bool) and status_code >= 500:
        return ("E_HEALTH", False, f"HTTP {status_code} server error")

    if not preconditions.get("fixture_verified", False):
        return (
            "E_FIXTURE",
            False,
            preconditions.get("fixture_reason", "Post-reset fixture assertion failed"),
        )

    if state in WAF_STATES:
        if not preconditions.get("mode_verified", False):
            return (
                "E_MODE",
                False,
                preconditions.get("mode_reason", "WAF mode canary deviated"),
            )

        has_audit = _has_audit_record(waf_data)
        if has_audit:
            audit_cid = _clean_id(waf_data.get("correlation_id"))
            if not audit_cid:
                return ("E_CORRELATION", False, "Audit record missing correlation_id")
            client_cid = _clean_id(client_res.get("correlation_id"))
            if client_cid and audit_cid != client_cid:
                return ("E_CORRELATION", False, "Audit correlation_id mismatch")

        if not has_audit and not preconditions.get("seen_by_app", False):
            if status_code == 403:
                return ("I_UNATTRIBUTED", False, "HTTP 403 without audit record")
            return (
                "E_CORRELATION",
                False,
                "Correlation ID found neither in WAF audit log nor app log",
            )

        waf = waf_data or {}
        if has_audit and isinstance(status_code, int) and not isinstance(status_code, bool) and 100 <= status_code < 500:
            waf_code = _opt_int(waf.get("waf_http_code"))
            if waf_code is not None and waf_code != status_code:
                return ("E_CORRELATION", False, "Audit and client status differ")

        engine = (waf_data or {}).get("waf_engine_mode")
        if engine and engine != EXPECTED_ENGINE[state]:
            return (
                "E_MODE",
                False,
                f"Audit record engine is '{engine}', expected '{EXPECTED_ENGINE[state]}' for {state}",
            )

        if status_code == 403 and not confirmed_block(state, waf, client_res):
            return ("I_UNATTRIBUTED", False, "HTTP 403 without verified WAF action")
        if not has_audit:
            return ("E_CORRELATION", False, "No audit record for request")
        if not engine:
            return ("E_MODE", False, "Missing audit engine mode")

    return ("VALID", True, "All validation assertions satisfied")


def assign_metric_cell(
    state: str,
    label: str,
    waf_data: Optional[Dict[str, Any]],
    client_res: Dict[str, Any],
    backend_effect: Optional[bool] = None,
) -> Optional[str]:
    """Return no cell for unverified outcomes. Use correlate_event for the reason."""
    waf = waf_data or {}
    malicious = label == "malicious"
    if label not in VALID_LABELS or not isinstance(backend_effect, bool):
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


def _build_decision(
    *,
    correlation_id: Optional[str],
    state: str,
    label: str,
    http_status: Optional[int],
    waf_data: Optional[Dict[str, Any]],
    inbound_threshold: Optional[int],
    outbound_threshold: Optional[int],
    detected: bool,
    backend_effect: Optional[bool],
    oracle_observation: Optional[str],
    validity: str,
    invalid_reason: Optional[str],
    secondary_reasons: List[str],
    verdict: str,
    metric_cell: Optional[str],
    ruleset_version: str,
) -> Dict[str, Any]:
    has_audit = _has_audit_record(waf_data)
    waf = waf_data if has_audit else {}
    inbound_score, outbound_score, score_source = extract_score_fields(waf_data)
    raw_action = waf.get("disruptive_action")
    waf_action = str(raw_action).strip().lower() if raw_action else "none"
    audit_status = _opt_int(waf.get("waf_http_code")) if has_audit else None

    return {
        "correlation_id": correlation_id,
        "state": state,
        "label": label,
        "http_status": http_status,
        "audit_status": audit_status,
        "waf_action": waf_action,
        "disruptive_action": waf_action,
        "inbound_score": inbound_score,
        "outbound_score": outbound_score,
        "score_source": score_source,
        "inbound_threshold": _opt_int(inbound_threshold),
        "outbound_threshold": _opt_int(outbound_threshold),
        "detected": bool(detected),
        "backend_effect": backend_effect,
        "oracle_observation": oracle_observation,
        "validity": validity,
        "invalid_reason": invalid_reason,
        "secondary_reasons": list(secondary_reasons),
        "verdict": verdict,
        "metric_cell": metric_cell,
        "ruleset_version": ruleset_version,
    }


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
    Pure canonical Stage 4 per-request classification function (D01-D09).

    Evaluation priority:
    1. Client identity & input contract (D01, E_INPUT, runner preconditions)
    2. Environment & HTTP response validity (D03)
    3. Audit & oracle identity (D01, D02)
    4. WAF evidence consistency & attribution (D04, D05, D06)
    5. Oracle outcome & metric-cell assignment (D07, D08, D09)
    """
    client = client_data or {}
    oracle = oracle_data or {}

    correlation_id = _clean_id(client.get("correlation_id"))
    label = (client.get("label") or "").strip().lower()
    raw_status = client.get("client_status")
    http_status = raw_status if (isinstance(raw_status, int) and not isinstance(raw_status, bool)) else None

    backend_effect = oracle.get("backend_effect") if not oracle.get("error") else None
    observation = (
        oracle.get("oracle_observation")
        if oracle.get("oracle_observation") is not None
        else oracle.get("observation")
    )

    has_audit = _has_audit_record(waf_data)
    detected = (
        is_detected(waf_data, inbound_threshold, outbound_threshold)
        if (state in WAF_STATES and has_audit)
        else False
    )

    violations: List[Tuple[str, str]] = []

    # 1. Input & client identity (D01)
    if not correlation_id:
        violations.append(("E_CORRELATION", "Missing correlation_id from test probe transaction"))

    runner_validity = client.get("validity")
    if runner_validity and runner_validity != "VALID":
        violations.append(
            (str(runner_validity), client.get("invalid_reason") or "Runner precondition failed")
        )

    valid_state_label = state in (*WAF_STATES, "Direct-to-App") and label in VALID_LABELS
    if not valid_state_label:
        violations.append(("E_INPUT", "Unknown state or label"))

    # 2. Environment & HTTP response (D03)
    valid_http = False
    if raw_status is None:
        violations.append(("E_HEALTH", "No HTTP response recorded (connection/transport error)"))
    elif http_status is None or http_status < 100:
        violations.append(("E_HEALTH", "Invalid HTTP response status"))
    elif http_status >= 500:
        violations.append(("E_HEALTH", f"HTTP {http_status} server error"))
    else:
        valid_http = True

    # 3. Evidence identity across tiers (D01, D02)
    if has_audit:
        audit_cid = _clean_id(waf_data.get("correlation_id"))
        if not audit_cid:
            violations.append(("E_CORRELATION", "Audit record missing correlation_id"))
        elif correlation_id and audit_cid != correlation_id:
            violations.append(("E_CORRELATION", "Audit correlation_id mismatch"))

    if "correlation_id" in oracle:
        oracle_cid = _clean_id(oracle.get("correlation_id"))
        if not oracle_cid:
            violations.append(("E_CORRELATION", "Oracle record missing correlation_id"))
        elif correlation_id and oracle_cid != correlation_id:
            violations.append(("E_CORRELATION", "Oracle correlation_id mismatch"))

    # 4. Required WAF evidence checks (D04, D05, D06)
    waf_ctx = dict(waf_data, detected=detected) if has_audit else {"detected": False}
    client_ctx = {"status_code": http_status}

    if state in WAF_STATES:
        if not has_audit:
            if http_status == 403:
                violations.append(("I_UNATTRIBUTED", "HTTP 403 without audit record"))
            else:
                violations.append(("E_CORRELATION", "No audit record"))
        else:
            if valid_http and _opt_int(waf_ctx.get("waf_http_code")) != http_status:
                violations.append(("E_CORRELATION", "Audit and client status differ"))
            if waf_ctx.get("waf_engine_mode") != EXPECTED_ENGINE[state]:
                violations.append(("E_MODE", "Missing or mismatched engine"))
            if http_status == 403 and not confirmed_block(state, waf_ctx, client_ctx):
                violations.append(("I_UNATTRIBUTED", "HTTP 403 without confirmed deny"))
            if valid_http and http_status != 403 and waf_ctx.get("disruptive_action") == "block":
                violations.append(("I_UNATTRIBUTED", "Audit action conflicts with response"))

    # 5. Oracle outcome check (D07)
    if not isinstance(backend_effect, bool):
        violations.append(("I_ORACLE", "Backend effect unknown"))

    if violations:
        primary_code, primary_reason = violations[0]
        secondary = [f"{code}: {reason}" for code, reason in violations[1:]]
        verdict = "INVALID" if primary_code.startswith("E_") else "INCONCLUSIVE"
        return _build_decision(
            correlation_id=correlation_id,
            state=state,
            label=label,
            http_status=http_status,
            waf_data=waf_data,
            inbound_threshold=inbound_threshold,
            outbound_threshold=outbound_threshold,
            detected=detected,
            backend_effect=backend_effect,
            oracle_observation=observation,
            validity=primary_code,
            invalid_reason=primary_reason,
            secondary_reasons=secondary,
            verdict=verdict,
            metric_cell=None,
            ruleset_version=ruleset_version,
        )

    cell = assign_metric_cell(state, label, waf_ctx, client_ctx, backend_effect)
    if not cell:
        return _build_decision(
            correlation_id=correlation_id,
            state=state,
            label=label,
            http_status=http_status,
            waf_data=waf_data,
            inbound_threshold=inbound_threshold,
            outbound_threshold=outbound_threshold,
            detected=detected,
            backend_effect=backend_effect,
            oracle_observation=observation,
            validity="I_BASELINE_CONFLICT",
            invalid_reason="Backend effect inconsistent with baseline",
            secondary_reasons=[],
            verdict="INCONCLUSIVE",
            metric_cell=None,
            ruleset_version=ruleset_version,
        )

    verdict = "PASS" if (cell == "BASELINE" or cell in PASS_CELLS) else "FAIL"
    return _build_decision(
        correlation_id=correlation_id,
        state=state,
        label=label,
        http_status=http_status,
        waf_data=waf_data,
        inbound_threshold=inbound_threshold,
        outbound_threshold=outbound_threshold,
        detected=detected,
        backend_effect=backend_effect,
        oracle_observation=observation,
        validity="VALID",
        invalid_reason=None,
        secondary_reasons=[],
        verdict=verdict,
        metric_cell=cell,
        ruleset_version=ruleset_version,
    )


# ==============================================================================
# Stage B (G3.2): Case-Level Baseline Gate, Repetition Policy & Holdout Split
# ==============================================================================


def _to_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    return None


def is_holdout_case(row_or_case_id: Any) -> bool:
    """Returns True when a case belongs to the HOLD-* holdout regression split."""
    cid = row_or_case_id.get("case_id") if isinstance(row_or_case_id, dict) else row_or_case_id
    return str(cid or "").strip().upper().startswith("HOLD-")


def is_operational_row(row: Dict[str, Any]) -> bool:
    """
    Identifies operational / unverified traffic (Burst, ad-hoc Send/Probe,
    M1_BLACKBOX / Website) that must never enter verified DR/BR/FPR KPIs (D12).
    """
    target = str(row.get("target_id") or row.get("target") or "").strip().lower()
    if target == "website":
        return True
    evidence_mode = str(row.get("evidence_mode") or "").strip().upper()
    if evidence_mode == "M1_BLACKBOX":
        return True
    source = str(row.get("source") or row.get("origin") or row.get("run_type") or "").strip().lower()
    if source in OPERATIONAL_SOURCES:
        return True
    return False


def case_group_key(row: Dict[str, Any]) -> Tuple[Any, Any, Any, Any, Any]:
    """
    Canonical case-level logical key K_case = (batch_id, run_id, target, profile, case_id).
    Ensures Direct-to-App baselines and repetitions are never mixed across runs,
    batches, targets, or profiles.
    """
    return (
        row.get("batch_id"),
        row.get("run_id"),
        row.get("target_id") if row.get("target_id") is not None else row.get("target"),
        row.get("profile") if row.get("profile") is not None else row.get("config_revision"),
        row.get("case_id"),
    )


def baseline_ok(
    case_runs: Sequence[Dict[str, Any]],
    case: Optional[Dict[str, Any]] = None,
    required_reps: Optional[int] = None,
) -> Tuple[bool, str]:
    """
    Verifies Direct-to-App baseline runs for one logical case:
    - At least one Direct-to-App run exists (D10).
    - Every Direct-to-App run is VALID (no E_* or I_* failures).
    - When label is present: malicious -> backend_effect=True on every rep;
      benign/edge -> backend_effect=False on every rep and expected HTTP status.
    - When required_reps is set: at least required_reps distinct valid repetitions.
    - When request_sha256 is present across Direct runs: fingerprints must match.
    """
    if not case_runs:
        return False, "No Direct-to-App run"

    for r in case_runs:
        if r.get("validity") == "I_BASELINE_CONFLICT":
            return False, r.get("invalid_reason") or "Direct-to-App baseline conflict"
    if any(r.get("validity") != "VALID" for r in case_runs):
        return False, "Direct-to-App run invalid"

    # Fingerprint consistency across Direct repetitions
    hashes = {
        str(r.get("request_sha256")).strip()
        for r in case_runs
        if r.get("request_sha256") is not None and str(r.get("request_sha256")).strip()
    }
    if len(hashes) > 1:
        return False, "Direct-to-App input fingerprint mismatch across repetitions"

    if required_reps is not None:
        distinct_reps = {
            _opt_int(r.get("repetition"))
            for r in case_runs
            if _opt_int(r.get("repetition")) is not None
        }
        distinct_cids = {
            _clean_id(r.get("correlation_id"))
            for r in case_runs
            if _clean_id(r.get("correlation_id"))
        }
        if len(distinct_reps) < required_reps or len(distinct_cids) < required_reps:
            return False, f"Incomplete Direct-to-App repetitions ({len(distinct_reps)}/{required_reps})"

    label = (case or {}).get("label")
    if not label:
        for r in case_runs:
            if r.get("label"):
                label = r.get("label")
                break
    label_norm = str(label or "").strip().lower()

    if label_norm in VALID_LABELS:
        effects = [_to_bool(r.get("backend_effect")) for r in case_runs]
        if any(e is None for e in effects):
            return False, "Unknown backend effect"
        if label_norm == "malicious":
            if not all(effects):
                return False, "Attack had no backend effect without WAF"
            return True, ""
        if any(effects):
            return False, "Benign request produced a backend effect"
        statuses = [_opt_int(r.get("client_status")) for r in case_runs]
        has_any_status = any(s is not None for s in statuses)
        expected = (case or {}).get("expected_status")
        if has_any_status or expected is not None:
            if any(s is None for s in statuses):
                return False, "Direct status missing"
            seen = sorted({s for s in statuses if s is not None})
            if expected is not None:
                allowed = expected if isinstance(expected, list) else [expected]
                if not all(s in allowed for s in statuses):
                    return False, f"Direct status {seen} not in expected {allowed}"
            elif not all(200 <= s <= 399 for s in statuses if s is not None):
                return False, f"Direct status {seen} is not 2xx/3xx"

    return True, ""


def apply_baseline_gate(
    events: List[Dict[str, Any]],
    cases: Optional[Sequence[Dict[str, Any]]] = None,
    required_reps: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Canonical Direct-to-App baseline gate shared by runner and telemetry (G3.2 / G0-02).
    Groups by K_case = (batch_id, run_id, target, profile, case_id) so Direct runs
    never cross run/batch/target/profile boundaries, and rejects cases with missing
    Direct runs, invalid/conflicting Direct runs, or request_sha256 mismatches.
    Returns the list of mutated WAF-state events.
    """
    if not events:
        return []

    case_meta_by_id: Dict[Any, Dict[str, Any]] = {}
    if cases:
        for c in cases:
            if isinstance(c, dict) and c.get("case_id") is not None:
                case_meta_by_id[c["case_id"]] = c

    direct_by_key: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = {}
    all_keys: Set[Tuple[Any, ...]] = set()
    for e in events:
        if is_operational_row(e):
            continue
        key = case_group_key(e)
        all_keys.add(key)
        if e.get("state") == "Direct-to-App":
            direct_by_key.setdefault(key, []).append(e)

    failed: Dict[Tuple[Any, ...], str] = {}
    direct_hashes: Dict[Tuple[Any, ...], Set[str]] = {}
    for key in all_keys:
        case_id = key[4]
        runs = direct_by_key.get(key, [])
        ok, reason = baseline_ok(runs, case_meta_by_id.get(case_id), required_reps=required_reps)
        if not ok:
            failed[key] = reason
        else:
            hashes = {
                str(r.get("request_sha256")).strip()
                for r in runs
                if r.get("request_sha256") is not None and str(r.get("request_sha256")).strip()
            }
            if hashes:
                direct_hashes[key] = hashes

    changed: List[Dict[str, Any]] = []
    for e in events:
        if is_operational_row(e):
            continue
        key = case_group_key(e)
        reason = failed.get(key)

        if reason is None and e.get("state") in WAF_STATES and key in direct_hashes:
            row_hash = str(e.get("request_sha256") or "").strip()
            if row_hash and row_hash not in direct_hashes[key]:
                reason = "Input fingerprint (request_sha256) differs from Direct-to-App baseline"

        e["baseline_ok"] = reason is None
        if reason is not None and e.get("state") in WAF_STATES and e.get("validity") == "VALID":
            e.update(
                validity="I_BASELINE_CONFLICT",
                invalid_reason=reason,
                verdict="INCONCLUSIVE",
                metric_cell=None,
            )
            changed.append(e)
    return changed


def mark_flaky(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Marks (K_case, state) groups whose valid repetitions disagree on metric_cell
    as I_UNSTABLE, clearing metric_cell while preserving observed_cell.
    """
    cells: Dict[Tuple[Tuple[Any, ...], Any], Set[Any]] = {}
    for r in events:
        if r.get("case_id") is not None and r.get("validity") == "VALID" and r.get("metric_cell") is not None:
            key = (case_group_key(r), r.get("state"))
            cells.setdefault(key, set()).add(r.get("metric_cell"))

    for r in events:
        if r.get("case_id") is None:
            r["flaky"] = False
            continue
        key = (case_group_key(r), r.get("state"))
        is_flaky = len(cells.get(key, set())) > 1
        r["flaky"] = is_flaky
        if is_flaky and r.get("validity") == "VALID":
            r.update(
                validity="I_UNSTABLE",
                invalid_reason="Repeat disagreement, separate repeat batch required",
                verdict="INCONCLUSIVE",
                observed_cell=r.get("metric_cell"),
                metric_cell=None,
            )
    return events


def synchronized_exploitable_case_ids(events: Iterable[Dict[str, Any]]) -> Set[Tuple[Any, Any]]:
    """Returns (batch_id, case_id) keys confirmed exploitable in Direct-to-App across all modes."""
    confirmed: Set[Tuple[Any, Any]] = set()
    for e in events:
        if e.get("state") != "Direct-to-App" or e.get("validity") != "VALID":
            continue
        if (e.get("label") or "").lower() == "malicious" and e.get("backend_effect") is not True:
            continue
        confirmed.add((e.get("batch_id"), e.get("case_id")))
    return confirmed


# ==============================================================================
# Stage C (G3.3): Verified Case-Level KPI & Counter Aggregation
# ==============================================================================


def _rate(numerator: int, denominator: int) -> Optional[float]:
    return round(numerator / denominator * 100.0, 2) if denominator > 0 else None


def _dedupe_events(events: Iterable[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int, int]:
    """
    Deduplicates exact re-ingested records sharing the same non-empty correlation_id
    within the same (K_case, state, metric_cell) so re-running aggregation is idempotent.
    Returns (unique_rows, total_attempts, duplicate_count).
    """
    seen_sigs: Set[Tuple[Any, ...]] = set()
    unique: List[Dict[str, Any]] = []
    attempts = 0
    duplicates = 0
    for r in events:
        attempts += 1
        cid = _clean_id(r.get("correlation_id"))
        if cid is not None:
            sig = (cid, case_group_key(r), r.get("state"), r.get("metric_cell"), r.get("backend_effect"))
            if sig in seen_sigs:
                duplicates += 1
                continue
            seen_sigs.add(sig)
        unique.append(r)
    return unique, attempts, duplicates


def evaluate_case_eligibility(
    events: Iterable[Dict[str, Any]],
    *,
    required_reps: Optional[int] = None,
    require_direct: bool = False,
    cases: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Evaluates case-level eligibility per (K_case, state) for WAF states:
    - Separates operational/M1/Burst rows (D12).
    - Separates main vs. HOLD-* holdout cases BEFORE KPI scoring.
    - Deduplicates re-ingested UUIDs.
    - Optionally enforces Direct-to-App baseline gate on shallow copies (non-mutating).
    - Enforces required_reps distinct repetitions (rejecting 2/3 or 2+duplicate) and
      repetition agreement (flakiness).
    """
    raw_list = [dict(r) for r in events]
    unique_rows, total_attempts, duplicate_requests = _dedupe_events(raw_list)

    operational_rows = [r for r in unique_rows if is_operational_row(r)]
    bench_rows = [r for r in unique_rows if not is_operational_row(r)]

    if require_direct and bench_rows:
        apply_baseline_gate(bench_rows, cases=cases, required_reps=required_reps)
    if bench_rows:
        mark_flaky(bench_rows)

    waf_rows = [
        r
        for r in bench_rows
        if r.get("state") in WAF_STATES and r.get("metric_cell") != "PENDING_TELEMETRY"
    ]

    valid_cells_set = set(METRIC_CELLS) | {"FN_B_STAR"}

    # Group by (K_case, state); rows without case_id are evaluated as individual units
    grouped: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = {}
    for idx, r in enumerate(waf_rows):
        if r.get("case_id") is None:
            gkey: Tuple[Any, ...] = ("__row__", idx, r.get("state"))
        else:
            gkey = ("__case__", case_group_key(r), r.get("state"))
        grouped.setdefault(gkey, []).append(r)

    eligible_main: List[Dict[str, Any]] = []
    eligible_holdout: List[Dict[str, Any]] = []
    excluded_main: List[Dict[str, Any]] = []
    excluded_holdout: List[Dict[str, Any]] = []
    excluded_primary_counts: Counter = Counter()

    for gkey, rows in grouped.items():
        first = rows[0]
        state = first.get("state")
        holdout = is_holdout_case(first)
        case_id = first.get("case_id")

        # Determine if any row has a non-VALID validity
        non_valid = [r for r in rows if r.get("validity") != "VALID"]
        valid_rows = [
            r for r in rows if r.get("validity") == "VALID" and r.get("metric_cell") in valid_cells_set
        ]

        excl_code: Optional[str] = None
        excl_reason: Optional[str] = None

        if non_valid:
            excl_code = str(non_valid[0].get("validity") or "E_INPUT")
            excl_reason = non_valid[0].get("invalid_reason") or "Row excluded by Stage 4"
        elif not valid_rows:
            excl_code = "I_ORACLE"
            excl_reason = "No valid evaluable observation for case"
        else:
            cells_seen = {r.get("metric_cell") for r in valid_rows}
            if len(cells_seen) > 1:
                excl_code = "I_UNSTABLE"
                excl_reason = "Repeat disagreement across repetitions"
            elif required_reps is not None and gkey[0] == "__case__":
                reps_list = [_opt_int(r.get("repetition")) for r in valid_rows]
                non_null_reps = [x for x in reps_list if x is not None]
                distinct_reps = set(non_null_reps)
                has_dup_rep = len(non_null_reps) != len(distinct_reps)
                if has_dup_rep:
                    excl_code = "I_DUPLICATE_REP"
                    excl_reason = (
                        f"Duplicate repetition index detected "
                        f"({len(distinct_reps)}/{required_reps} distinct repetitions)"
                    )
                elif len(distinct_reps) < required_reps:
                    excl_code = "I_INCOMPLETE_REPS"
                    excl_reason = (
                        f"Incomplete repetitions ({len(distinct_reps)}/{required_reps} required)"
                    )

        entry = {
            "case_key": case_group_key(first) if gkey[0] == "__case__" else gkey,
            "case_id": case_id,
            "state": state,
            "holdout": holdout,
            "row_count": len(rows),
            "valid_row_count": len(valid_rows),
            "metric_cell": next(iter({r.get("metric_cell") for r in valid_rows})) if (excl_code is None and valid_rows) else None,
            "excluded_code": excl_code,
            "excluded_reason": excl_reason,
        }

        if excl_code is None:
            if holdout:
                eligible_holdout.append(entry)
            else:
                eligible_main.append(entry)
        else:
            if holdout:
                excluded_holdout.append(entry)
            else:
                excluded_main.append(entry)
                excluded_primary_counts[excl_code] += 1

    return {
        "total_attempts": total_attempts,
        "waf_attempts": len(waf_rows),
        "unique_requests": len(unique_rows),
        "duplicate_requests": duplicate_requests,
        "operational_excluded": len(operational_rows),
        "waf_rows": waf_rows,
        "eligible_main": eligible_main,
        "eligible_holdout": eligible_holdout,
        "excluded_main": excluded_main,
        "excluded_holdout": excluded_holdout,
        "excluded_primary": dict(excluded_primary_counts),
    }


def wilson_ci_95(successes: int, total: int) -> Tuple[Optional[float], Optional[float], Optional[float]]:
    """Wilson Score 95% confidence interval (lower%, upper%, half-width%)."""
    if not total or total <= 0:
        return (None, None, None)
    z = 1.96
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    spread = (z * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))) / denom
    lower = max(0.0, (center - spread) * 100.0)
    upper = min(100.0, (center + spread) * 100.0)
    return (round(lower, 2), round(upper, 2), round((upper - lower) / 2.0, 2))


def aggregate_metrics(
    events: Iterable[Dict[str, Any]],
    *,
    batch_id: str = "batch_default",
    config_revision: str = "C0",
    required_reps: Optional[int] = None,
    require_direct: bool = False,
    cases: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Canonical Stage 4 case-level KPI and counter aggregator (G3.3).
    - Computes DR, BR, FPR_D, FPR_B strictly on eligible MAIN cases (unit="case").
    - Computes Holdout RPR strictly on eligible HOLD-* cases without altering main denominators.
    - Folds FN_B_STAR into FN_B_total exactly once and exposes fn_b_regular & fn_b_star.
    - Returns None (displayed as N/A) when any denominator is 0.
    - Isolates operational/Burst/M1/Website/5xx traffic from verified KPIs.
    """
    elig = evaluate_case_eligibility(
        events,
        required_reps=required_reps,
        require_direct=require_direct,
        cases=cases,
    )
    waf_rows = elig["waf_rows"]
    eligible_main = elig["eligible_main"]
    eligible_holdout = elig["eligible_holdout"]

    cell_counts = Counter(e["metric_cell"] for e in eligible_main)
    tp_d = int(cell_counts.get("TP_D", 0))
    fn_d = int(cell_counts.get("FN_D", 0))
    fp_d = int(cell_counts.get("FP_D", 0))
    tn_d = int(cell_counts.get("TN_D", 0))
    tp_b = int(cell_counts.get("TP_B", 0))
    fn_b_regular = int(cell_counts.get("FN_B", 0))
    fn_b_star = int(cell_counts.get("FN_B_STAR", 0))
    fn_b_total = fn_b_regular + fn_b_star
    fp_b = int(cell_counts.get("FP_B", 0))
    tn_b = int(cell_counts.get("TN_B", 0))

    dr_den = tp_d + fn_d
    br_den = tp_b + fn_b_total
    fpr_d_den = fp_d + tn_d
    fpr_b_den = fp_b + tn_b

    holdout_pass = sum(1 for e in eligible_holdout if e["metric_cell"] in PASS_CELLS)
    holdout_den = len(eligible_holdout)
    holdout_rpr = _rate(holdout_pass, holdout_den)

    row_valid = sum(1 for r in waf_rows if r.get("validity") == "VALID")
    total_invalid = sum(1 for r in waf_rows if str(r.get("validity", "")).startswith("E_"))
    total_inconclusive = sum(1 for r in waf_rows if str(r.get("validity", "")).startswith("I_"))

    # Operational telemetry rates on WAF rows (separate from verified BR)
    audit_matched = sum(
        1
        for r in waf_rows
        if r.get("waf_found") is True or bool(r.get("waf_txn_id")) or bool(r.get("raw_log_ref"))
    )
    in_scored = in_hits = out_scored = out_hits = 0
    for r in waf_rows:
        in_sc = _opt_int(r.get("inbound_score") if r.get("inbound_score") is not None else r.get("anomaly_score"))
        in_th = _opt_int(r.get("inbound_threshold"))
        if in_sc is not None and in_th is not None:
            in_scored += 1
            if in_sc >= in_th:
                in_hits += 1
        out_sc = _opt_int(r.get("outbound_score"))
        out_th = _opt_int(r.get("outbound_threshold"))
        if out_sc is not None and out_th is not None:
            out_scored += 1
            if out_sc >= out_th:
                out_hits += 1

    cases_main_total = len(eligible_main) + len(elig["excluded_main"])
    cases_holdout_total = len(eligible_holdout) + len(elig["excluded_holdout"])
    unique_cases_main = len({e["case_key"] for e in eligible_main + elig["excluded_main"]})
    unique_cases_holdout = len({e["case_key"] for e in eligible_holdout + elig["excluded_holdout"]})

    return {
        "batch_id": batch_id,
        "config_revision": config_revision,
        "ruleset_version": RULESET_VERSION,
        "unit": "case",
        "total_attempted": elig["waf_attempts"],
        "attempts": elig["total_attempts"],
        "unique_requests": elig["unique_requests"],
        "duplicate_requests": elig["duplicate_requests"],
        "operational_excluded": elig["operational_excluded"],
        "row_valid": row_valid,
        "row_invalid": total_invalid,
        "row_inconclusive": total_inconclusive,
        "unique_cases_main": unique_cases_main,
        "unique_cases_holdout": unique_cases_holdout,
        "cases_main": cases_main_total,
        "cases_holdout": cases_holdout_total,
        "eligible_cases": len(eligible_main),
        "eligible_holdout_cases": holdout_den,
        "excluded_primary": elig["excluded_primary"],
        "total_evaluable": len(eligible_main),
        "total_invalid": total_invalid,
        "total_inconclusive": total_inconclusive,
        "tp_d": tp_d,
        "fn_d": fn_d,
        "fp_d": fp_d,
        "tn_d": tn_d,
        "tp_b": tp_b,
        "fn_b": fn_b_total,
        "fn_b_regular": fn_b_regular,
        "fn_b_star": fn_b_star,
        "fp_b": fp_b,
        "tn_b": tn_b,
        "detection_rate": _rate(tp_d, dr_den),
        "blocking_rate": _rate(tp_b, br_den),
        "detection_fpr": _rate(fp_d, fpr_d_den),
        "blocking_fpr": _rate(fp_b, fpr_b_den),
        "dr_ci_95": wilson_ci_95(tp_d, dr_den),
        "br_ci_95": wilson_ci_95(tp_b, br_den),
        "fpr_ci_95": wilson_ci_95(fp_b, fpr_b_den),
        "regression_pass_rate": holdout_rpr,
        "holdout_passed": holdout_pass,
        "holdout_total": holdout_den,
        "audit_coverage": _rate(audit_matched, len(waf_rows)),
        "inbound_flagged_rate": _rate(in_hits, in_scored),
        "outbound_flagged_rate": _rate(out_hits, out_scored),
        "numerators": {
            "dr": tp_d,
            "br": tp_b,
            "fpr_d": fp_d,
            "fpr_b": fp_b,
            "holdout_rpr": holdout_pass,
        },
        "denominators": {
            "dr": dr_den,
            "br": br_den,
            "fpr_d": fpr_d_den,
            "fpr_b": fpr_b_den,
            "holdout_rpr": holdout_den,
        },
    }


def summarize_by_family(
    events: Iterable[Dict[str, Any]],
    *,
    families: Optional[Sequence[str]] = None,
    normalizer: Any = None,
    required_reps: Optional[int] = None,
    require_direct: bool = False,
) -> List[Dict[str, Any]]:
    """
    Canonical per-family case-level KPI breakdown using aggregate_metrics.
    Guarantees Holdout, Burst, 500, and M1/Website rows never leak into family KPIs.
    """
    raw = list(events)
    if families is None:
        seen_fams: List[str] = []
        for r in raw:
            fval = r.get("family_id") or r.get("family") or "Unknown"
            if normalizer is not None:
                fval = normalizer(fval)
            if fval not in seen_fams:
                seen_fams.append(fval)
        target_fams = seen_fams
    else:
        target_fams = list(families)

    out: List[Dict[str, Any]] = []
    for fam in target_fams:
        sub = []
        for r in raw:
            fval = r.get("family_id") or r.get("family") or "Unknown"
            if normalizer is not None:
                fval = normalizer(fval)
            if fval == fam:
                sub.append(r)
        agg = aggregate_metrics(sub, required_reps=required_reps, require_direct=require_direct)
        out.append({
            "family": fam,
            "tested": agg["eligible_cases"],
            "unique_cases": agg["unique_cases_main"],
            "dr_pct": agg["detection_rate"],
            "br_pct": agg["blocking_rate"],
            "fpr_d_pct": agg["detection_fpr"],
            "fpr_b_pct": agg["blocking_fpr"],
            "tp_d": agg["tp_d"],
            "fn_d": agg["fn_d"],
            "fp_d": agg["fp_d"],
            "tn_d": agg["tn_d"],
            "tp_b": agg["tp_b"],
            "fn_b": agg["fn_b"],
            "fn_b_star": agg["fn_b_star"],
            "fp_b": agg["fp_b"],
            "tn_b": agg["tn_b"],
        })
    return out
