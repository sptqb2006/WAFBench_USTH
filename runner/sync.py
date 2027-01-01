#!/usr/bin/env python3
"""
Sync Runner Benchmark Results to Event-DB (PostgreSQL)
Uses standardized psycopg2 connection via telemetry.db, processes multi-batch
DataFrames per batch_id, correlates against waf_audit_events, and persists
batch KPIs in evaluation_metrics.
Author: Kieu Dang Vuong
"""

from collections import defaultdict
import json
import os
import sys

from runner.csv_utils import is_missing, read_csv_records, to_float, to_int

RUNNER_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(RUNNER_DIR)
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from telemetry.env_loader import apply_dotenv_defaults
apply_dotenv_defaults()

from telemetry import db as telemetry_db
from telemetry.correlation import DECISION_VERSION, WAF_STATES, correlate_event
from telemetry.log_parser import is_valid_detection_rule

try:
    from report import calculate_metrics, save_metrics_to_db
except ImportError:
    from runner.report import calculate_metrics, save_metrics_to_db


def _to_verdict(validity: str, metric_cell: str) -> str:
    if validity.startswith("E_"):
        return "INVALID"
    if validity.startswith("I_"):
        return "INCONCLUSIVE"
    if metric_cell in ("FN_D", "FN_B", "FN_B_STAR", "FP_D", "FP_B"):
        return "FAIL"
    return "PASS" if validity == "VALID" and metric_cell in {"BASELINE", "TP_D", "TP_B", "TN_D", "TN_B"} else "INCONCLUSIVE"


def _parse_rules(val) -> list:
    if is_missing(val):
        return []
    out = []
    for part in str(val).split(","):
        p = part.strip()
        if not p:
            continue
        out.append(int(p) if p.isdigit() else p)
    return out


def _resolve_batch_config_revision(batch_rows: list, default_rev: str) -> str:
    profiles = [str(r.get("profile")).lower() for r in batch_rows if not is_missing(r.get("profile"))]
    if any("c1" in p for p in profiles):
        return "C1"
    if any("c0" in p for p in profiles):
        return "C0"
    return default_rev


def _compute_batch_rpr(records: list, fallback_rpr=None):
    hold_rows = [
        r for r in records
        if str(r.get("case_id", "")).startswith("HOLD-")
        and r.get("state") != "Direct-to-App"
        and r.get("validity") == "VALID"
    ]
    if not hold_rows:
        return fallback_rpr
    hold_pass = sum(1 for r in hold_rows if r.get("metric_cell") in ("TP_D", "TN_D", "TP_B", "TN_B"))
    return round(hold_pass / len(hold_rows) * 100.0, 2)


def _prepare_row_tuple(r: dict) -> tuple:
    state = str(r.get("state", ""))
    validity = str(r.get("validity")) if not is_missing(r.get("validity")) else "E_INPUT"
    raw_cell = r.get("metric_cell")
    metric_cell = None if is_missing(raw_cell) else str(raw_cell).strip()
    if validity != "VALID":
        metric_cell = None
    elif metric_cell is None:
        metric_cell = "BASELINE" if state == "Direct-to-App" and validity == "VALID" else "PENDING_TELEMETRY"

    client_status = to_int(r.get("client_status"))
    lat_f = to_float(r.get("latency_ms"))
    latency_val = None if lat_f is None else round(lat_f, 2)
    backend_effect = {"true": True, "false": False}.get(str(r.get("backend_effect")).lower())
    waf_detected = bool(r.get("waf_detected") is True or str(r.get("waf_detected")).lower() == "true")
    rules = _parse_rules(r.get("matched_rule_ids"))
    root_rule_id = next((int(x) for x in rules if is_valid_detection_rule(x)), None)
    if root_rule_id is None and rules and str(rules[0]).isdigit():
        root_rule_id = int(rules[0])
    score_val = to_int(r.get("anomaly_score"))
    inbound_score = score_val
    disruptive_action = str(r.get("disruptive_action"))
    if disruptive_action not in {"allow", "block"}:
        disruptive_action = "none"
    app_received = {"true": True, "false": False}.get(str(r.get("app_received")).lower())
    verdict = _to_verdict(validity, metric_cell)
    batch_id_val = str(r.get("batch_id") or "manual_batch")
    run_id_val = str(r.get("run_id") or batch_id_val)
    rep_val = to_int(r.get("repetition"))

    return (
        run_id_val,
        batch_id_val,
        str(r.get("case_id")),
        str(r.get("family")),
        str(r.get("label")),
        state,
        rep_val if rep_val is not None else 1,
        str(r.get("correlation_id")),
        None if is_missing(r.get("method")) else str(r.get("method")),
        None if is_missing(r.get("endpoint")) else str(r.get("endpoint")),
        client_status,
        latency_val,
        None if is_missing(r.get("request_sha256")) else str(r.get("request_sha256")),
        json.dumps(rules),
        root_rule_id,
        inbound_score,
        disruptive_action,
        waf_detected,
        app_received,
        backend_effect,
        None if is_missing(r.get("oracle_observation")) else str(r.get("oracle_observation")),
        validity,
        None if is_missing(r.get("invalid_reason")) else str(r.get("invalid_reason")),
        verdict,
        metric_cell,
        None if is_missing(r.get("decision_metadata")) else json.dumps(json.loads(r["decision_metadata"])),
    )


_UPSERT_SQL = """
INSERT INTO normalized_events (
    run_id, batch_id, case_id, family_id, label, state, repetition, correlation_id,
    method, endpoint, client_status, latency_ms, request_sha256,
    matched_rule_ids, root_rule_id, inbound_score, disruptive_action, detected,
    app_received, backend_effect, oracle_observation, validity, invalid_reason, verdict, metric_cell, decision_metadata
) VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s,
    %s, %s, %s, %s, %s,
    %s::jsonb, %s, %s, %s, %s,
    %s, %s, %s, %s, %s, %s, %s, %s::jsonb
)
ON CONFLICT (correlation_id) DO UPDATE SET
    run_id = EXCLUDED.run_id,
    batch_id = EXCLUDED.batch_id,
    case_id = EXCLUDED.case_id,
    family_id = EXCLUDED.family_id,
    label = EXCLUDED.label,
    state = EXCLUDED.state,
    repetition = EXCLUDED.repetition,
    method = COALESCE(EXCLUDED.method, normalized_events.method),
    endpoint = COALESCE(EXCLUDED.endpoint, normalized_events.endpoint),
    client_status = EXCLUDED.client_status,
    latency_ms = EXCLUDED.latency_ms,
    request_sha256 = EXCLUDED.request_sha256,
    matched_rule_ids = CASE
        WHEN jsonb_array_length(normalized_events.matched_rule_ids) > 0 THEN normalized_events.matched_rule_ids
        ELSE EXCLUDED.matched_rule_ids
    END,
    root_rule_id = COALESCE(normalized_events.root_rule_id, EXCLUDED.root_rule_id),
    inbound_score = CASE WHEN normalized_events.waf_txn_id IS NOT NULL
        THEN normalized_events.inbound_score ELSE EXCLUDED.inbound_score END,
    disruptive_action = CASE
        WHEN normalized_events.waf_txn_id IS NOT NULL THEN normalized_events.disruptive_action
        ELSE EXCLUDED.disruptive_action
    END,
    detected = EXCLUDED.detected,
    app_received = COALESCE(EXCLUDED.app_received, normalized_events.app_received),
    backend_effect = EXCLUDED.backend_effect,
    oracle_observation = EXCLUDED.oracle_observation,
    validity = EXCLUDED.validity,
    invalid_reason = EXCLUDED.invalid_reason,
    verdict = EXCLUDED.verdict,
    metric_cell = EXCLUDED.metric_cell,
    decision_metadata = COALESCE(EXCLUDED.decision_metadata, normalized_events.decision_metadata);
"""

_CORRELATE_BATCH_SQL = """
UPDATE normalized_events ne
SET
    waf_txn_id = COALESCE(ne.waf_txn_id, wae.waf_txn_id),
    root_rule_id = COALESCE(ne.root_rule_id, NULLIF(wae.parsed->>'root_rule_id', '')::int),
    root_rule_name = COALESCE(ne.root_rule_name, NULLIF(wae.parsed->>'root_rule_name', '')),
    waf_matched_variable = COALESCE(ne.waf_matched_variable, NULLIF(wae.parsed->>'waf_matched_variable', '')),
    waf_payload_snippet = COALESCE(ne.waf_payload_snippet, NULLIF(wae.parsed->>'waf_payload_snippet', '')),
    raw_log_ref = COALESCE(ne.raw_log_ref, NULLIF(wae.parsed->>'raw_log_ref', '')),
    waf_engine_mode = COALESCE(ne.waf_engine_mode, NULLIF(wae.parsed->>'waf_engine_mode', '')),
    interrupt_phase = COALESCE(ne.interrupt_phase, NULLIF(wae.parsed->>'interrupt_phase', '')::int),
    runner_validity = ne.validity,
    runner_invalid_reason = ne.invalid_reason,
    waf_http_code = (wae.parsed->>'waf_http_code')::int,
    correlated_at = CURRENT_TIMESTAMP
FROM waf_audit_events wae
WHERE ne.correlation_id = wae.correlation_id
  AND wae.parsed->>'correlation_id' = ne.correlation_id
  AND ne.batch_id = %s;
"""


def _validate_versioned_rows(cur, rows):
    """Before importing a new scored decision, verify the same staged evidence.

    Excluded rows remain excluded. Legacy CSV handling is kept separate; this
    guard does not upgrade legacy data or re-evaluate the batch baseline gate.
    """
    candidates = []
    for row in rows:
        if is_missing(row.get("decision_metadata")):
            continue
        metadata = json.loads(row["decision_metadata"])
        if not isinstance(metadata, dict) or metadata.get("version") != DECISION_VERSION:
            raise ValueError("Unsupported decision metadata version")
        if row.get("validity") == "VALID":
            candidates.append((row, metadata))
    ids = [row["correlation_id"] for row, _ in candidates if row.get("state") in WAF_STATES]
    staged = {}
    if ids:
        cur.execute("SELECT correlation_id, parsed FROM waf_audit_events WHERE correlation_id = ANY(%s)", (ids,))
        staged = {r["correlation_id"]: r["parsed"] for r in cur.fetchall()}
    for row, metadata in candidates:
        cid = row["correlation_id"]
        state = row["state"]
        audit = staged.get(cid) if state in WAF_STATES else None
        if state in WAF_STATES:
            if not audit or metadata.get("audit_id") != cid or audit.get("correlation_id") != cid:
                raise ValueError("G3 decision has no matching staged audit; retain CSV and retry after staging")
            if not (metadata.get("inbound_threshold") is not None and metadata.get("outbound_threshold") is not None):
                raise ValueError("G3 decision lacks capture thresholds")
            if is_missing(row.get("raw_log_ref")) or row["raw_log_ref"] != audit.get("raw_log_ref"):
                raise ValueError("G3 decision audit reference differs from staged evidence")
        if metadata.get("client_status") != to_int(row.get("client_status")):
            raise ValueError("G3 decision HTTP status differs from CSV")
        oracle = {"correlation_id": metadata.get("oracle_id"),
                  "backend_effect": {"true": True, "false": False}.get(str(row.get("backend_effect")).lower())}
        decision = correlate_event({"correlation_id": cid, "label": row["label"],
                                    "client_status": to_int(row.get("client_status"))},
                                   audit, oracle, state,
                                   metadata.get("inbound_threshold"), metadata.get("outbound_threshold"))
        if (decision["validity"], decision["metric_cell"]) != ("VALID", row.get("metric_cell")):
            raise ValueError("G3 decision disagrees with staged evidence; import cancelled")
        for key in ("inbound_score", "outbound_score", "score_source", "outbound_score_source"):
            if decision["decision_metadata"][key] != metadata.get(key):
                raise ValueError("G3 decision score provenance differs from staged evidence")


def sync_csv_to_event_db(csv_file: str, config_revision: str = "C0", regression_pass_rate=None) -> bool:
    if not os.path.exists(csv_file):
        print(f"[!] CSV file not found: {csv_file}")
        return False

    all_rows = read_csv_records(csv_file, empty_as_none=True)
    if not all_rows:
        print("[!] CSV file is empty.")
        return False

    seen_cids = set()
    for r in all_rows:
        cid = r.get("correlation_id")
        if is_missing(cid) or str(cid) in seen_cids:
            print("Missing or duplicated request IDs")
            return False
        seen_cids.add(str(cid))

    block_rows = [r for r in all_rows if r.get("metric_cell") in ("TP_B", "FP_B", "FN_B_STAR")]
    if block_rows:
        for br in block_rows:
            eff = {"true": True, "false": False}.get(str(br.get("backend_effect")).lower())
            expected_eff = br.get("metric_cell") == "FN_B_STAR"
            if not (
                br.get("disruptive_action") == "block"
                and br.get("waf_engine_mode") == "Enabled"
                and to_int(br.get("waf_http_code")) == 403
                and to_int(br.get("client_status")) == 403
                and not is_missing(br.get("raw_log_ref"))
                and eff == expected_eff
            ):
                print("Unverified block in CSV. Historical files are for offline review only.")
                return False

    grouped: dict = defaultdict(list)
    for r in all_rows:
        bid = str(r.get("batch_id")) if not is_missing(r.get("batch_id")) else "manual_batch"
        r["batch_id"] = bid
        grouped[bid].append(r)

    try:
        from psycopg2.extras import execute_batch

        telemetry_db.ensure_schema()
        conn = telemetry_db.get_connection()
        total_synced = 0
        batch_summaries = []

        try:
            with conn.cursor() as cur:
                for batch_id, batch_rows in grouped.items():
                    _validate_versioned_rows(cur, batch_rows)
                    rows_data = [_prepare_row_tuple(r) for r in batch_rows]
                    execute_batch(cur, _UPSERT_SQL, rows_data, page_size=200)
                    cur.execute(_CORRELATE_BATCH_SQL, (str(batch_id),))
                    total_synced += len(rows_data)
                    batch_summaries.append((str(batch_id), batch_rows))
            conn.commit()
        finally:
            conn.close()

        for batch_id, batch_rows in batch_summaries:
            metrics = calculate_metrics(batch_rows)
            rev = _resolve_batch_config_revision(batch_rows, config_revision)
            rpr = _compute_batch_rpr(batch_rows, regression_pass_rate)
            save_metrics_to_db(
                metrics,
                batch_id=batch_id,
                config_revision=rev,
                regression_pass_rate=rpr,
            )

        print(f"[+] Synchronized {total_synced} test records across {len(batch_summaries)} batch(es) to event-db.")
        return True
    except Exception as err:
        print(f"[-] Error: Failed to sync to event-db: {err}")
        return False


if __name__ == "__main__":
    target_csv = sys.argv[1] if len(sys.argv) > 1 else None
    if not target_csv:
        results_dir = os.path.join(RUNNER_DIR, "results")
        csv_files = [os.path.join(results_dir, f) for f in os.listdir(results_dir) if f.endswith(".csv")]
        if not csv_files:
            print("[!] No CSV results found.")
            sys.exit(1)
        target_csv = max(csv_files, key=os.path.getmtime)

    print(f"[*] Syncing {target_csv} to event-db...")
    ok = sync_csv_to_event_db(target_csv)
    sys.exit(0 if ok else 1)
