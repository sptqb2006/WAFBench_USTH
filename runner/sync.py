#!/usr/bin/env python3
"""
Sync Runner Benchmark Results to Event-DB (PostgreSQL)
Uses standardized psycopg2 connection via telemetry.db, processes multi-batch
DataFrames per batch_id, correlates against waf_audit_events, and persists
batch KPIs in evaluation_metrics.
Author: Kieu Dang Vuong
"""

import ast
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
from telemetry import stage4 as _stage4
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
    revisions = {rev for rev in ("C0", "C1") if any(rev.lower() in p for p in profiles)}
    if len(revisions) > 1:
        return "mixed"
    return revisions.pop() if revisions else default_rev


def _compute_batch_rpr(records: list, fallback_rpr=None):
    rpr = _stage4.aggregate_metrics(records).get("regression_pass_rate")
    return rpr if rpr is not None else fallback_rpr


def _normalize_secondary_reasons_json(raw_secondary) -> str:
    """Guarantees valid JSON array text for PostgreSQL ::jsonb."""
    if isinstance(raw_secondary, list):
        return json.dumps([str(x) for x in raw_secondary])
    if is_missing(raw_secondary):
        return "[]"
    text = str(raw_secondary).strip()
    if not text:
        return "[]"
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return json.dumps([str(x) for x in parsed])
    except (ValueError, TypeError):
        pass
    try:
        parsed = ast.literal_eval(text)
        if isinstance(parsed, (list, tuple)):
            return json.dumps([str(x) for x in parsed])
    except (ValueError, SyntaxError):
        pass
    return json.dumps([text])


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
    raw_in_score = r.get("anomaly_score")
    if is_missing(raw_in_score):
        raw_in_score = r.get("inbound_score")
    inbound_score = to_int(raw_in_score)
    outbound_score = to_int(r.get("outbound_score"))
    waf_http_code = to_int(r.get("waf_http_code"))
    waf_engine_mode = None if is_missing(r.get("waf_engine_mode")) else str(r.get("waf_engine_mode"))
    score_source = None if is_missing(r.get("score_source")) else str(r.get("score_source"))
    if score_source is None:
        score_source = "waf_audit" if (inbound_score is not None or outbound_score is not None) else "none"
    inbound_threshold = to_int(r.get("inbound_threshold"))
    outbound_threshold = to_int(r.get("outbound_threshold"))
    ruleset_version = None if is_missing(r.get("ruleset_version")) else str(r.get("ruleset_version"))
    secondary_reasons = _normalize_secondary_reasons_json(r.get("secondary_reasons"))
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
        str(r.get("family") if not is_missing(r.get("family")) else r.get("family_id")),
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
        outbound_score,
        score_source,
        inbound_threshold,
        outbound_threshold,
        disruptive_action,
        waf_engine_mode,
        waf_http_code,
        waf_detected,
        app_received,
        backend_effect,
        None if is_missing(r.get("oracle_observation")) else str(r.get("oracle_observation")),
        validity,
        None if is_missing(r.get("invalid_reason")) else str(r.get("invalid_reason")),
        verdict,
        metric_cell,
        ruleset_version,
        secondary_reasons,
    )


_UPSERT_SQL = """
INSERT INTO normalized_events (
    run_id, batch_id, case_id, family_id, label, state, repetition, correlation_id,
    method, endpoint, client_status, latency_ms, request_sha256,
    matched_rule_ids, root_rule_id, inbound_score, outbound_score,
    score_source, inbound_threshold, outbound_threshold,
    disruptive_action, waf_engine_mode, waf_http_code, detected,
    app_received, backend_effect, oracle_observation, validity, invalid_reason,
    verdict, metric_cell, ruleset_version, secondary_reasons
) VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s,
    %s, %s, %s, %s, %s,
    %s::jsonb, %s, %s, %s,
    %s, %s, %s,
    %s, %s, %s, %s,
    %s, %s, %s, %s, %s,
    %s, %s, %s, %s::jsonb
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
    inbound_score = CASE
        WHEN normalized_events.inbound_score IS NULL THEN EXCLUDED.inbound_score
        WHEN EXCLUDED.inbound_score IS NULL THEN normalized_events.inbound_score
        ELSE GREATEST(normalized_events.inbound_score, EXCLUDED.inbound_score)
    END,
    outbound_score = CASE
        WHEN normalized_events.outbound_score IS NULL THEN EXCLUDED.outbound_score
        WHEN EXCLUDED.outbound_score IS NULL THEN normalized_events.outbound_score
        ELSE GREATEST(normalized_events.outbound_score, EXCLUDED.outbound_score)
    END,
    score_source = COALESCE(EXCLUDED.score_source, normalized_events.score_source),
    inbound_threshold = COALESCE(EXCLUDED.inbound_threshold, normalized_events.inbound_threshold),
    outbound_threshold = COALESCE(EXCLUDED.outbound_threshold, normalized_events.outbound_threshold),
    disruptive_action = CASE
        WHEN normalized_events.waf_txn_id IS NOT NULL THEN normalized_events.disruptive_action
        ELSE EXCLUDED.disruptive_action
    END,
    waf_engine_mode = COALESCE(normalized_events.waf_engine_mode, EXCLUDED.waf_engine_mode),
    waf_http_code = COALESCE(normalized_events.waf_http_code, EXCLUDED.waf_http_code),
    detected = (normalized_events.detected OR EXCLUDED.detected),
    app_received = COALESCE(EXCLUDED.app_received, normalized_events.app_received),
    backend_effect = EXCLUDED.backend_effect,
    oracle_observation = EXCLUDED.oracle_observation,
    validity = EXCLUDED.validity,
    invalid_reason = EXCLUDED.invalid_reason,
    verdict = EXCLUDED.verdict,
    metric_cell = EXCLUDED.metric_cell,
    ruleset_version = COALESCE(EXCLUDED.ruleset_version, normalized_events.ruleset_version),
    secondary_reasons = EXCLUDED.secondary_reasons;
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


def _validate_staged_rows(cur, rows) -> None:
    """Verify newly scored Stage 4 CSV rows against staged waf_audit_events before import.

    Legacy CSVs without `ruleset_version` remain untouched for backward-compatible offline review.
    """
    candidates = []
    for row in rows:
        rver = row.get("ruleset_version")
        if is_missing(rver):
            continue
        if str(rver).strip() != _stage4.RULESET_VERSION:
            raise ValueError(f"Unsupported Stage 4 ruleset version: {rver}")
        if row.get("validity") == "VALID":
            candidates.append(row)
    if not candidates:
        return

    ids = [str(row["correlation_id"]) for row in candidates if row.get("state") in _stage4.WAF_STATES]
    staged = {}
    if ids:
        cur.execute("SELECT correlation_id, parsed FROM waf_audit_events WHERE correlation_id = ANY(%s)", (ids,))
        staged = {r["correlation_id"]: r["parsed"] for r in cur.fetchall()}

    for row in candidates:
        cid = str(row["correlation_id"])
        state = row.get("state")
        audit = staged.get(cid) if state in _stage4.WAF_STATES else None
        in_thresh = to_int(row.get("inbound_threshold"))
        out_thresh = to_int(row.get("outbound_threshold"))
        if state in _stage4.WAF_STATES:
            if not audit or audit.get("correlation_id") != cid:
                raise ValueError("Stage 4 decision has no matching staged audit; retain CSV and retry after staging")
            if in_thresh is None or out_thresh is None:
                raise ValueError("Stage 4 decision lacks recorded capture thresholds")
            if not is_missing(row.get("raw_log_ref")) and audit.get("raw_log_ref") and str(row["raw_log_ref"]) != str(audit.get("raw_log_ref")):
                raise ValueError("Stage 4 decision audit reference differs from staged evidence")

        oracle = {
            "correlation_id": cid,
            "backend_effect": {"true": True, "false": False}.get(str(row.get("backend_effect")).lower()),
        }
        decision = _stage4.correlate_event(
            {
                "correlation_id": cid,
                "label": row.get("label"),
                "client_status": to_int(row.get("client_status")),
            },
            audit,
            oracle,
            state,
            inbound_threshold=in_thresh,
            outbound_threshold=out_thresh,
        )
        if (decision["validity"], decision["metric_cell"]) != ("VALID", row.get("metric_cell")):
            raise ValueError("Stage 4 decision disagrees with staged evidence; import cancelled")
        if state in _stage4.WAF_STATES:
            csv_in = to_int(row.get("anomaly_score")) if not is_missing(row.get("anomaly_score")) else to_int(row.get("inbound_score"))
            if csv_in is not None and decision["inbound_score"] != csv_in:
                raise ValueError("Stage 4 inbound score differs from staged evidence")
            csv_out = to_int(row.get("outbound_score"))
            if csv_out is not None and decision["outbound_score"] != csv_out:
                raise ValueError("Stage 4 outbound score differs from staged evidence")


def sync_csv_to_event_db(csv_file: str, config_revision: str = "unknown", regression_pass_rate=None) -> bool:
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
                    _validate_staged_rows(cur, batch_rows)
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
