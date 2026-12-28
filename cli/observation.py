"""Versioned, read-only interpretation of client, audit and backend observations."""

import os
import time
from uuid import UUID

from telemetry.log_parser import is_valid_detection_rule

FIELDS = (
    "schema_version", "http_status", "audit_status", "audit_wait_ms", "audit_ref",
    "inbound_score", "outbound_score", "score_source", "outbound_score_source",
    "inbound_threshold", "outbound_threshold", "threshold_source", "validity",
    "verdict", "metric_cell", "reason", "audit_reason", "waf_txn_id",
)
RETRY = {"pending", "expired", "source_error"}
SCHEMA = 2


def number(value):
    text = str(value).strip()
    if not text.isascii() or not text.isdigit() or len(text) > 9:
        return None
    return int(text)


def limits(inbound=None):
    inbound = os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5") if inbound is None else inbound
    return number(inbound) or None, number(os.getenv("CRS_OUTBOUND_ANOMALY_THRESHOLD", "4")) or None


def local(row):
    return (row.get("state") in ("Blocking", "DetectionOnly")
            and str(row.get("target", "")).casefold() != "website")


def snapshot(raw, thresholds=None):
    """Read old rows conservatively. Never derive an action from an HTTP code."""
    row = dict(raw)
    code = number(row.get("http_status", row.get("status_code")))
    current = str(row.get("schema_version")) == str(SCHEMA)
    inbound = number(row.get("inbound_score", row.get("anomaly_score")))
    outbound = number(row.get("outbound_score"))
    if thresholds is not None:
        row.update(inbound_threshold=thresholds[0], outbound_threshold=thresholds[1],
                   threshold_source="capture", audit_status="pending")
        inbound = outbound = None
    row.update(schema_version=SCHEMA, http_status=code, status_code=code,
               inbound_threshold=number(row.get("inbound_threshold")) or None,
               outbound_threshold=number(row.get("outbound_threshold")) or None)
    row.setdefault("threshold_source", "recorded" if row["inbound_threshold"] else "unknown")
    effect = str(row.get("backend_effect")).strip().lower()
    row["backend_effect"] = {"true": True, "false": False}.get(effect)
    row.setdefault("audit_wait_ms", None)
    row.setdefault("audit_reason", "")
    row.setdefault("validity", "I_UNPAIRED")
    row.setdefault("verdict", "INCONCLUSIVE")
    row.setdefault("metric_cell", None)
    row.setdefault("reason", row.get("invalid_reason") or "unpaired_observation")
    if not code or code >= 500:
        row.update(validity="E_HEALTH", verdict="INVALID", metric_cell=None, reason="http_or_transport_error")
    elif row["backend_effect"] is None and row.get("metric_cell"):
        row.update(validity="I_UNPAIRED", verdict="INCONCLUSIVE", metric_cell=None, reason="missing_oracle")
    status = row.get("audit_status") if current or thresholds is not None else "legacy"
    if not local(row):
        status = "not_applicable"
        row.update(inbound_threshold=None, outbound_threshold=None, threshold_source="not_applicable",
                   audit_reason="no_local_waf", score_source="not_applicable",
                   outbound_score_source="not_applicable", matched_rules="")
    elif status == "legacy":
        row.update(audit_reason="legacy_unverified", score_source="legacy" if inbound is not None else "unknown",
                   outbound_score_source="legacy" if outbound is not None else "unknown")
    elif status not in RETRY | {"matched"}:
        status = "source_error"
        row["audit_reason"] = "invalid_audit_state"
    if status not in {"matched", "legacy"}:
        inbound = outbound = None
        if local(row):
            row.update(score_source="unknown", outbound_score_source="unknown", matched_rules="")
    action = row.get("waf_action")
    if status == "not_applicable":
        action = "N/A"
    elif status != "matched" or action not in ("allow", "block"):
        action = "unknown"
    row.update(audit_status=status, waf_action=action, anomaly_score=inbound,
               inbound_score=inbound, outbound_score=outbound)
    row.setdefault("score_source", "unknown")
    row.setdefault("outbound_score_source", "unknown")
    for key in ("score_source", "outbound_score_source"):
        if row[key] not in ("estimated", "measured", "unknown", "not_applicable", "legacy"):
            row[key] = "unknown"
    return row


def attach(row, audit):
    """One exact client/audit join. Preserve the client clock and Stage 4 fields."""
    cid = row.get("correlation_id")
    try:
        valid = UUID(str(cid)).version == 4
    except ValueError:
        valid = False
    if not valid or not isinstance(audit, dict) or audit.get("correlation_id") != cid:
        row.update(audit_status="source_error", audit_reason="uuid_mismatch")
        return
    if audit.get("waf_http_code") not in ("", None) and number(audit["waf_http_code"]) != row["http_status"]:
        row.update(audit_status="source_error", audit_reason="http_mismatch")
        return
    mode = audit.get("waf_engine_mode")
    if ((mode == "DetectionOnly" and row.get("state") == "Blocking") or
            (mode in ("Enabled", "On") and row.get("state") == "DetectionOnly")):
        row.update(audit_status="source_error", audit_reason="mode_mismatch")
        return
    rules = audit.get("matched_rule_ids") or []
    if not isinstance(rules, (list, tuple)):
        row.update(audit_status="source_error", audit_reason="malformed_audit")
        return
    action = audit.get("disruptive_action")
    if action not in ("allow", "block") or (
        action == "block" and (row.get("state") == "DetectionOnly" or audit.get("waf_engine_mode") == "DetectionOnly")
    ):
        action = "unknown"
    inbound = number(audit.get("inbound_score", audit.get("anomaly_score")))
    outbound = number(audit.get("outbound_score"))
    row.update(audit_status="matched", waf_action=action, inbound_score=inbound, anomaly_score=inbound,
               outbound_score=outbound, audit_ref=audit.get("raw_log_ref"), waf_txn_id=audit.get("waf_txn_id"),
               matched_rules=";".join(str(x) for x in rules if is_valid_detection_rule(x)),
               score_source=audit.get("score_source") or "legacy" if inbound is not None else "unknown",
               outbound_score_source=audit.get("outbound_score_source") or "legacy" if outbound is not None else "unknown",
               audit_reason="" if inbound is not None else "score_unavailable")


def probe_row(raw, evidence, thresholds):
    row = snapshot(raw, thresholds)
    if local(row):
        if evidence.get("found"):
            attach(row, evidence)
        else:
            status = evidence.get("audit_status", "expired")
            row.update(audit_status=status, audit_reason="audit_source_unavailable" if status == "source_error"
                       else "no_matching_audit")
        if row["audit_status"] != "matched" and row.get("metric_cell"):
            row.update(validity="I_UNATTRIBUTED", verdict="INCONCLUSIVE", metric_cell=None,
                       reason=row["audit_reason"])
        row["audit_wait_ms"] = evidence.get("audit_wait_ms")
    return row


def reconcile(rows, timeout=0.0, lookup=None):
    """Refresh only incomplete v2 observations in place. No traffic or oracle replay."""
    from telemetry import db

    pending = {}
    for row in rows:
        if local(row) and row.get("audit_status") in RETRY:
            cid = row.get("correlation_id")
            if not cid:
                row.update(audit_status="source_error", audit_reason="missing_uuid")
            else:
                pending.setdefault(cid, []).append(row)
    start = time.monotonic()
    while pending:
        error = False
        try:
            records = (lookup or db.fetch_waf_audit_events_batch)(list(pending))
        except db.AuditSourceError:
            records = {}
            error = True
        elapsed = time.monotonic() - start
        for cid in list(pending):
            if cid not in records and not error and elapsed < timeout:
                continue
            for row in pending.pop(cid):
                row["audit_wait_ms"] = round(float(row.get("audit_wait_ms") or 0) + elapsed * 1000, 3)
                if cid in records:
                    attach(row, records[cid])
                elif error:
                    row.update(audit_status="source_error", audit_reason="audit_source_unavailable")
                else:
                    row.update(audit_status="expired", audit_reason="no_matching_audit")
        if pending:
            time.sleep(min(0.15, max(0, timeout - elapsed)))
    return rows


def inbound_flag(row):
    score, threshold = number(row.get("inbound_score")), number(row.get("inbound_threshold"))
    if not local(row) or row.get("audit_status") not in ("matched", "legacy") or score is None or not threshold:
        return None
    return score >= threshold


def ratio(count, total):
    return f"{count}/{total}" if total else "N/A"
