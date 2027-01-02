"""
Shared PostgreSQL Event-DB Client & Metrics Engine for WAFBench CLI.

Conforms to telemetry/schema.sql (Table 4.3 normalized_events & Table 4.6 evaluation_metrics)
and the Stage 5 Integration Contract:
- Only rows with validity == 'VALID' and metric_cell != 'PENDING_TELEMETRY'
  are included in DR, BR, FPR_D, FPR_B denominators.
- Gracefully falls back to dashboard/sample_events.json when PostgreSQL is offline.
"""

import json
import os
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAMPLE_EVENTS_PATH = os.path.join(BASE_DIR, "dashboard", "sample_events.json")

TARGET_FAMILIES = ["SQL Injection", "Reflected XSS", "Path Traversal", "SSRF"]


def normalize_family_name(family: Any) -> str:
    """Normalizes family_id variants into the 4 canonical OWASP vulnerability classes."""
    s = str(family or "").lower().strip()
    if "sql" in s:
        return "SQL Injection"
    if "xss" in s:
        return "Reflected XSS"
    if "path" in s or "traversal" in s or "lfi" in s:
        return "Path Traversal"
    if "ssrf" in s or "fetch" in s:
        return "SSRF"
    return str(family or "Other").strip() or "Other"


def fetch_events_and_config(
    limit: int = 10000,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], str]:
    """
    Fetches normalized_events and latest evaluation_metrics row from PostgreSQL event-db.
    Falls back to dashboard/sample_events.json if PostgreSQL is unreachable or empty.

    Returns:
        (events_list, latest_metrics_config, source_label)
    """
    metrics_cfg: Dict[str, Any] = {}
    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor

        conn = psycopg2.connect(
            host=os.getenv("EVENT_DB_HOST", "localhost"),
            port=int(os.getenv("EVENT_DB_PORT", "5432")),
            dbname=os.getenv("EVENT_DB_NAME", "wafbench_events"),
            user=os.getenv("EVENT_DB_USER", "telemetry_user"),
            password=os.getenv("EVENT_DB_PASSWORD", "telemetry_secret_pass"),
            cursor_factory=RealDictCursor,
            connect_timeout=2,
        )
        cur = conn.cursor()
        cur.execute(
            """SELECT * FROM normalized_events
               WHERE batch_id = (SELECT batch_id FROM normalized_events ORDER BY id DESC LIMIT 1)
               ORDER BY id DESC
               LIMIT %s;""",
            (max(1, int(limit)),),
        )
        rows = [dict(r) for r in cur.fetchall()]

        try:
            cur.execute("SELECT * FROM evaluation_metrics WHERE batch_id = %s;", (rows[0]["batch_id"] if rows else None,))
            m_row = cur.fetchone()
            if m_row:
                metrics_cfg = dict(m_row)
        except Exception:
            pass

        cur.close()
        conn.close()

        if rows:
            return rows, metrics_cfg, "PostgreSQL event-db"
    except Exception:
        pass

    if os.getenv("WAFBENCH_DEMO") == "1" and os.path.exists(SAMPLE_EVENTS_PATH):
        try:
            with open(SAMPLE_EVENTS_PATH, "r", encoding="utf-8") as fp:
                data = json.load(fp)
            if isinstance(data, list) and data:
                return data, metrics_cfg, "Offline Sample (sample_events.json)"
        except Exception:
            pass

    return [], metrics_cfg, "Empty"


def fetch_event_by_correlation_id(correlation_id: str) -> Optional[Dict[str, Any]]:
    """Queries a single correlated transaction from PostgreSQL event-db by X-Request-ID."""
    if not correlation_id:
        return None
    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor

        conn = psycopg2.connect(
            host=os.getenv("EVENT_DB_HOST", "localhost"),
            port=int(os.getenv("EVENT_DB_PORT", "5432")),
            dbname=os.getenv("EVENT_DB_NAME", "wafbench_events"),
            user=os.getenv("EVENT_DB_USER", "telemetry_user"),
            password=os.getenv("EVENT_DB_PASSWORD", "telemetry_secret_pass"),
            cursor_factory=RealDictCursor,
            connect_timeout=2,
        )
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM normalized_events WHERE correlation_id = %s LIMIT 1;",
            (correlation_id,),
        )
        row = cur.fetchone()
        cur.close()
        conn.close()
        if row:
            return dict(row)
    except Exception:
        pass
    return None


def is_contract_evaluable(event: Dict[str, Any]) -> bool:
    """
    Enforces the Integration Contract:
    Only events with validity == 'VALID' and metric_cell != 'PENDING_TELEMETRY'
    may enter quantitative metric denominators.
    """
    validity = str(event.get("validity") or "").strip().upper()
    cell = str(event.get("metric_cell") or "").strip().upper()
    return validity == "VALID" and bool(cell) and cell != "PENDING_TELEMETRY"


def compute_metrics_summary(
    events: List[Dict[str, Any]],
    metrics_cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Computes Table 5.2 quantitative KPIs (DR, BR, FPR_D, FPR_B, RPR)
    strictly via canonical telemetry.stage4.aggregate_metrics (case-level,
    separating Holdout, Burst, 500, and Website/M1 rows).
    """
    from telemetry import stage4

    agg = stage4.aggregate_metrics(events)
    attempted = agg["total_attempted"]
    evaluable = agg["eligible_cases"]
    invalid_cnt = agg["total_invalid"]
    inconclusive_cnt = agg["total_inconclusive"]

    den_dr = agg["denominators"]["dr"]
    den_br = agg["denominators"]["br"]
    den_fprd = agg["denominators"]["fpr_d"]
    den_fprb = agg["denominators"]["fpr_b"]

    rpr_val = None
    if metrics_cfg and metrics_cfg.get("regression_pass_rate") is not None:
        try:
            rpr_val = float(metrics_cfg["regression_pass_rate"])
        except Exception:
            rpr_val = None

    hold_num = agg["holdout_passed"]
    hold_den = agg["holdout_total"]
    if rpr_val is not None:
        rpr_rate_str = f"{rpr_val:.2f}%"
        rpr_num = str(hold_num) if hold_den > 0 else "-"
        rpr_den = str(hold_den) if hold_den > 0 else "-"
    elif agg["regression_pass_rate"] is not None:
        rpr_rate_str = f"{agg['regression_pass_rate']:.2f}%"
        rpr_num = str(hold_num)
        rpr_den = str(hold_den)
    else:
        rpr_rate_str = "Not Evaluated"
        rpr_num = "0"
        rpr_den = "0"

    return {
        "tp_d": agg["tp_d"],
        "fn_d": agg["fn_d"],
        "fp_d": agg["fp_d"],
        "tn_d": agg["tn_d"],
        "tp_b": agg["tp_b"],
        "fn_b": agg["fn_b"],
        "fn_b_star": agg["fn_b_star"],
        "fp_b": agg["fp_b"],
        "tn_b": agg["tn_b"],
        "detection_rate": agg["detection_rate"],
        "blocking_rate": agg["blocking_rate"],
        "detection_fpr": agg["detection_fpr"],
        "blocking_fpr": agg["blocking_fpr"],
        "regression_pass_rate": rpr_val if rpr_val is not None else agg["regression_pass_rate"],
        "attempted": attempted,
        "valid": evaluable,
        "evaluable": evaluable,
        "invalid": invalid_cnt,
        "inconclusive": inconclusive_cnt,
        "rows": [
            {
                "name": "Detection Rate (DR)",
                "formula": "TP_D / (TP_D + FN_D)",
                "rate_str": f"{agg['detection_rate']:.2f}%" if agg["detection_rate"] is not None else "Not Evaluated",
                "num": str(agg["tp_d"]),
                "den": str(den_dr),
                "attempted": str(attempted),
                "evaluable": str(evaluable),
                "invalid": str(invalid_cnt),
                "inconclusive": str(inconclusive_cnt),
            },
            {
                "name": "Blocking Rate (BR)",
                "formula": "TP_B / (TP_B + FN_B)",
                "rate_str": f"{agg['blocking_rate']:.2f}%" if agg["blocking_rate"] is not None else "Not Evaluated",
                "num": str(agg["tp_b"]),
                "den": str(den_br),
                "attempted": str(attempted),
                "evaluable": str(evaluable),
                "invalid": str(invalid_cnt),
                "inconclusive": str(inconclusive_cnt),
            },
            {
                "name": "Detection FPR (FPR_D)",
                "formula": "FP_D / (FP_D + TN_D)",
                "rate_str": f"{agg['detection_fpr']:.2f}%" if agg["detection_fpr"] is not None else "Not Evaluated",
                "num": str(agg["fp_d"]),
                "den": str(den_fprd),
                "attempted": str(attempted),
                "evaluable": str(evaluable),
                "invalid": str(invalid_cnt),
                "inconclusive": str(inconclusive_cnt),
            },
            {
                "name": "Blocking FPR (FPR_B)",
                "formula": "FP_B / (FP_B + TN_B)",
                "rate_str": f"{agg['blocking_fpr']:.2f}%" if agg["blocking_fpr"] is not None else "Not Evaluated",
                "num": str(agg["fp_b"]),
                "den": str(den_fprb),
                "attempted": str(attempted),
                "evaluable": str(evaluable),
                "invalid": str(invalid_cnt),
                "inconclusive": str(inconclusive_cnt),
            },
            {
                "name": "Regression Pass Rate (RPR)",
                "formula": "Passed Holdout / Evaluated",
                "rate_str": rpr_rate_str,
                "num": rpr_num,
                "den": rpr_den,
                "attempted": str(attempted),
                "evaluable": str(evaluable),
                "invalid": str(invalid_cnt),
                "inconclusive": str(inconclusive_cnt),
            },
        ],
    }


def compute_family_breakdown(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Computes DR, BR, FPR_D, and FPR_B separately for each of the 4 OWASP
    vulnerability families via canonical telemetry.stage4.summarize_by_family.
    """
    from telemetry import stage4

    rows = stage4.summarize_by_family(
        events,
        families=TARGET_FAMILIES,
        normalizer=normalize_family_name,
    )
    return [
        {
            "family": r["family"],
            "tested": r["tested"],
            "dr": f"{r['dr_pct']:.1f}%" if r["dr_pct"] is not None else "N/A",
            "br": f"{r['br_pct']:.1f}%" if r["br_pct"] is not None else "N/A",
            "fpr_d": f"{r['fpr_d_pct']:.1f}%" if r["fpr_d_pct"] is not None else "N/A",
            "fpr_b": f"{r['fpr_b_pct']:.1f}%" if r["fpr_b_pct"] is not None else "N/A",
        }
        for r in rows
    ]
