"""Unified CLI session log storage, plotting-ready CSV export, and Rich log viewer."""

import csv
import json
import math
import os
import re
import tempfile
from contextlib import contextmanager
from threading import RLock
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table

from cli.log_filter import Selection
from cli.observation import FIELDS, RETRY, attach, inbound_flag, local, ratio, reconcile, snapshot
from cli.severity import format_severity, severity_legend
from cli.ui.db_client import fetch_events_and_config
from cli.ui.renderables import render_ascii_donut_chart
from cli.ui.sanitizers import safe_str
from cli.ui.theme import DEFAULT_BOX
from telemetry.export_snapshot import build_snapshot, snapshot_path

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SESSION_FILE = os.getenv("WAFBENCH_SESSION_FILE") or os.path.join(
    REPO_ROOT, "runner", "results", "cli_session_logs.json"
)
MAX_SESSION_ROWS = 5000
# One run per CLI or TUI process. Every row created by this process carries it.
SESSION_RUN_ID = os.getenv("WAFBENCH_SESSION_RUN_ID") or (
    f"ses-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid4().hex[:6]}"
)

CSV_COLUMNS = [
    "timestamp",
    "run_type",
    "target",
    "state",
    "case_id",
    "family",
    "label",
    "method",
    "endpoint",
    "status_code",
    "latency_ms",
    "waf_action",
    "anomaly_score",
    "matched_rules",
    "backend_effect",
    "correlation_id",
    *FIELDS,
    "run_id",
]


def load_session_logs() -> List[Dict[str, Any]]:
    try:
        if os.path.exists(SESSION_FILE):
            with open(SESSION_FILE, "r", encoding="utf-8") as fp:
                data = json.load(fp)
            if isinstance(data, list):
                return data[-MAX_SESSION_ROWS:]
    except Exception:
        pass
    return []


_mutex = RLock()


@contextmanager
def _session_lock():
    directory = os.path.dirname(SESSION_FILE)
    os.makedirs(directory, exist_ok=True)
    with _mutex, open(SESSION_FILE + ".lock", "a") as lock:
        if os.name == "posix":
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _save_session_logs(rows):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.path.dirname(SESSION_FILE),
                                     delete=False) as fp:
        try:
            json.dump(rows[-MAX_SESSION_ROWS:], fp, indent=2)
        except Exception:
            os.unlink(fp.name)
            raise
    if os.getenv("WAFBENCH_IN_DOCKER") == "1":
        try:
            os.chmod(fp.name, 0o644)
        except OSError:
            pass
    os.replace(fp.name, SESSION_FILE)


def append_session_rows(rows: List[Dict[str, Any]]) -> int:
    with _session_lock():
        existing = load_session_logs()
        if rows:
            existing.extend(dict(r, run_id=r.get("run_id") or SESSION_RUN_ID) for r in rows)
            _save_session_logs(existing)
        return min(len(existing), MAX_SESSION_ROWS)


def review_session(rows, lookup=None):
    """Join legacy client history in memory. Never infer historical limits from current settings."""
    from telemetry import db

    reviewed = [snapshot(r) for r in rows]
    candidates = [r for r in reviewed if r["audit_status"] == "legacy" and r.get("correlation_id")]
    if candidates:
        try:
            records = (lookup or db.fetch_waf_audit_events_batch)([r["correlation_id"] for r in candidates])
        except db.AuditSourceError:
            for row in candidates:
                row.update(audit_status="source_error", audit_reason="legacy_source_unavailable")
            return reviewed
        for row in candidates:
            record = records.get(row["correlation_id"])
            if record is not None:
                attach(row, record)
    return reviewed


def refresh_session_audits(lookup=None):
    """Apply late audit information by UUID without overwriting a concurrent append or clear."""
    candidates = [dict(r) for r in load_session_logs() if r.get("audit_status") in RETRY and local(r)]
    if not candidates:
        return 0
    original = {r["correlation_id"]: dict(r) for r in candidates if r.get("correlation_id")}
    refreshed = {r.get("correlation_id"): r for r in reconcile(candidates, lookup=lookup)}
    matched = 0
    with _session_lock():
        latest = load_session_logs()
        dirty = False
        for row in latest:
            cid = row.get("correlation_id")
            if cid in original and row == original[cid]:
                row.update(refreshed[cid])
                dirty = True
                matched += row["audit_status"] == "matched"
        if dirty:
            _save_session_logs(latest)
    return matched


def clear_session_logs(rows: Optional[List[Dict[str, Any]]] = None) -> int:
    """Remove exactly these rows, or the whole session when none are given. Returns how many went."""
    with _session_lock():
        latest = load_session_logs()
        keep: List[Dict[str, Any]] = []
        if rows is not None:
            ids = {r["correlation_id"] for r in rows if r.get("correlation_id")}
            without_id = [r for r in rows if not r.get("correlation_id")]
            keep = [r for r in latest if r.get("correlation_id") not in ids and r not in without_id]
            if len(keep) == len(latest):
                return 0
        if keep:
            _save_session_logs(keep)
        elif os.path.exists(SESSION_FILE):
            os.remove(SESSION_FILE)
        return len(latest) - len(keep)


def confirm_and_clear(console: Console, assume_yes: bool = False) -> int:
    """Ask before deleting the whole session. Rows added while the question is open are kept."""
    rows = load_session_logs()
    if not rows:
        console.print("[yellow]The session log is already empty.[/yellow]")
        return 0
    if not assume_yes:
        try:
            sure = Confirm.ask(f"Delete all {len(rows)} session rows? This cannot be undone", console=console, default=False)
        except EOFError:
            sure = False
        if not sure:
            console.print("[yellow]Nothing deleted.[/yellow]")
            return 0
    removed = clear_session_logs(rows)
    console.print(f"[bold green][OK][/bold green] Deleted {removed} session rows.")
    return removed


def _clean_text(value: Any, default: str = "") -> str:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, float):
        if not math.isfinite(value):
            return default
        if value.is_integer():
            return str(int(value))
    text = str(value).strip()
    if not text or text.lower() == "nan":
        return default
    return text


def _parse_int(value: Any) -> Optional[int]:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        f = float(value)
        if not math.isfinite(f):
            return None
        return int(round(f))
    except (TypeError, ValueError):
        return None


def _parse_latency(value: Any) -> Optional[float]:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        f = float(value)
        if not math.isfinite(f) or f < 0.0:
            return None
        return f
    except (TypeError, ValueError):
        return None


def _parse_rules(value: Any) -> List[str]:
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, list):
        out: List[str] = []
        for item in value:
            cleaned = _clean_text(item)
            if cleaned:
                out.append(cleaned)
        return out
    if isinstance(value, float):
        if not math.isfinite(value):
            return []
        raw = str(int(value)) if value.is_integer() else str(value)
    else:
        raw = str(value).strip()
        if not raw or raw.lower() == "nan":
            return []
    return [tok.strip() for tok in re.split(r"[;,]", raw) if tok.strip() and tok.strip().lower() != "nan"]


def _interpolate(sorted_vals: List[float], pct: float) -> Optional[float]:
    """Linear interpolation between the two nearest samples, not rounded."""
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    low = math.floor(k)
    high = math.ceil(k)
    if low == high:
        return sorted_vals[low]
    return sorted_vals[low] * (high - k) + sorted_vals[high] * (k - low)


def _percentile(sorted_vals: List[float], pct: float) -> Optional[float]:
    val = _interpolate(sorted_vals, pct)
    return None if val is None else round(val, 2)


def latency_stats(values: List[float], total: int) -> Dict[str, Any]:
    """Describe the valid samples of one group. Values stay unrounded, None means no sample."""
    vals = sorted(values)
    return {
        "valid": len(vals),
        "total": total,
        "min": vals[0] if vals else None,
        "p50": _interpolate(vals, 50.0),
        "avg": sum(vals) / len(vals) if vals else None,
        "p95": _interpolate(vals, 95.0),
        "max": vals[-1] if vals else None,
    }


def http_group(code: Optional[int]) -> str:
    if not code:
        return "No response"
    if code == 403:
        return "HTTP 403"
    return "Other 4xx" if 400 <= code < 500 else f"HTTP {code // 100}xx"


def _group_latency(pairs: List[Tuple[str, Optional[float]]]) -> Dict[str, Dict[str, Any]]:
    groups: Dict[str, List[Optional[float]]] = {}
    for name, value in pairs:
        groups.setdefault(name, []).append(value)
    return {name: latency_stats([v for v in vals if v is not None], len(vals)) for name, vals in sorted(groups.items())}


def _mixed_conditions(rows: List[Dict[str, Any]]) -> List[str]:
    """Why latency groups in this selection should not be compared as if only the WAF changed."""
    def distinct(key):
        return sorted({_clean_text(r.get(key)) for r in rows} - {""})

    found = []
    if len(distinct("target")) > 1:
        found.append(f"{len(distinct('target'))} apps")
    if len(distinct("run_type")) > 1:
        found.append("different load (" + ", ".join(distinct("run_type")) + ")")
    cases: Dict[str, Counter] = {}
    for r in rows:
        cases.setdefault(_clean_text(r.get("state"), "Unknown"), Counter())[_clean_text(r.get("case_id"))] += 1
    if len(cases) > 1 and len({frozenset(c.items()) for c in cases.values()}) > 1:
        found.append("modes did not send the same cases")
    return found


def compute_session_metrics(
    rows: List[Dict[str, Any]],
    inbound_threshold: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Single source of truth for measured session metrics across TUI Logs, CLI, and Reports.
    """
    if inbound_threshold is None:
        try:
            inbound_threshold = int(os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"))
        except (TypeError, ValueError):
            inbound_threshold = 5

    rows = [snapshot(r) for r in rows]
    eligible = [r for r in rows if local(r)]
    audit_counts = Counter(r["audit_status"] for r in eligible)
    sources = Counter(r["score_source"] for r in eligible)
    thresholds = sorted({r["inbound_threshold"] for r in eligible if r["inbound_threshold"]})
    outbound_limits = sorted({r["outbound_threshold"] for r in eligible if r["outbound_threshold"]})
    scored = outbound_known = outbound_hits = either_hits = http_200_unknown = http_200_website = 0
    total = len(rows)
    c_403 = 0
    c_200 = 0
    c_other = 0
    waf_rows_count = 0
    waf_flagged = 0
    http_200_flagged = 0
    http_200_waf_unflagged = 0
    http_200_direct = 0

    latencies: List[float] = []
    lat_by_state: List[Tuple[str, Optional[float]]] = []
    lat_by_http: List[Tuple[str, Optional[float]]] = []
    rule_counter: Counter[str] = Counter()
    state_acc: Dict[str, Dict[str, Any]] = {}
    family_acc: Dict[str, Dict[str, Any]] = {}

    def _ensure_bucket(store: Dict[str, Dict[str, Any]], key: str) -> Dict[str, Any]:
        if key not in store:
            store[key] = {
                "total": 0,
                "c_403": 0,
                "c_200": 0,
                "c_other": 0,
                "flagged": 0,
                "latencies": [],
                "rules": Counter(),
            }
        return store[key]

    for r in rows:
        code = _parse_int(r.get("status_code"))
        # A failed connection has no response time, even if a duration was recorded for it.
        lat = _parse_latency(r.get("latency_ms")) if code else None
        rules = _parse_rules(r.get("matched_rules"))
        state = _clean_text(r.get("state"), "Unknown")
        family = _clean_text(r.get("family"), "Unknown")

        is_direct = state == "Direct-to-App"
        is_flagged = inbound_flag(r)
        out = r["outbound_score"]
        out_hit = None
        if local(r) and out is not None and r["outbound_threshold"]:
            out_hit = out >= r["outbound_threshold"]
            outbound_known += 1
            outbound_hits += out_hit
        either_hits += bool(is_flagged or out_hit)
        if local(r):
            scored += is_flagged is not None
            waf_rows_count += 1
            if is_flagged:
                waf_flagged += 1

        if code == 403:
            c_403 += 1
        elif code == 200:
            c_200 += 1
            if str(r.get("target", "")).casefold() == "website":
                http_200_website += 1
            elif is_direct:
                http_200_direct += 1
            elif is_flagged is None:
                http_200_unknown += 1
            elif is_flagged:
                http_200_flagged += 1
            else:
                http_200_waf_unflagged += 1
        else:
            c_other += 1

        if lat is not None:
            latencies.append(lat)
        lat_by_state.append((state, lat))
        lat_by_http.append((http_group(code), lat))

        for rid in rules:
            rule_counter[rid] += 1

        for store, key in ((state_acc, state), (family_acc, family)):
            b = _ensure_bucket(store, key)
            b["total"] += 1
            if code == 403:
                b["c_403"] += 1
            elif code == 200:
                b["c_200"] += 1
            else:
                b["c_other"] += 1
            if is_flagged:
                b["flagged"] += 1
            if lat is not None:
                b["latencies"].append(lat)
            for rid in rules:
                b["rules"][rid] += 1

    latencies.sort()
    lat_min = round(latencies[0], 2) if latencies else None
    lat_p50 = _percentile(latencies, 50.0)
    lat_avg = round(sum(latencies) / len(latencies), 2) if latencies else None
    lat_p95 = _percentile(latencies, 95.0)
    lat_max = round(latencies[-1], 2) if latencies else None

    def _finalize_buckets(store: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for k, v in store.items():
            lats = v["latencies"]
            out[k] = {
                "total": v["total"],
                "c_403": v["c_403"],
                "c_200": v["c_200"],
                "c_other": v["c_other"],
                "flagged": v["flagged"],
                "avg_lat_ms": round(sum(lats) / len(lats), 2) if lats else None,
                "top_rules": sorted(v["rules"].items(), key=lambda x: (-x[1], x[0])),
            }
        return out

    by_family_raw = _finalize_buckets(family_acc)
    by_family_sorted = dict(
        sorted(by_family_raw.items(), key=lambda item: (-item[1]["total"], item[0]))
    )

    return {
        "inbound_threshold": thresholds[0] if len(thresholds) == 1 else inbound_threshold,
        "threshold_label": "/".join(map(str, thresholds)) or "N/A",
        "outbound_label": "/".join(map(str, outbound_limits)) or "N/A",
        "audit_counts": dict(audit_counts),
        "score_sources": dict(sources),
        "legacy_count": audit_counts["legacy"],
        "audit_matched": audit_counts["matched"],
        "audit_coverage": ratio(audit_counts["matched"], len(eligible)),
        "audit_unknown": len(eligible) - audit_counts["matched"],
        "score_known": scored,
        "score_unknown": len(eligible) - scored,
        "flagged_ratio": ratio(waf_flagged, scored),
        "outbound_ratio": ratio(outbound_hits, outbound_known),
        "either_hits": either_hits,
        "http_200_unknown": http_200_unknown,
        "http_200_website": http_200_website,
        "br": None,  # session summaries have no verified paired baseline / oracle cohort
        "verified_kpi_scope": "operational_only",
        "unique_requests": len({r["correlation_id"] for r in rows if r.get("correlation_id")}),
        "action_block": sum(r["waf_action"] == "block" for r in eligible),
        "total": total,
        "c_403": c_403,
        "c_200": c_200,
        "c_other": c_other,
        "pct_403": (c_403 / total * 100.0) if total > 0 else 0.0,
        "pct_200": (c_200 / total * 100.0) if total > 0 else 0.0,
        "pct_other": (c_other / total * 100.0) if total > 0 else 0.0,
        "waf_rows_count": waf_rows_count,
        "waf_flagged": waf_flagged,
        "waf_flagged_pct": (waf_flagged / scored * 100.0) if scored else None,
        "http_200_flagged": http_200_flagged,
        "http_200_waf_unflagged": http_200_waf_unflagged,
        "http_200_direct": http_200_direct,
        "lat_min": lat_min,
        "lat_p50": lat_p50,
        "lat_avg": lat_avg,
        "lat_p95": lat_p95,
        "lat_max": lat_max,
        "latency": {
            "all": latency_stats(latencies, total),
            "by_state": _group_latency(lat_by_state),
            "by_http": _group_latency(lat_by_http),
            "audit_wait": latency_stats(
                [w for w in (_parse_latency(r.get("audit_wait_ms")) for r in eligible) if w is not None], len(eligible)
            ),
            "mixed": _mixed_conditions(rows),
        },
        "by_state": _finalize_buckets(state_acc),
        "by_family": by_family_sorted,
        "top_rules": sorted(rule_counter.items(), key=lambda x: (-x[1], x[0])),
    }


def export_session_csv(
    output_path: Optional[str] = None,
    fallback_target: str = "lab_express",
    include_db_fallback: bool = False,
    review_legacy: bool = False,
    selection: Optional[Selection] = None,
) -> Tuple[str, int]:
    """
    Exports the selected rows, or the whole session when nothing is selected, as a
    versioned CSV directly readable by pandas.read_csv() for Python plotting.
    A .snapshot.json file next to it records the filter, the counts and every ID.
    An empty result stays empty: event-db is used only when the caller asks for it.
    Returns (saved_path, row_count) or ("", 0) when no data exists.
    """
    if selection is None:
        logs = load_session_logs()
        selection = Selection(logs, len(logs), {"scope": "whole session"})
    rows_to_export: List[Dict[str, Any]] = []
    data_source = "session log"

    if selection.rows:
        rows_to_export = review_session(selection.rows) if review_legacy else list(selection.rows)
    elif include_db_fallback and not selection.total:
        events, _, source = fetch_events_and_config(limit=MAX_SESSION_ROWS)
        if events and source == "PostgreSQL event-db":
            data_source = "event-db"
            selection = Selection(events, len(events), {"scope": "latest batch in event-db"})
            for ev in events:
                raw_ts = ev.get("created_at") if ev.get("created_at") is not None else ev.get("timestamp")
                if isinstance(raw_ts, datetime):
                    ts_val = raw_ts.strftime("%Y-%m-%d %H:%M:%S")
                else:
                    ts_val = str(raw_ts or "")

                raw_rules = ev.get("matched_rule_ids")
                if isinstance(raw_rules, list):
                    rules_str = ";".join(str(x) for x in raw_rules if str(x).strip())
                else:
                    rules_str = str(raw_rules or "")

                status_val = ev.get("client_status")
                if status_val is None:
                    status_val = ev.get("status_code", "")
                lat_val = ev.get("latency_ms")
                score_val = ev.get("inbound_score")
                effect_val = ev.get("backend_effect")

                rows_to_export.append({
                    "timestamp": ts_val,
                    "run_type": "batch",
                    "target": ev.get("target") or fallback_target,
                    "state": ev.get("state", ""),
                    "case_id": ev.get("case_id", ""),
                    "family": ev.get("family_id") or ev.get("family") or "",
                    "label": ev.get("label", ""),
                    "method": ev.get("method", ""),
                    "endpoint": ev.get("endpoint", ""),
                    "status_code": status_val if status_val is not None else "",
                    "latency_ms": lat_val if lat_val is not None else "",
                    "waf_action": ev.get("disruptive_action") or "",
                    "anomaly_score": score_val if score_val is not None else "",
                    "matched_rules": rules_str,
                    "backend_effect": "" if effect_val is None else str(effect_val),
                    "correlation_id": ev.get("correlation_id", ""),
                    "run_id": ev.get("run_id") or "",
                })

    if not rows_to_export:
        return "", 0

    if output_path:
        path = os.path.abspath(output_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
    else:
        results_dir = os.path.join(REPO_ROOT, "runner", "results")
        os.makedirs(results_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(results_dir, f"wafbench_{stamp}.csv")
        suffix = 1
        while os.path.exists(path) or snapshot_path(path).exists():
            path = os.path.join(results_dir, f"wafbench_{stamp}_{suffix}.csv")
            suffix += 1

    rows_to_export = [{k: v for k, v in snapshot(r).items() if k in CSV_COLUMNS} for r in rows_to_export]
    record_path = snapshot_path(path)
    if record_path.exists():
        raise FileExistsError(f"Snapshot already exists: {record_path}")
    with open(path, "x", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows_to_export)
    with open(path, "rb") as fp:
        record = build_snapshot(
            [r.get("correlation_id") for r in rows_to_export], fp.read(), data_source,
            selection.filters, "newest first" if data_source == "event-db" else "as logged, oldest first",
            selection.total,
        )
    with open(record_path, "x", encoding="utf-8") as fp:
        json.dump(record, fp, indent=2)

    return path, len(rows_to_export)


def score_text(row):
    if not local(row):
        return "N/A"
    score = row.get("inbound_score")
    prefix = {"measured": "", "estimated": "~"}.get(row.get("score_source"), "?")
    return f"{prefix}{score if score is not None else '-'}/{row.get('inbound_threshold') or '?'}"


def evidence_summary(m):
    yield "Audit matched / eligible", m["audit_coverage"]
    yield "Inbound flagged / scored", m["flagged_ratio"]
    yield "No audit / unclassified", f"{m['audit_unknown']} / {m['score_unknown']}"
    yield "Outbound hits / scored", f"{m['outbound_ratio']} (limit {m['outbound_label']})"
    yield "Either limit reached", str(m["either_hits"])
    yield "Audit block / BR", f"{m['action_block']} / N/A (requires paired oracle)"
    yield "HTTP 200 unknown / web", f"{m['http_200_unknown']} / {m['http_200_website']}"
    yield "Score sources", ", ".join(f"{k} {v}" for k, v in sorted(m["score_sources"].items())) or "N/A"
    if m["score_unknown"]:
        yield "Scoring exclusions", "Missing audit, score or capture limit"
    if m["legacy_count"]:
        yield "Legacy rows", f"{m['legacy_count']} unverified, missing limits excluded"


def format_ms(value: Optional[float]) -> str:
    return "N/A" if value is None else f"{value:.2f}"


def latency_rows(latency: Dict[str, Any]) -> List[List[str]]:
    """Table rows shared by Studio, the CLI and the PDF. A group is listed only when it splits the rows."""
    groups = [("All", latency["all"])]
    for part in ("by_state", "by_http"):
        if len(latency[part]) > 1:
            groups.extend(latency[part].items())
    return [
        [name, f"{s['valid']}/{s['total']}", *(format_ms(s[k]) for k in ("min", "p50", "avg", "p95", "max"))]
        for name, s in groups
    ]


LATENCY_COLUMNS = ["Group", "Valid", "Min", "p50", "Avg", "p95", "Max"]
LATENCY_LEGEND = (
    "p50: half of the valid requests took this long or less. p95: 95% did. "
    "Valid: an HTTP response came back, errors such as 500 included."
)


def latency_warning(latency: Dict[str, Any]) -> str:
    return "Do not compare these groups directly: " + ", ".join(latency["mixed"]) + "." if latency["mixed"] else ""


def latency_table(latency: Dict[str, Any]) -> Table:
    table = Table(box=DEFAULT_BOX, expand=True, caption_justify="left")
    for name in LATENCY_COLUMNS:
        table.add_column(name, justify="left" if name == "Group" else "right", no_wrap=True)
    for row in latency_rows(latency):
        table.add_row(*row)
    wait = latency["audit_wait"]
    notes = [LATENCY_LEGEND]
    if wait["valid"]:
        notes.append(f"Audit wait is not included: p50 {format_ms(wait['p50'])}, max {format_ms(wait['max'])} ms.")
    notes.append(latency_warning(latency))
    table.caption = " ".join(n for n in notes if n)
    return table


def render_session_logs(
    console: Console,
    logs: Optional[List[Dict[str, Any]]] = None,
    last_burst: Optional[Dict[str, Any]] = None,
    tail: int = 25,
) -> None:
    """Renders circular Donut distribution chart, Burst summary, and recent unified rows."""
    rows = [snapshot(r) for r in logs] if logs is not None else review_session(load_session_logs())
    total = len(rows)
    if total == 0:
        console.print(Panel(
            "[dim]No requests logged yet. Run [bold]probe[/bold] or [bold]burst[/bold] first.[/dim]",
            title="[bold]SESSION LOGS & SUMMARY[/bold]",
            box=DEFAULT_BOX,
        ))
        return

    m = compute_session_metrics(rows)
    in_thresh = m["inbound_threshold"]
    c_403 = m["c_403"]
    c_200 = m["c_200"]
    c_other = m["c_other"]
    pct_403 = m["pct_403"]
    pct_200 = m["pct_200"]
    pct_other = m["pct_other"]

    donut = render_ascii_donut_chart(
        [
            ("HTTP 403", c_403, "bright_cyan", "#"),
            ("HTTP 200", c_200, "bright_green", "="),
            ("Other / Error", c_other, "bright_magenta", "!"),
        ],
        radius=9.0,
        r_inner=5.0,
        include_callouts=False,
    )

    stats = Table(box=DEFAULT_BOX, expand=True, show_header=True)
    stats.add_column("Summary Metric", style="bold cyan", width=24)
    stats.add_column("Value", style="bold white", width=22)
    stats.add_column("Notes", style="dim white")
    stats.add_row("Total Logged Rows", str(total), "Export with: ./wafbench logs --export")
    stats.add_row("HTTP 403", f"[bright_cyan]{c_403} ({pct_403:.1f}%)[/bright_cyan]", "HTTP status alone")
    stats.add_row("HTTP 200", f"[bright_green]{c_200} ({pct_200:.1f}%)[/bright_green]", "HTTP status alone")
    stats.add_row("Other / 5xx / Error", f"[bright_magenta]{c_other} ({pct_other:.1f}%)[/bright_magenta]", "404, 5xx, timeout, error")
    for label, value in evidence_summary(m):
        stats.add_row(label, value, "")
    stats.add_row(
        "Severity Levels",
        severity_legend(m["threshold_label"], has_website=any(r.get("target") == "Website" for r in rows)),
        "Local: CRS anomaly score | Website: HTTP outcome (no local ModSecurity audit)",
    )
    if last_burst:
        stats.add_row(
            "Latest Burst Wave",
            f"[bold green]{last_burst.get('rps', 0.0)} req/s[/bold green]",
            f"n={last_burst.get('total')} c={last_burst.get('concurrency')} | lat {last_burst.get('min_lat')}/{last_burst.get('avg_lat')}/{last_burst.get('max_lat')} ms",
        )

    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(width=24)
    grid.add_column(ratio=1)
    grid.add_row(donut, stats)
    console.print(Panel(grid, title="[bold]SESSION OVERVIEW[/bold]", title_align="left", box=DEFAULT_BOX))

    console.print(Panel(latency_table(m["latency"]), title="[bold]LATENCY (ms)[/bold]", title_align="left", box=DEFAULT_BOX))

    recent = rows[-tail:]
    log_t = Table(
        box=DEFAULT_BOX,
        expand=True,
        padding=(0, 1),
        title=f"Unified Session Logs (Last {len(recent)} of {total} rows)",
    )
    log_t.add_column("#", width=4, justify="right", no_wrap=True)
    log_t.add_column("Time", style="dim", width=8, no_wrap=True)
    log_t.add_column("State", width=10, no_wrap=True)
    log_t.add_column("Case ID", style="bold cyan", no_wrap=True, overflow="ellipsis")
    log_t.add_column("HTTP", width=4, justify="right", no_wrap=True)
    log_t.add_column("ms", width=7, justify="right", no_wrap=True)
    log_t.add_column("Action", width=7, no_wrap=True)
    log_t.add_column("Audit", width=12, no_wrap=True)
    log_t.add_column("Score / limit", width=14)
    log_t.add_column("Severity", width=10, justify="center", no_wrap=True)

    state_short_map = {
        "Direct-to-App": "Direct",
        "DetectionOnly": "Detect",
        "Blocking": "Blocking",
    }
    start_idx = max(1, total - len(recent) + 1)
    for idx, r in enumerate(recent, start=start_idx):
        ts_raw = str(r.get("timestamp") or "")
        ts_short = ts_raw.split(" ")[-1] if " " in ts_raw else ts_raw
        code_str = str(r.get("status_code", ""))
        code_styled = (
            f"[bright_cyan]{code_str}[/]"
            if code_str == "403"
            else (f"[bright_green]{code_str}[/]" if code_str == "200" else f"[bright_magenta]{code_str or 'ERR'}[/]")
        )
        lat_val = r.get("latency_ms")
        lat_str = f"{lat_val}" if lat_val not in ("", None) else "-"
        sev_styled = format_severity(r, in_thresh)

        st_full = str(r.get("state", ""))
        st_disp = state_short_map.get(st_full, st_full)
        log_t.add_row(
            str(idx),
            safe_str(ts_short),
            safe_str(st_disp),
            safe_str(r.get("case_id", "")),
            code_styled,
            safe_str(lat_str),
            safe_str(r.get("waf_action", "") or "-"),
            r["audit_status"], score_text(r), sev_styled,
        )
    console.print(log_t)
