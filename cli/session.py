"""Unified CLI session log storage, plotting-ready CSV export, and Rich log viewer."""

import csv
import json
import math
import os
import re
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cli.ui.db_client import fetch_events_and_config
from cli.ui.renderables import render_ascii_donut_chart
from cli.ui.sanitizers import safe_str
from cli.ui.theme import DEFAULT_BOX

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SESSION_FILE = os.path.join(REPO_ROOT, "runner", "results", "cli_session_logs.json")
MAX_SESSION_ROWS = 5000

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


def _save_session_logs(rows: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(SESSION_FILE), exist_ok=True)
    with open(SESSION_FILE, "w", encoding="utf-8") as fp:
        json.dump(rows[-MAX_SESSION_ROWS:], fp, indent=2)


def append_session_rows(rows: List[Dict[str, Any]]) -> int:
    if not rows:
        return len(load_session_logs())
    existing = load_session_logs()
    existing.extend(rows)
    trimmed = existing[-MAX_SESSION_ROWS:]
    _save_session_logs(trimmed)
    return len(trimmed)


def clear_session_logs() -> None:
    if os.path.exists(SESSION_FILE):
        try:
            os.remove(SESSION_FILE)
        except OSError:
            _save_session_logs([])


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


def _percentile(sorted_vals: List[float], pct: float) -> Optional[float]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    low = math.floor(k)
    high = math.ceil(k)
    if low == high:
        return round(sorted_vals[int(k)], 2)
    val = sorted_vals[low] * (high - k) + sorted_vals[high] * (k - low)
    return round(val, 2)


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
        lat = _parse_latency(r.get("latency_ms"))
        score = _parse_int(r.get("anomaly_score"))
        rules = _parse_rules(r.get("matched_rules"))
        state = _clean_text(r.get("state"), "Unknown")
        family = _clean_text(r.get("family"), "Unknown")

        is_direct = state == "Direct-to-App"
        is_flagged = (not is_direct) and (score is not None) and (score >= inbound_threshold)

        if not is_direct:
            waf_rows_count += 1
            if is_flagged:
                waf_flagged += 1

        if code == 403:
            c_403 += 1
        elif code == 200:
            c_200 += 1
            if is_direct:
                http_200_direct += 1
            elif is_flagged:
                http_200_flagged += 1
            else:
                http_200_waf_unflagged += 1
        else:
            c_other += 1

        if lat is not None:
            latencies.append(lat)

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
        "inbound_threshold": inbound_threshold,
        "total": total,
        "c_403": c_403,
        "c_200": c_200,
        "c_other": c_other,
        "pct_403": (c_403 / total * 100.0) if total > 0 else 0.0,
        "pct_200": (c_200 / total * 100.0) if total > 0 else 0.0,
        "pct_other": (c_other / total * 100.0) if total > 0 else 0.0,
        "waf_rows_count": waf_rows_count,
        "waf_flagged": waf_flagged,
        "waf_flagged_pct": (waf_flagged / waf_rows_count * 100.0) if waf_rows_count > 0 else 0.0,
        "http_200_flagged": http_200_flagged,
        "http_200_waf_unflagged": http_200_waf_unflagged,
        "http_200_direct": http_200_direct,
        "lat_min": lat_min,
        "lat_p50": lat_p50,
        "lat_avg": lat_avg,
        "lat_p95": lat_p95,
        "lat_max": lat_max,
        "by_state": _finalize_buckets(state_acc),
        "by_family": by_family_sorted,
        "top_rules": sorted(rule_counter.items(), key=lambda x: (-x[1], x[0])),
    }


def export_session_csv(
    output_path: Optional[str] = None,
    fallback_target: str = "lab_express",
    include_db_fallback: bool = True,
) -> Tuple[str, int]:
    """
    Exports session logs (or PostgreSQL event-db rows if session is empty and
    include_db_fallback is True) as a flat 16-column CSV directly readable by
    pandas.read_csv() for Python plotting.
    Returns (saved_path, row_count) or ("", 0) when no data exists.
    """
    logs = load_session_logs()
    rows_to_export: List[Dict[str, Any]] = []

    if logs:
        for r in logs:
            rows_to_export.append({col: r.get(col, "") for col in CSV_COLUMNS})
    elif include_db_fallback:
        events, _, source = fetch_events_and_config(limit=MAX_SESSION_ROWS)
        if events and source == "PostgreSQL event-db":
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
        while os.path.exists(path):
            path = os.path.join(results_dir, f"wafbench_{stamp}_{suffix}.csv")
            suffix += 1

    with open(path, "w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows_to_export)

    return path, len(rows_to_export)


def render_session_logs(
    console: Console,
    logs: Optional[List[Dict[str, Any]]] = None,
    last_burst: Optional[Dict[str, Any]] = None,
    tail: int = 25,
) -> None:
    """Renders circular Donut distribution chart, Burst summary, and recent unified rows."""
    rows = logs if logs is not None else load_session_logs()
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
            ("HTTP 403 Blocked", c_403, "bright_cyan", "#"),
            ("HTTP 200 Allowed", c_200, "bright_green", "="),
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
    stats.add_row("HTTP 403 (Blocked)", f"[bright_cyan]{c_403} ({pct_403:.1f}%)[/bright_cyan]", "Denied responses")
    stats.add_row("HTTP 200 (Allowed)", f"[bright_green]{c_200} ({pct_200:.1f}%)[/bright_green]", "Allowed / passed responses")
    stats.add_row("Other / 5xx / Error", f"[bright_magenta]{c_other} ({pct_other:.1f}%)[/bright_magenta]", "404, 5xx, timeout, error")
    stats.add_row(
        "Score Basis",
        f"Score / Threshold ({in_thresh})",
        "Crit +5, Err +4, Warn +3, Notice +2, Info +1",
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

    recent = rows[-tail:]
    log_t = Table(
        box=DEFAULT_BOX,
        expand=True,
        padding=(0, 0),
        title=f"Unified Session Logs (Last {len(recent)} of {total} rows)",
    )
    log_t.add_column("#", width=3, justify="right", no_wrap=True)
    log_t.add_column("Time", style="dim", width=8, no_wrap=True)
    log_t.add_column("State", width=8, no_wrap=True)
    log_t.add_column("Case ID", style="bold cyan", max_width=15, no_wrap=True, overflow="ellipsis")
    log_t.add_column("HTTP", width=4, justify="right", no_wrap=True)
    log_t.add_column("ms", width=6, justify="right", no_wrap=True)
    log_t.add_column("Action", width=6, no_wrap=True)
    log_t.add_column("Score/Thr", width=9, justify="right", no_wrap=True)
    log_t.add_column("Rules", style="dim", no_wrap=True, overflow="ellipsis")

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
        sc_val = r.get("anomaly_score")
        if sc_val in ("", None):
            sc_styled = "[dim]-[/dim]"
        else:
            try:
                sc_int = int(float(sc_val))
                sc_txt = f"{sc_int}/{in_thresh}"
                if sc_int >= in_thresh:
                    sc_color = "bold bright_cyan" if code_str == "403" else "bold bright_yellow"
                    sc_styled = f"[{sc_color}]{sc_txt}[/{sc_color}]"
                elif sc_int > 0:
                    sc_styled = f"[white]{sc_txt}[/white]"
                else:
                    sc_styled = f"[dim]{sc_txt}[/dim]"
            except (TypeError, ValueError):
                sc_styled = safe_str(f"{sc_val}/{in_thresh}")

        rule_ids = _parse_rules(r.get("matched_rules"))
        if len(rule_ids) > 2:
            rules_txt = f"{','.join(rule_ids[:2])} +{len(rule_ids) - 2}"
        elif rule_ids:
            rules_txt = ",".join(rule_ids)
        else:
            rules_txt = "-"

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
            sc_styled,
            safe_str(rules_txt),
        )
    console.print(log_t)
