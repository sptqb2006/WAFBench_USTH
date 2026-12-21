"""Unified CLI session log storage, plotting-ready CSV export, and Rich log viewer."""

import csv
import json
import os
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


def export_session_csv(
    output_path: Optional[str] = None,
    fallback_target: str = "lab_express",
) -> Tuple[str, int]:
    """
    Exports session logs (or PostgreSQL event-db rows if session is empty) as a flat
    16-column CSV directly readable by pandas.read_csv() for Python plotting.
    Returns (saved_path, row_count) or ("", 0) when no data exists.
    """
    logs = load_session_logs()
    rows_to_export: List[Dict[str, Any]] = []

    if logs:
        for r in logs:
            rows_to_export.append({col: r.get(col, "") for col in CSV_COLUMNS})
    else:
        events, _, source = fetch_events_and_config(limit=MAX_SESSION_ROWS)
        if events and source == "PostgreSQL event-db":
            for ev in events:
                rows_to_export.append({
                    "timestamp": ev.get("timestamp", ""),
                    "run_type": "batch",
                    "target": ev.get("target", fallback_target),
                    "state": ev.get("state", ""),
                    "case_id": ev.get("case_id", ""),
                    "family": ev.get("family", ""),
                    "label": ev.get("label", ""),
                    "method": ev.get("method", ""),
                    "endpoint": ev.get("endpoint", ""),
                    "status_code": ev.get("client_status", ""),
                    "latency_ms": ev.get("latency_ms", ""),
                    "waf_action": ev.get("disruptive_action", ""),
                    "anomaly_score": ev.get("inbound_score", ""),
                    "matched_rules": ev.get("matched_rule_ids", ""),
                    "backend_effect": ev.get("backend_effect", ""),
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

    c_403 = sum(1 for r in rows if str(r.get("status_code")) == "403")
    c_200 = sum(1 for r in rows if str(r.get("status_code")) == "200")
    c_other = total - c_403 - c_200
    pct_403 = (c_403 / total) * 100.0
    pct_200 = (c_200 / total) * 100.0
    pct_other = (c_other / total) * 100.0

    donut = render_ascii_donut_chart(
        [
            ("TP (Blocked)", c_403, "bright_cyan", "#"),
            ("TN (Clean)", c_200, "bright_green", "="),
            ("FN (Missed)", c_other, "bright_magenta", "!"),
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
    stats.add_row("Other / 5xx / Error", f"[bright_magenta]{c_other} ({pct_other:.1f}%)[/bright_magenta]", "404, 5xx, timeout, or error")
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
    console.print(Panel(grid, title="[bold]SESSION & BURST OVERVIEW[/bold]", title_align="left", box=DEFAULT_BOX))

    recent = rows[-tail:]
    log_t = Table(
        box=DEFAULT_BOX,
        expand=True,
        title=f"Unified Probe & Burst Logs (Last {len(recent)} of {total} rows)",
    )
    log_t.add_column("#", width=5, justify="right")
    log_t.add_column("Time", style="dim", width=8)
    log_t.add_column("Type", width=6)
    log_t.add_column("Target", width=12)
    log_t.add_column("State", width=13)
    log_t.add_column("Case ID", style="bold cyan", width=16)
    log_t.add_column("HTTP", width=6, justify="right")
    log_t.add_column("Latency", width=9, justify="right")
    log_t.add_column("Action", width=10)
    log_t.add_column("Score", width=6, justify="right")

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
        lat_str = f"{lat_val}ms" if lat_val not in ("", None) else "-"
        sc_val = r.get("anomaly_score")
        sc_str = f"{sc_val}/5" if sc_val not in ("", None) else "-"
        log_t.add_row(
            str(idx),
            safe_str(ts_short),
            safe_str(str(r.get("run_type", "probe")).upper()),
            safe_str(r.get("target", "lab_express")),
            safe_str(r.get("state", "")),
            safe_str(r.get("case_id", "")),
            code_styled,
            safe_str(lat_str),
            safe_str(r.get("waf_action", "") or "-"),
            safe_str(sc_str),
        )
    console.print(log_t)
