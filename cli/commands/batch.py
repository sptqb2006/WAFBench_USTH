"""Headless 3-state batch execution and concurrent burst simulator commands."""

import concurrent.futures
import os
import random
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

import manager
from cli.commands.system import prepare_state
from cli.config import DIRECT_URL, RUNNER_DIR, load_cases
from cli.formatters import console
from cli.session import append_session_rows, export_session_csv
from cli.ui.renderables import render_ascii_donut_chart
from cli.ui.theme import DEFAULT_BOX
from runner.targets.schema import load_target_profile


def run_three_state_batch_interactive(target: str = "lab_express") -> None:
    """Execute Full 3-State Empirical Batch (Table 5.3)."""
    console.print()
    console.print(f"[bold]Execute Full 3-State Empirical Evaluation Batch ({target})[/bold]")
    revision = Prompt.ask("WAF revision profile [C0/C1/B=Back]", choices=["C0", "C1", "B", "b"], default="C0")
    if revision.lower() == "b":
        console.print("[dim]Batch canceled.[/dim]")
        return
    reps_str = Prompt.ask("Repetitions per test case (or 'b' to back)", default="3").strip()
    if reps_str.lower() == "b":
        console.print("[dim]Batch canceled.[/dim]")
        return
    try:
        reps = max(1, int(reps_str))
    except ValueError:
        reps = 3

    run_headless_batch(revision=revision, export_path=None, reps=reps, target=target)


def run_headless_batch(
    revision: str = "C0",
    export_path: Optional[str] = None,
    reps: int = 3,
    cases_filter: Optional[List[str]] = None,
    states_filter: Optional[List[str]] = None,
    target: str = "lab_express",
) -> int:
    """Delegate to the single runner so evidence and exclusion rules cannot diverge."""
    if reps < 1 or revision.upper() not in {"C0", "C1"}:
        return 2
    profile = "c1_tuned" if revision.upper() == "C1" else "c0_baseline"
    prefix = "run_" + uuid.uuid4().hex
    destination = Path(export_path) if export_path else None
    if destination and destination.exists():
        console.print("Refusing to overwrite existing results.")
        return 2
    command = [
        sys.executable,
        os.path.join(RUNNER_DIR, "test.py"),
        "--target", target,
        "--profile", profile,
        "--reps", str(reps),
        "--output-prefix", prefix,
    ]
    for case_id in cases_filter or []:
        command.extend(["--case", case_id])
    for state in states_filter or []:
        command.extend(["--state", state])
    result = subprocess.run(command, check=False)
    source = Path(RUNNER_DIR) / "results" / (prefix + ".csv")
    if destination and source.exists():
        destination.parent.mkdir(exist_ok=True, parents=True)
        with destination.open("xb") as fp:
            fp.write(source.read_bytes())
    return result.returncode


def run_concurrent_burst(
    concurrency: int = 10,
    total_requests: int = 50,
    family: Optional[str] = None,
    target_state: str = "Blocking",
    target: str = "lab_express",
    export_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Simulates concurrent attack waves against the selected local target, logs every
    individual request to cli.session, renders summary + circular Donut chart,
    and optionally exports CSV directly.
    """
    return _run_burst_impl(
        concurrency=concurrency,
        total_requests=total_requests,
        family=family,
        target_state=target_state,
        target=target,
        export_path=export_path,
    )


def _run_burst_impl(
    concurrency: int,
    total_requests: int,
    family: Optional[str],
    target_state: str,
    target: str,
    export_path: Optional[str],
) -> Dict[str, Any]:
    prof = load_target_profile(target)
    cases = load_cases(category=family, target=target)
    malicious_cases = [c for c in cases if c.get("label") == "malicious"] or cases

    if not malicious_cases:
        console.print(f"[bold red][FAIL][/bold red] No attack test cases available for target '{target}'.")
        return {"returncode": 1}

    is_waf = target_state != "Direct-to-App"
    target_url = prof.gateway_url if is_waf else (prof.direct_url or DIRECT_URL)
    effective_state = target_state

    if is_waf:
        live_mode, mode_src = manager.detect_live_waf_mode(prof.gateway_url)
        if live_mode != target_state:
            ok, reason = prepare_state(target_state)
            if not ok:
                console.print(
                    f"[bold yellow][WARN][/bold yellow] Could not switch WAF mode to {target_state} ({reason}). "
                    f"Running burst against live [bold]{live_mode}[/bold] ({mode_src})."
                )
                effective_state = live_mode

    console.print()
    console.print("[bold cyan]================================================================================[/bold cyan]")
    console.print("[bold white]WAFBENCH CONCURRENT ATTACK BURST SIMULATOR[/bold white]")
    console.print(
        f"[cyan]Target:[/] [bold]{prof.target_id}[/] ({target_url}, Host={prof.host_header})  |  "
        f"[cyan]State:[/] [bold yellow]{effective_state}[/]"
    )
    console.print(
        f"[cyan]Concurrency:[/] [bold magenta]{concurrency} workers[/]  |  "
        f"[cyan]Total Requests:[/] [bold]{total_requests}[/]  |  "
        f"[cyan]Pool:[/] {len(malicious_cases)} cases"
    )
    console.print("[bold cyan]================================================================================[/bold cyan]")

    req_mgr = manager.RequestManager()
    results: List[Dict[str, Any]] = []
    t_start = time.monotonic()

    def _worker_task(_idx: int) -> Dict[str, Any]:
        case = random.choice(malicious_cases)
        corr_id = str(uuid.uuid4())
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            res = req_mgr.send_request(target_url, case, corr_id, host_header=prof.host_header)
            code = res.get("status_code")
            lat = res.get("latency_ms")
            return {
                "timestamp": ts,
                "run_type": "burst",
                "target": prof.target_id,
                "state": effective_state,
                "case_id": case.get("case_id", "BURST"),
                "family": case.get("family", "Unknown"),
                "label": case.get("label", "unknown"),
                "method": case.get("method", "GET"),
                "endpoint": case.get("endpoint", "/"),
                "status_code": code if code is not None else 0,
                "latency_ms": round(float(lat), 2) if lat is not None else "",
                "waf_action": "block" if code == 403 else ("allow" if code == 200 else "error"),
                "anomaly_score": "",
                "matched_rules": "",
                "backend_effect": "",
                "correlation_id": corr_id,
            }
        except Exception as exc:
            return {
                "timestamp": ts,
                "run_type": "burst",
                "target": prof.target_id,
                "state": effective_state,
                "case_id": case.get("case_id", "BURST"),
                "family": case.get("family", "Unknown"),
                "label": case.get("label", "unknown"),
                "method": case.get("method", "GET"),
                "endpoint": case.get("endpoint", "/"),
                "status_code": 0,
                "latency_ms": "",
                "waf_action": "error",
                "anomaly_score": "",
                "matched_rules": "",
                "backend_effect": str(exc)[:80],
                "correlation_id": corr_id,
            }

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(_worker_task, i + 1) for i in range(total_requests)]
        for f in concurrent.futures.as_completed(futures):
            results.append(f.result())

    t_total = time.monotonic() - t_start
    rps = round(total_requests / t_total, 1) if t_total > 0 else 0.0

    # Batch-enrich burst rows with real ModSecurity audit scores and rule IDs
    audit_matched = 0
    audit_flagged = 0
    if is_waf:
        from telemetry import db as telemetry_db
        from telemetry.log_parser import is_valid_detection_rule

        cids = [r["correlation_id"] for r in results if r.get("correlation_id")]
        audit_map: Dict[str, Dict[str, Any]] = {}
        deadline = time.monotonic() + 1.5
        while cids:
            audit_map = telemetry_db.fetch_waf_audit_events_batch(cids)
            if len(audit_map) >= len(cids) or time.monotonic() >= deadline:
                break
            time.sleep(0.15)
        for r in results:
            parsed = audit_map.get(r.get("correlation_id"))
            if not parsed:
                continue
            audit_matched += 1
            score = parsed.get("inbound_score")
            if score is not None:
                r["anomaly_score"] = score
                if int(score) >= 5:
                    audit_flagged += 1
            if parsed.get("disruptive_action"):
                r["waf_action"] = parsed["disruptive_action"]
            raw_rules = parsed.get("matched_rule_ids") or []
            clean_rules = [str(rid) for rid in raw_rules if is_valid_detection_rule(rid)]
            r["matched_rules"] = ";".join(clean_rules)

    c_403 = sum(1 for r in results if r.get("status_code") == 403)
    c_200 = sum(1 for r in results if r.get("status_code") == 200)
    c_other = sum(1 for r in results if r.get("status_code") not in (200, 403))
    latencies = [float(r["latency_ms"]) for r in results if r.get("latency_ms") not in ("", None)]
    avg_lat = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    min_lat = round(min(latencies), 1) if latencies else 0.0
    max_lat = round(max(latencies), 1) if latencies else 0.0
    rate_403 = round((c_403 / total_requests) * 100, 1) if total_requests else 0.0
    rate_200 = round((c_200 / total_requests) * 100, 1) if total_requests else 0.0

    total_logged = append_session_rows(results)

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

    table = Table(title="Concurrent Attack Burst Summary", box=DEFAULT_BOX, expand=True)
    show_ctx = console.width >= 105
    table.add_column("Metric", style="bold cyan", no_wrap=True)
    table.add_column("Value", style="bold white")
    if show_ctx:
        table.add_column("Context", style="dim white")

    def _add_row(metric: str, value: str, ctx: str) -> None:
        if show_ctx:
            table.add_row(metric, value, ctx)
        else:
            table.add_row(metric, f"{value}")

    _add_row("Total Dispatched", f"{total_requests} ({concurrency}w / {round(t_total, 3)}s)", "Parallel burst wave")
    _add_row("Throughput (RPS)", f"[bold green]{rps} req/sec[/bold green]", "Empirical request velocity")
    _add_row("HTTP 403 (Blocked)", f"[bright_cyan]{c_403} ({rate_403}%)[/bright_cyan]", "Denied by gateway" if is_waf else "Direct route")
    _add_row("HTTP 200 (Allowed)", f"[bright_green]{c_200} ({rate_200}%)[/bright_green]", "Allowed / passed responses")
    if is_waf:
        _add_row(
            "WAF Audit Flagged (>=5)",
            f"[bold yellow]{audit_flagged} / {audit_matched} matched[/bold yellow]",
            "Real ModSecurity scores enriched into CSV",
        )
    if c_other > 0:
        _add_row("Other / 5xx / Error", f"[bright_magenta]{c_other}[/bright_magenta]", "404, 5xx, timeout, or error")
    _add_row("Latency (Min/Avg/Max)", f"{min_lat} / {avg_lat} / {max_lat} ms", "Round-trip HTTP time")
    _add_row("Session Logs", f"{total_logged} total rows", "Saved to cli_session_logs.json")

    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(width=24)
    grid.add_column(ratio=1)
    grid.add_row(donut, table)

    console.print()
    console.print(Panel(grid, title="[bold]BURST RESULT[/bold]", title_align="left", box=DEFAULT_BOX))

    if export_path:
        saved, count = export_session_csv(output_path=export_path, fallback_target=prof.target_id)
        if saved:
            console.print(f"[bold green][OK][/bold green] Saved {count} rows -> [cyan]{saved}[/cyan]")
    else:
        console.print("[dim]Export CSV anytime with: ./wafbench logs --export[/dim]")
    console.print()

    return {
        "returncode": 0,
        "total": total_requests,
        "concurrency": concurrency,
        "duration": round(t_total, 3),
        "rps": rps,
        "c_403": c_403,
        "c_200": c_200,
        "c_other": c_other,
        "min_lat": min_lat,
        "avg_lat": avg_lat,
        "max_lat": max_lat,
        "state": effective_state,
        "target": prof.target_id,
    }
