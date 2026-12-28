"""Single-probe walkthrough and corpus contrast validator commands."""

import json
import time
import uuid
from datetime import datetime
from typing import Any, Dict, Optional

from rich.panel import Panel
from rich.table import Table

import manager
from cli.commands.system import prepare_state, trigger_reset
from cli.config import DIRECT_URL, load_cases
from cli.formatters import console
from cli.observation import limits, probe_row
from cli.session import SESSION_RUN_ID, append_session_rows
from cli.ui.renderables import build_three_tier_inspector
from cli.ui.sanitizers import format_rule_list, safe_str
from cli.ui.theme import BADGE_FAIL, BADGE_OK, DEFAULT_BOX
from oracle.sqli_oracle import check_sqli_backend_effect
from oracle.xss_lfi_ssrf_oracle import (
    check_lfi_file_disclosure,
    check_ssrf_mock_access,
    check_xss_reflection,
    xss_probe_for,
)
from runner.oracle.base import get_oracle_adapter
from runner.targets.schema import load_target_profile


def run_oracle_for_case(case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
    """Dispatches ground truth evaluation to family-specific oracle."""
    family = case.get("family", "")
    if family == "SQL Injection":
        try:
            body_dict = json.loads(case.get("body") or "{}")
            submitted_user = body_dict.get("username", "")
            submitted_password = body_dict.get("password", "")
        except Exception:
            submitted_user = ""
            submitted_password = ""
        return check_sqli_backend_effect(submitted_user, submitted_password)
    if family == "Reflected XSS":
        return check_xss_reflection(client_res, xss_probe_for(case))
    if family == "Path Traversal":
        return check_lfi_file_disclosure(client_res)
    if family == "SSRF":
        return check_ssrf_mock_access(correlation_id)
    return {"backend_effect": None, "observation": f"No oracle implemented for {family}"}


def run_corpus_explorer_and_validator(filter_family: Optional[str] = None, target: str = "lab_express") -> None:
    """Corpus Explorer & Paired Contrast Validator."""
    cases = load_cases(category=filter_family, target=target)
    console.print()
    console.print(f"[bold]Test Corpus Explorer ({target})[/bold] ({len(cases)} cases)")

    table = Table(box=DEFAULT_BOX, expand=True)
    table.add_column("Case ID", style="bold white", no_wrap=True)
    table.add_column("Family", style="yellow", min_width=14)
    table.add_column("Label", no_wrap=True)
    table.add_column("Method", no_wrap=True)
    table.add_column("Endpoint", style="white", min_width=24, overflow="fold")
    if target == "lab_express":
        table.add_column("Paired Contrast", style="cyan")
    table.add_column("Schema", no_wrap=True)

    case_ids = {c.get("case_id") for c in cases}
    validation_errors = 0

    for c in cases:
        cid = c.get("case_id", "UNKNOWN")
        label = c.get("label", "malicious")
        family = c.get("family", "Unknown")
        method = c.get("method", "GET")
        endpoint = c.get("endpoint", "/")

        paired_expected = f"{cid}-B1" if label == "malicious" else "Baseline Contrast"
        paired_ok = (paired_expected in case_ids if label == "malicious" else True) if target == "lab_express" else True
        headers = c.get("headers", {})
        h_ok = (headers.get("X-Request-ID") == "{correlation_id}" and headers.get("Host") == "{host}") if target == "lab_express" else True

        is_valid = paired_ok and h_ok
        if not is_valid:
            validation_errors += 1

        label_badge = "[bold red]MALICIOUS[/bold red]" if label == "malicious" else ("[bold yellow]EDGE[/bold yellow]" if label == "edge" else "[bold green]BENIGN[/bold green]")
        row_cells = [
            safe_str(cid),
            safe_str(family),
            label_badge,
            safe_str(method),
            safe_str(endpoint),
        ]
        if target == "lab_express":
            row_cells.append(safe_str(paired_expected if label == "malicious" else "N/A"))
        row_cells.append(BADGE_OK if is_valid else BADGE_FAIL)
        table.add_row(*row_cells)

    console.print(table)
    console.print()
    if validation_errors == 0:
        console.print(f"[bold green][OK][/bold green] All {len(cases)} test cases passed schema checks.")
    else:
        console.print(f"[bold red][FAIL][/bold red] Detected {validation_errors} test cases with schema anomalies.")


def execute_probe_walkthrough(
    case: Dict[str, Any],
    state: str,
    target: str = "lab_express",
    switch_mode: bool = False,
) -> None:
    """Live Single-Probe 3-Tier Walkthrough (auto-logs to unified CLI session)."""
    prof = load_target_profile(target)
    adapter = get_oracle_adapter(prof)
    case_id = case.get("case_id", "UNKNOWN")
    family = case.get("family", "Unknown")
    label = case.get("label", "malicious")
    is_mal = label == "malicious"

    is_waf = state != "Direct-to-App"
    effective_state = state
    target_url = prof.gateway_url if is_waf else (prof.direct_url or DIRECT_URL)

    console.print()
    console.print(Panel(
        f"[bold white]LIVE SINGLE-PROBE 3-TIER WALKTHROUGH[/bold white]\n"
        f"Target: [bold cyan]{prof.target_id}[/] ({prof.evidence_mode}) | "
        f"Case: [bold cyan]{case_id}[/] ({family}) | "
        f"Label: [{'red' if is_mal else 'green'}]{label.upper()}[/] | "
        f"State: [yellow]{state}[/yellow]",
        box=DEFAULT_BOX,
        border_style="cyan",
    ))

    if is_waf:
        live_mode, mode_src = manager.detect_live_waf_mode(prof.gateway_url)
        if switch_mode and live_mode != state:
            with console.status(f"[bold cyan]Switching WAF mode to {state}..."):
                ok, reason = prepare_state(state)
            if ok:
                console.print(f"  [bold green][OK][/bold green] WAF mode switched to [bold yellow]{state}[/bold yellow]")
            else:
                console.print(
                    f"  [bold yellow][WARN][/bold yellow] Could not switch mode ({reason}). "
                    f"Running against live [bold]{live_mode}[/bold] ({mode_src})."
                )
                effective_state = live_mode
        elif live_mode != state:
            console.print(
                f"  [bold yellow][WARN][/bold yellow] Requested [bold]{state}[/bold], but live gateway is "
                f"[bold]{live_mode}[/bold] ({mode_src}). Use [bold]./wafbench mode {state.lower()}[/bold] to switch."
            )
            effective_state = live_mode
        else:
            console.print(f"  [bold green][OK][/bold green] Gateway live mode: [bold yellow]{live_mode}[/bold yellow] ({mode_src})")
    else:
        console.print(f"  [bold green][OK][/bold green] Direct baseline: [bold yellow]{target_url}[/bold yellow] (WAF bypassed)")

    reset_duration = 0.0
    if prof.evidence_mode == "M3_WHITEBOX":
        direct_for_reset = prof.direct_url or DIRECT_URL
        with console.status("[bold cyan]Resetting database fixture..."):
            if prof.target_id == "lab_express":
                reset_ok, reset_duration, reset_err = trigger_reset(direct_for_reset)
            else:
                t0 = time.monotonic()
                reset_ok, reset_err = adapter.reset_and_verify(direct_for_reset)
                reset_duration = time.monotonic() - t0
        if not reset_ok:
            console.print(f"  [bold red][FAIL][/bold red] Reset failed: {reset_err}")
            if prof.target_id == "juiceshop":
                console.print("  [yellow]Hint:[/yellow] Start Juice Shop first with: [bold]sudo make up-juiceshop[/bold]")
            elif prof.target_id == "wordpress":
                console.print("  [yellow]Hint:[/yellow] Start WordPress first with: [bold]sudo make up-wordpress[/bold]")
            return
        console.print(f"  [bold green][OK][/bold green] Fixture reset completed in {reset_duration:.2f}s")

    captured_limits = limits()
    correlation_id = str(uuid.uuid4())
    req_mgr = manager.RequestManager()

    with console.status("[bold cyan]Dispatching HTTP request..."):
        client_res = req_mgr.send_request(target_url, case, correlation_id, host_header=prof.host_header)

    status_code = client_res.get("status_code")
    latency_ms = round(client_res.get("latency_ms", 0.0) or 0.0, 2) if client_res.get("latency_ms") is not None else None
    req_sha = client_res.get("request_sha256", "N/A")

    waf_data: Dict[str, Any] = {"found": False, "detected": False, "matched_rule_ids": [], "anomaly_score": None, "waf_http_code": None}
    if is_waf:
        with console.status("[bold cyan]Querying ModSecurity audit telemetry by X-Request-ID..."):
            waf_data = manager.find_waf_evidence(correlation_id, timeout=1.5, client_status=status_code, state=effective_state)

    with console.status("[bold cyan]Executing Backend Oracle evaluation..."):
        if prof.target_id == "lab_express":
            oracle_res = run_oracle_for_case(case, client_res, correlation_id)
        else:
            oracle_res = adapter.evaluate(case, client_res, correlation_id)

    backend_effect = oracle_res.get("backend_effect")
    effect_label = "Unknown" if backend_effect is None else ("Effect observed" if backend_effect else "No observed effect")
    validity_code = "I_UNPAIRED" if client_res.get("success") else "E_HEALTH"
    seen = manager.seen_by_app(correlation_id, timeout=0.4, client_res=client_res)
    matched_rules = waf_data.get("matched_rule_ids") or []

    evidence = {
        "case_id": case_id,
        "run_id": SESSION_RUN_ID,
        "correlation_id": correlation_id,
        "state": effective_state,
        "method": case.get("method", "GET"),
        "endpoint": case.get("endpoint", "/"),
        "request_sha256": req_sha,
        "client_status": f"{status_code} ({latency_ms} ms)" if latency_ms is not None else str(status_code),
        "raw_payload": case.get("body") or case.get("endpoint", ""),
        "waf_txn_id": waf_data.get("waf_txn_id"),
        "config_revision": waf_data.get("waf_engine_mode") or "Unverified",
        "matched_rule_ids": format_rule_list(matched_rules),
        "inbound_score": waf_data.get("anomaly_score"),
        "inbound_threshold": captured_limits[0],
        "disruptive_action": waf_data.get("disruptive_action") or "unknown",
        "interrupt_phase": waf_data.get("interrupt_phase"),
        "audit_ref": waf_data.get("source") or "Absent",
        "app_received": "Observed" if seen else "Unknown",
        "oracle_target": family,
        "oracle_observation": oracle_res.get("observation", ""),
        "backend_effect": f"{backend_effect} ({effect_label})",
        "reset_latency_s": f"{reset_duration:.2f}",
        "validity": validity_code,
        "verdict": "INCONCLUSIVE" if validity_code == "I_UNPAIRED" else "INVALID",
        "metric_cell": None,
    }

    observation = probe_row({
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "run_type": "probe",
        "target": prof.target_id,
        "state": effective_state,
        "case_id": case_id,
        "family": family,
        "label": label,
        "method": case.get("method", "GET"),
        "endpoint": case.get("endpoint", "/"),
        "status_code": status_code if status_code is not None else "",
        "latency_ms": latency_ms if latency_ms is not None else "",
        "waf_action": waf_data.get("disruptive_action") or ("direct" if not is_waf else ""),
        "anomaly_score": waf_data.get("anomaly_score") if waf_data.get("anomaly_score") is not None else "",
        "matched_rules": ";".join(str(r) for r in matched_rules),
        "backend_effect": "" if backend_effect is None else str(backend_effect),
        "correlation_id": correlation_id,
        "validity": validity_code, "verdict": evidence["verdict"], "reason": validity_code,
    }, waf_data, captured_limits)
    total_rows = append_session_rows([observation])
    evidence.update({k: observation.get(k) for k in ("target", "audit_status", "inbound_score", "outbound_score",
                     "outbound_threshold", "score_source", "validity", "verdict")})
    evidence["disruptive_action"] = observation["waf_action"]
    console.print(build_three_tier_inspector(evidence))
    console.print(f"[dim]Logged to session ({total_rows} total rows). Export CSV with: ./wafbench logs --export[/dim]\n")
