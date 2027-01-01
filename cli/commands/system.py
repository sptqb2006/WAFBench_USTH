"""System health, fixture reset, and WAF gateway state switching commands."""

import time
import os
import uuid
from typing import Tuple

import requests
from rich.prompt import Prompt
from rich.table import Table

import manager
from cli.config import DIRECT_URL, ENGINE_MAP, FIXTURE_EXPECTED, GATEWAY_URL, query_system_state
from cli.formatters import console
from oracle.sqli_oracle import get_fixture_counts
from oracle.xss_lfi_ssrf_oracle import get_mock_logs
from telemetry import db as telemetry_db
from cli.ui.theme import BADGE_FAIL, BADGE_OK, DEFAULT_BOX


def check_app_health(base_url: str) -> Tuple[bool, str]:
    try:
        r = requests.get(f"{base_url}/health", headers={"X-Request-ID": str(uuid.uuid4())}, timeout=3.0, allow_redirects=False)
        if r.status_code != 200:
            return False, f"HTTP {r.status_code}"
        if r.json().get("db") != "CONNECTED":
            return False, "Database not connected"
        return True, "Online"
    except Exception as e:
        return False, str(e)


def trigger_reset(direct_url: str) -> Tuple[bool, float, str]:
    start = time.perf_counter()
    try:
        r = requests.post(f"{direct_url}/health/reset", headers={**manager.reset_headers(), "X-Request-ID": str(uuid.uuid4())}, timeout=5.0, allow_redirects=False)
        duration_s = time.perf_counter() - start
        if r.status_code != 200:
            return False, duration_s, f"Reset returned HTTP {r.status_code}"
        if r.json().get("success") is not True or duration_s > 5:
            return False, duration_s, "Reset not acknowledged within five seconds"
        return True, duration_s, ""
    except Exception as e:
        duration_s = time.perf_counter() - start
        return False, duration_s, str(e)


def verify_fixture() -> Tuple[bool, str]:
    try:
        counts = get_fixture_counts()
        if counts != FIXTURE_EXPECTED:
            return False, f"Fixture mismatch: {counts} != {FIXTURE_EXPECTED}"
        return True, f"users={counts['users']}, articles={counts['articles']}, sessions={counts['sessions']}"
    except Exception as e:
        return False, f"Fixture check failed: {e}"


def prepare_state(state: str) -> Tuple[bool, str]:
    """Switches the WAF engine for a state and confirms with the canary request."""
    if state == "Direct-to-App":
        return True, "Direct baseline (WAF bypassed)"
    engine_val = ENGINE_MAP.get(state, "DetectionOnly")
    ok, err = manager.set_waf_mode(engine_val)
    if not ok:
        return False, f"Mode switch failed: {err}"
    if not manager.wait_gateway_ready(GATEWAY_URL):
        return False, "Gateway not ready after reload"
    deadline = time.time() + 10.0
    while True:
        c_ok, c_reason = manager.mode_canary(GATEWAY_URL, state)
        if c_ok or time.time() >= deadline:
            return c_ok, c_reason
        time.sleep(0.5)


def run_preflight_health_check() -> bool:
    """[1] Pre-Flight & Container Health Check (UC-01)."""
    console.print()
    console.print("[bold]UC-01: Running Pre-Flight & Container Readiness Verification...[/bold]")

    stack_status, policy_meta = query_system_state()
    table = Table(title="Container Health & Environment Readiness Table", box=DEFAULT_BOX, expand=True)
    table.add_column("Service Name", style="bold white", no_wrap=True)
    table.add_column("Target / Port", style="yellow")
    table.add_column("Status", no_wrap=True)
    table.add_column("Readiness Details", style="white")

    # This command must never reset fixtures. No socket access means unknown, not stopped.
    checks = []

    def add(name, port, ok, detail):
        checks.append(ok)
        badge = "[yellow]UNKNOWN[/yellow]" if ok is None else (BADGE_OK if ok else BADGE_FAIL)
        table.add_row(name, port, badge, detail)

    g_ok, g_detail = check_app_health(GATEWAY_URL)
    add("wb-gateway", GATEWAY_URL, g_ok, f"{policy_meta.get('mode')} · {g_detail}")
    app_ok, app_detail = check_app_health(DIRECT_URL)
    add("wb-app", DIRECT_URL, app_ok, app_detail)
    can_inspect = policy_meta.get("docker_visible", False)
    if can_inspect:
        add("wb-app-db", "Internal", *verify_fixture())
        try:
            logs = get_mock_logs()
            add("wb-mock", "Internal", True, f"Log entries: {len(logs)}")
        except Exception:
            add("wb-mock", "Internal", False, "Could not verify mock")
    else:
        add(
            "wb-app-db",
            "Internal",
            True if app_ok else False,
            "Connected via wb-app /health (docker socket needed for row counts)"
            if app_ok
            else "wb-app health failed",
        )
        mock_ok = stack_status.get("wb-mock", False) or app_ok
        add(
            "wb-mock",
            "Internal",
            True if mock_ok else None,
            "Service active (docker socket needed for direct log inspection)"
            if mock_ok
            else "Docker access required for verification",
        )
    audit_count = None
    try:
        norm_rows = telemetry_db._execute("SELECT count(*) AS cnt FROM normalized_events;", fetch=True)
        audit_rows = telemetry_db._execute("SELECT count(*) AS cnt FROM waf_audit_events;", fetch=True)
        audit_count = audit_rows[0]["cnt"] if audit_rows else 0
        add("wb-event-db", "Loopback", True, f"Normalized: {norm_rows[0]['cnt']} | Audit staged: {audit_count}")
    except Exception:
        add("wb-event-db", "Loopback", False, "Database unavailable")
    if can_inspect:
        worker = stack_status.get("wb-telemetry")
        add("wb-telemetry", "Internal", worker, f"Container running | Audit staged: {audit_count if audit_count is not None else 'N/A'}")
    elif audit_count is not None:
        add("wb-telemetry", "Internal", True, f"Active (audit rows staged: {audit_count})")
    else:
        add("wb-telemetry", "Internal", None, "Run ./wafbench doctor or ./wafbench probe for end-to-end ingestion")
    url = "http://127.0.0.1:" + os.getenv("DASHBOARD_PORT", "8501")
    try:
        ui_ok = requests.get(url + "/_stcore/health", timeout=3, allow_redirects=False).status_code == 200
    except requests.RequestException:
        ui_ok = False
    add("wb-dashboard", url, ui_ok, "Streamlit readiness")
    console.print(table)
    ready = all(c is True for c in checks)
    console.print("All checks passed." if ready else "Readiness incomplete. No fixture changes made.")
    return ready


def _print_docker_hint(err: str) -> None:
    if "permission denied" in (err or "").lower():
        console.print(
            "[yellow]Hint:[/yellow] Docker socket permission denied. Run once: "
            "[bold]sudo usermod -aG docker $USER && newgrp docker[/bold] "
            "(or run with [bold]sudo -E ./wafbench ...[/bold])"
        )


def run_switch_mode_direct(mode_arg: str) -> int:
    """Direct CLI handler for './wafbench mode <detection|blocking>'."""
    low = (mode_arg or "").strip().lower()
    if low in ("detection", "detectiononly", "detect", "log"):
        target_state = "DetectionOnly"
    elif low in ("blocking", "block", "on"):
        target_state = "Blocking"
    else:
        console.print(f"[bold red][FAIL][/bold red] Unknown mode '{mode_arg}'. Use 'detection' or 'blocking'.")
        return 2

    with console.status(f"[bold cyan]Switching wb-gateway to {target_state}..."):
        ok, reason = prepare_state(target_state)
    if ok:
        console.print(f"[bold green][OK][/bold green] WAF Engine set to [bold yellow]{target_state}[/bold yellow] ({reason})")
        return 0
    console.print(f"[bold red][FAIL][/bold red] Mode switch failed: {reason}")
    _print_docker_hint(reason)
    return 1


def run_switch_target_direct(target_id: str) -> int:
    """Direct CLI handler for './wafbench target <profile_id>'."""
    from runner.targets.schema import load_target_profile

    try:
        prof = load_target_profile(target_id)
    except ValueError as exc:
        console.print(f"[bold red][FAIL][/bold red] {exc}")
        return 2

    if prof.target_id == "Website":
        console.print(
            f"[bold green][OK][/bold green] Website target active: [cyan]{prof.gateway_url}[/cyan]. "
            "Set [bold]WEBSITE_URL[/bold] or type a URL in the TUI address bar to change it."
        )
        return 0

    chosen_profile = manager.resolve_profile_for_target(prof)
    with console.status(f"[bold cyan]Pointing wb-gateway upstream to {prof.backend_host}:{prof.backend_port}..."):
        ok, reason = manager.configure_gateway(
            backend_host=prof.backend_host,
            backend_port=prof.backend_port,
            profile=chosen_profile,
        )
    if ok:
        console.print(
            f"[bold green][OK][/bold green] Target switched to [bold cyan]{prof.target_id}[/bold cyan] "
            f"(upstream={prof.backend_host}:{prof.backend_port}, profile={chosen_profile})"
        )
        return 0
    console.print(f"[bold red][FAIL][/bold red] Target switch failed: {reason}")
    _print_docker_hint(reason)
    return 1


def run_switch_waf_state() -> None:
    """Switch WAF Operating State (DetectionOnly <-> Blocking) & Canary Verify."""
    _, policy_meta = query_system_state()
    current_mode = policy_meta.get("mode", "DetectionOnly")

    console.print()
    console.print("[bold]Switch WAF Operating State & Canary Verify[/bold]")
    console.print(f"Current Active Mode: [bold yellow][{current_mode}][/bold yellow]")
    console.print("\nSelect target operating state:")
    console.print("  [bold cyan][1][/bold cyan] DetectionOnly (:8080) [dim][Log rule matches, pass all traffic][/dim]")
    console.print("  [bold cyan][2][/bold cyan] Blocking (:8080)      [dim][Enforce HTTP 403 on anomaly threshold][/dim]")
    console.print("  [bold cyan][C][/bold cyan] Cancel switch\n")

    pick = Prompt.ask("Enter selection", choices=["1", "2", "C", "c"], default="1")
    if pick.lower() == "c":
        console.print("[dim]Mode switch canceled.[/dim]")
        return

    target_state = "DetectionOnly" if pick == "1" else "Blocking"
    with console.status(f"[bold cyan]Switching WAF mode to {target_state} and executing canary verification..."):
        ok, reason = prepare_state(target_state)

    if ok:
        console.print(f"[bold green][OK][/bold green] WAF Engine set to [bold yellow][{target_state} :8080][/bold yellow] ({reason})")
    else:
        console.print(f"[bold red][FAIL][/bold red] Mode switch failed: {reason}")
        _print_docker_hint(reason)
