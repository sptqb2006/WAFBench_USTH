"""Interactive Rich CLI menu with unified session logging and plotting-ready CSV export."""

import sys
import time
from typing import Any, Dict, Optional

import requests
from rich.prompt import Prompt

import manager
from cli.commands.batch import run_concurrent_burst, run_three_state_batch_interactive
from cli.commands.inspect import inspect_correlated_evidence_and_export
from cli.commands.probe import execute_probe_walkthrough, run_corpus_explorer_and_validator
from cli.commands.system import (
    run_preflight_health_check,
    run_switch_target_direct,
    run_switch_waf_state,
)
from cli.config import DIRECT_URL, get_case_by_id, load_cases, query_system_state
from cli.formatters import console
from cli.session import (
    clear_session_logs,
    export_session_csv,
    load_session_logs,
    render_session_logs,
)
from cli.ui.renderables import build_lab_header
from runner.oracle.base import get_oracle_adapter
from runner.targets.schema import builtin_targets, load_target_profile


def _pause() -> None:
    try:
        Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
    except (EOFError, KeyboardInterrupt):
        pass


def _handle_target_and_mode(active_target: str) -> str:
    console.print("\n[bold]Target & WAF Mode Control[/bold]")
    console.print("  [bold cyan][1][/bold cyan] Switch Target Profile (lab_express / juiceshop / wordpress / custom_local)")
    console.print("  [bold cyan][2][/bold cyan] Switch WAF Engine Mode (DetectionOnly <-> Blocking)")
    console.print("  [bold cyan][B][/bold cyan] Back\n")
    sub = Prompt.ask("Select action", choices=["1", "2", "B", "b"], default="2")
    if sub == "1":
        targets = list(builtin_targets().keys())
        console.print(f"\nAvailable targets: {', '.join(targets)}")
        chosen = Prompt.ask("Enter target profile", choices=targets, default=active_target)
        active_target = chosen
        apply_gw = Prompt.ask("Also recreate wb-gateway upstream for this target?", choices=["y", "n"], default="y")
        if apply_gw == "y":
            run_switch_target_direct(chosen)
        else:
            console.print(f"[bold green][OK][/bold green] Active CLI target set to [bold cyan]{chosen}[/bold cyan].")
    elif sub == "2":
        run_switch_waf_state()
    return active_target


def _handle_single_probe(active_target: str, live_mode: str) -> None:
    cases = load_cases(target=active_target)
    if not cases:
        console.print(f"[bold red][FAIL][/bold red] No cases found for target '{active_target}'.")
        return

    filter_txt = Prompt.ask(
        f"\nFilter cases in [cyan]{active_target}[/cyan] (keyword or Enter for first 15)",
        default="",
    ).strip().lower()
    filtered = [
        c for c in cases
        if not filter_txt
        or filter_txt in c.get("case_id", "").lower()
        or filter_txt in c.get("family", "").lower()
        or filter_txt in c.get("label", "").lower()
    ]
    if not filtered:
        console.print("[yellow]No cases matched filter.[/yellow]")
        return

    shown = filtered[:15]
    console.print()
    for i, c in enumerate(shown, 1):
        lbl = str(c.get("label", "")).upper()
        console.print(
            f"  [cyan][{i:>2}][/cyan] [bold]{c.get('case_id'):<16}[/bold] "
            f"[{c.get('method', 'GET'):<4}] {c.get('family', ''):<16} [{lbl}]"
        )
    if len(filtered) > 15:
        console.print(f"  [dim]... and {len(filtered) - 15} more (use filter keyword to narrow).[/dim]")

    pick = Prompt.ask("\nEnter number or exact Case ID", default="1").strip()
    case = None
    if pick.isdigit() and 1 <= int(pick) <= len(shown):
        case = shown[int(pick) - 1]
    else:
        case = get_case_by_id(pick, target=active_target)

    if not case:
        console.print(f"[bold red]Unknown Case ID:[/bold red] {pick}")
        return

    console.print("\nSelect Route / State:")
    console.print(f"  [cyan][1][/cyan] WAF Gateway (:8080) [dim][Active live mode: {live_mode}][/dim]")
    console.print("  [cyan][2][/cyan] Direct-to-App (:8001/target direct) [dim][Bypass WAF][/dim]")
    console.print("  [cyan][3][/cyan] Blocking (:8080) [dim][Attempt mode switch if needed][/dim]")
    console.print("  [cyan][4][/cyan] DetectionOnly (:8080) [dim][Attempt mode switch if needed][/dim]")
    s_pick = Prompt.ask("Select state", choices=["1", "2", "3", "4"], default="1")

    if s_pick == "1":
        execute_probe_walkthrough(case, live_mode, target=active_target, switch_mode=False)
    elif s_pick == "2":
        execute_probe_walkthrough(case, "Direct-to-App", target=active_target, switch_mode=False)
    elif s_pick == "3":
        execute_probe_walkthrough(case, "Blocking", target=active_target, switch_mode=True)
    else:
        execute_probe_walkthrough(case, "DetectionOnly", target=active_target, switch_mode=True)


def _handle_burst_wave(active_target: str, live_mode: str) -> Optional[Dict[str, Any]]:
    conc_s = Prompt.ask("Concurrent workers", default="10")
    total_s = Prompt.ask("Total requests", default="50")
    try:
        conc = max(1, int(conc_s))
        total = max(1, int(total_s))
    except ValueError:
        conc, total = 10, 50

    route = Prompt.ask(
        f"Route [1=Gateway ({live_mode}), 2=Direct-to-App]",
        choices=["1", "2"],
        default="1",
    )
    state = live_mode if route == "1" else "Direct-to-App"
    exp = Prompt.ask("Export CSV immediately after burst? (path or Enter to skip)", default="").strip()
    result = run_concurrent_burst(
        concurrency=conc,
        total_requests=total,
        target_state=state,
        target=active_target,
        export_path=exp or None,
    )
    return result if result.get("returncode") == 0 else None


def _handle_logs_and_csv(active_target: str, last_burst: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    console.print()
    render_session_logs(console, last_burst=last_burst)
    console.print()
    console.print("  [bold cyan][E][/bold cyan] Export flat CSV (for Python plotting)")
    console.print("  [bold cyan][C][/bold cyan] Clear session logs")
    console.print("  [bold cyan][B][/bold cyan] Back")
    act = Prompt.ask("Action", choices=["E", "e", "C", "c", "B", "b"], default="E").lower()
    if act == "e":
        custom_path = Prompt.ask("CSV output path (Enter for auto runner/results/wafbench_<ts>.csv)", default="").strip()
        saved, count = export_session_csv(output_path=custom_path or None, fallback_target=active_target)
        if saved:
            console.print(f"[bold green][OK][/bold green] Saved [bold]{count}[/bold] rows -> [cyan]{saved}[/cyan]")
        else:
            console.print("[yellow]No logged requests yet. Run Probe or Burst first.[/yellow]")
    elif act == "c":
        clear_session_logs()
        last_burst = None
        console.print("[bold green][OK][/bold green] Session logs cleared.")
    return last_burst


def _handle_health_and_reset(active_target: str) -> None:
    console.print("\n  [bold cyan][1][/bold cyan] Check 7-container health status")
    console.print(f"  [bold cyan][2][/bold cyan] Fast DB Reset ({active_target})")
    console.print("  [bold cyan][3][/bold cyan] Inspect event by X-Request-ID")
    pick = Prompt.ask("Select action", choices=["1", "2", "3"], default="1")
    if pick == "1":
        run_preflight_health_check()
    elif pick == "2":
        prof = load_target_profile(active_target)
        direct = prof.direct_url or DIRECT_URL
        t0 = time.monotonic()
        try:
            if prof.target_id == "lab_express":
                r = requests.post(f"{direct}/health/reset", headers=manager.reset_headers(), timeout=5.0, allow_redirects=False)
                ok = r.status_code == 200 and r.json().get("success") is True
                reason = "" if ok else f"HTTP {r.status_code}"
            else:
                ok, reason = get_oracle_adapter(prof).reset_and_verify(direct)
        except Exception as exc:
            ok, reason = False, str(exc)
        lat = round(time.monotonic() - t0, 3)
        if ok:
            console.print(f"[bold green][OK][/bold green] Fixture reset verified ({lat}s)")
        else:
            console.print(f"[bold red][FAIL][/bold red] Reset failed: {reason}")
    else:
        inspect_correlated_evidence_and_export()


def _handle_corpus_and_qa(active_target: str) -> None:
    console.print("\n  [bold cyan][1][/bold cyan] Browse corpus cases for active target")
    console.print("  [bold cyan][2][/bold cyan] List all target profiles")
    console.print("  [bold cyan][3][/bold cyan] Benign HAR Replay (local FPR check)")
    pick = Prompt.ask("Select action", choices=["1", "2", "3"], default="1")
    if pick == "1":
        fam = Prompt.ask("Filter family (Enter for all)", default="").strip() or None
        run_corpus_explorer_and_validator(filter_family=fam, target=active_target)
    elif pick == "2":
        from cli.commands.qa_local import run_targets_list
        run_targets_list()
    else:
        from argparse import Namespace
        from pathlib import Path
        from cli.commands.qa_local import REPO_ROOT, run_benign_replay_cmd
        cap = Prompt.ask(
            "HAR/JSONL path",
            default=str(REPO_ROOT / "corpus" / "benign_har" / "realistic_dev_browsing.har"),
        ).strip()
        prof = load_target_profile(active_target)
        args = Namespace(capture=Path(cap), gateway=prof.gateway_url, host=prof.host_header, max_requests=200)
        run_benign_replay_cmd(args)


def interactive_menu() -> None:
    """Main unified Rich CLI interactive menu."""
    active_target = "lab_express"
    last_burst: Optional[Dict[str, Any]] = None

    while True:
        console.clear()
        stack_status, policy_meta = query_system_state()
        live_mode = policy_meta.get("mode", "DetectionOnly")
        case_count = len(load_cases(target=active_target))
        log_count = len(load_session_logs())

        console.print(build_lab_header(stack_status, policy_meta))
        console.print(
            f"[bold cyan]Active Target:[/] [bold white]{active_target}[/] ({case_count} cases)  |  "
            f"[bold cyan]Live Mode:[/] [bold yellow]{live_mode}[/] ({policy_meta.get('mode_source', '')})  |  "
            f"[bold cyan]Session Logs:[/] [bold green]{log_count} rows[/]"
        )
        console.print()
        console.print("[bold white]WAFBench Interactive CLI Menu:[/bold white]\n")
        console.print("  [bold cyan][1][/bold cyan] Target & WAF Mode           [dim](switch target / DetectionOnly <-> Blocking)[/dim]")
        console.print("  [bold cyan][2][/bold cyan] Send Single Probe (3-Tier)  [dim](inspect Client + WAF + Oracle, auto-log)[/dim]")
        console.print("  [bold cyan][3][/bold cyan] Burst Wave (Flood Test)     [dim](concurrent requests + Donut + auto-log)[/dim]")
        console.print("  [bold cyan][4][/bold cyan] Full 3-State Batch Run      [dim](C0/C1 empirical benchmark suite)[/dim]")
        console.print(f"  [bold cyan][5][/bold cyan] Logs & Export CSV ({log_count:<4})   [dim](Donut chart + table + pandas-ready CSV)[/dim]")
        console.print("  [bold cyan][6][/bold cyan] Health, Reset & Inspect     [dim](7 containers / reset DB / lookup UUID)[/dim]")
        console.print("  [bold cyan][7][/bold cyan] Corpus & Local QA           [dim](browse cases / targets / benign HAR)[/dim]")
        console.print("  [bold red][Q][/bold red] Quit\n")

        try:
            choice = Prompt.ask(
                "[bold yellow]Select option[/bold yellow]",
                choices=["1", "2", "3", "4", "5", "6", "7", "Q", "q"],
                default="2",
            )
        except (EOFError, KeyboardInterrupt):
            console.print("\n[bold cyan]Exiting WAFBench CLI.[/bold cyan]\n")
            sys.exit(0)

        try:
            if choice == "1":
                active_target = _handle_target_and_mode(active_target)
                _pause()
            elif choice == "2":
                _handle_single_probe(active_target, live_mode)
                _pause()
            elif choice == "3":
                last_burst = _handle_burst_wave(active_target, live_mode) or last_burst
                _pause()
            elif choice == "4":
                run_three_state_batch_interactive(target=active_target)
                _pause()
            elif choice == "5":
                last_burst = _handle_logs_and_csv(active_target, last_burst)
                _pause()
            elif choice == "6":
                _handle_health_and_reset(active_target)
                _pause()
            elif choice == "7":
                _handle_corpus_and_qa(active_target)
                _pause()
            elif choice.upper() == "Q":
                console.print("\n[bold cyan]Exiting WAFBench CLI.[/bold cyan]\n")
                sys.exit(0)
        except (EOFError, KeyboardInterrupt):
            console.print("\n[bold cyan]Exiting WAFBench CLI.[/bold cyan]\n")
            sys.exit(0)
