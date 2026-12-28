"""Interactive Rich CLI menu with unified session logging and plotting-ready CSV export."""

import sys
import time
from argparse import Namespace
from pathlib import Path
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

_START_HINTS = {
    "juiceshop": "sudo make up-juiceshop",
    "wordpress": "sudo make up-wordpress",
    "custom_local": "Start your local dev server on :8004 (or set CUSTOM_DIRECT_URL in .env)",
}


def _pause() -> None:
    try:
        Prompt.ask("\n[dim]Press Enter to return to main menu...[/dim]")
    except (EOFError, KeyboardInterrupt):
        pass


def _check_target_alive(prof) -> bool:
    if not prof.direct_url:
        return False
    try:
        r = requests.get(f"{prof.direct_url}{prof.health_path}", timeout=1.0, allow_redirects=False)
        return r.status_code < 500
    except Exception:
        return False


def _handle_target_and_mode(active_target: str) -> str:
    console.print("\n[bold]Target & WAF Mode Control[/bold]")
    console.print("  [bold cyan][1][/bold cyan] Switch Target Profile (lab_express / juiceshop / wordpress / custom_local / Website)")
    console.print("  [bold cyan][2][/bold cyan] Switch WAF Engine Mode (DetectionOnly <-> Blocking)")
    console.print("  [bold cyan][B][/bold cyan] Back\n")
    sub = Prompt.ask("Select action", choices=["1", "2", "B", "b"], default="2").lower()
    if sub == "b":
        return active_target
    if sub == "1":
        targets = list(builtin_targets().keys())
        console.print(f"\nAvailable targets: {', '.join(targets)}")
        chosen = Prompt.ask("Enter target profile (or 'b' to back)", choices=[*targets, "b", "B"], default=active_target).lower()
        if chosen == "b":
            return active_target
        prof = load_target_profile(chosen)
        if prof.target_id == "Website":
            console.print(
                f"[bold green][OK][/bold green] Active CLI target set to [bold cyan]Website[/bold cyan] "
                f"({prof.gateway_url}). Set WEBSITE_URL or enter a URL in the TUI address bar."
            )
            return chosen
        if not _check_target_alive(prof):
            hint = _START_HINTS.get(chosen, "sudo docker compose up -d")
            console.print(
                f"[bold yellow][WARN][/bold yellow] Target [bold]{chosen}[/bold] is NOT reachable at "
                f"[cyan]{prof.direct_url}{prof.health_path}[/cyan]."
            )
            console.print(f"  [yellow]Start hint:[/yellow] [bold]{hint}[/bold]")
            proceed = Prompt.ask("Switch active CLI target anyway?", choices=["y", "n"], default="n")
            if proceed != "y":
                console.print("[dim]Target unchanged.[/dim]")
                return active_target
        active_target = chosen
        apply_gw = Prompt.ask("Also recreate wb-gateway upstream for this target?", choices=["y", "n"], default="y")
        if apply_gw == "y":
            run_switch_target_direct(chosen)
        else:
            console.print(f"[bold green][OK][/bold green] Active CLI target set to [bold cyan]{chosen}[/bold cyan].")
    elif sub == "2":
        run_switch_waf_state()
    return active_target


def _build_custom_probe_case(active_target: str) -> Optional[Dict[str, Any]]:
    console.print("\n[bold]Custom Loopback Probe[/bold] (type 'b' at any prompt to cancel)")
    method = Prompt.ask("HTTP method", choices=["GET", "POST", "b", "B"], default="GET").upper()
    if method == "B":
        return None
    endpoint = Prompt.ask("Endpoint path (e.g. /search?q=<script>alert(1)</script>)", default="/search?q=<script>alert(1)</script>").strip()
    if endpoint.lower() == "b":
        return None
    if not endpoint.startswith("/"):
        endpoint = "/" + endpoint
    body = ""
    headers = {"X-Request-ID": "{correlation_id}", "Host": "{host}"}
    if method == "POST":
        body = Prompt.ask('JSON body (e.g. {"username":"admin\'-- ","password":"x"})', default='{"username":"test","password":"x"}').strip()
        if body.lower() == "b":
            return None
        headers["Content-Type"] = "application/json"
    return {
        "case_id": "CUSTOM-PROBE",
        "family": "Custom",
        "label": "unknown",
        "method": method,
        "endpoint": endpoint,
        "headers": headers,
        "body": body,
    }


def _handle_single_probe(active_target: str, live_mode: str) -> None:
    cases = load_cases(target=active_target)
    if not cases:
        console.print(f"[bold red][FAIL][/bold red] No cases found for target '{active_target}'.")
        return

    filter_txt = Prompt.ask(
        f"\nFilter cases in [cyan]{active_target}[/cyan] (keyword, 'c'=custom URL, 'b'=back, Enter=first 15)",
        default="",
    ).strip()
    if filter_txt.lower() == "b":
        return
    if filter_txt.lower() == "c":
        case = _build_custom_probe_case(active_target)
        if not case:
            return
    else:
        q = filter_txt.lower()
        filtered = [
            c for c in cases
            if not q
            or q in c.get("case_id", "").lower()
            or q in c.get("family", "").lower()
            or q in c.get("label", "").lower()
        ]
        if not filtered:
            console.print("[yellow]No cases matched filter.[/yellow]")
            return

        shown = filtered[:15]
        console.print()
        for i, c in enumerate(shown, 1):
            lbl = str(c.get("label", "")).upper()
            console.print(
                f"  [cyan][{i:>2}][/cyan] [bold]{c.get('case_id'):<18}[/bold] "
                f"[{c.get('method', 'GET'):<4}] {c.get('family', ''):<16} [{lbl}]"
            )
        if len(filtered) > 15:
            console.print(f"  [dim]... and {len(filtered) - 15} more (use filter keyword to narrow).[/dim]")
        console.print("  [cyan][ C][/cyan] Custom URL / Payload")
        console.print("  [cyan][ B][/cyan] Back")

        pick = Prompt.ask("\nEnter number, Case ID, 'c', or 'b'", default="1").strip()
        if pick.lower() == "b":
            return
        if pick.lower() == "c":
            case = _build_custom_probe_case(active_target)
            if not case:
                return
        elif pick.isdigit() and 1 <= int(pick) <= len(shown):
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
    console.print("  [cyan][B][/cyan] Back")
    s_pick = Prompt.ask("Select state", choices=["1", "2", "3", "4", "B", "b"], default="1").lower()
    if s_pick == "b":
        return

    if s_pick == "1":
        execute_probe_walkthrough(case, live_mode, target=active_target, switch_mode=False)
    elif s_pick == "2":
        execute_probe_walkthrough(case, "Direct-to-App", target=active_target, switch_mode=False)
    elif s_pick == "3":
        execute_probe_walkthrough(case, "Blocking", target=active_target, switch_mode=True)
    else:
        execute_probe_walkthrough(case, "DetectionOnly", target=active_target, switch_mode=True)


def _handle_burst_wave(active_target: str, live_mode: str) -> Optional[Dict[str, Any]]:
    console.print("\n[bold]Burst Wave (Concurrent Flood)[/bold] (type 'b' to back)")
    conc_s = Prompt.ask("Concurrent workers", default="10").strip()
    if conc_s.lower() == "b":
        return None
    total_s = Prompt.ask("Total requests", default="50").strip()
    if total_s.lower() == "b":
        return None
    try:
        conc = max(1, int(conc_s))
        total = max(1, int(total_s))
    except ValueError:
        conc, total = 10, 50

    route = Prompt.ask(
        f"Route [1=Gateway ({live_mode}), 2=Direct-to-App, B=Back]",
        choices=["1", "2", "B", "b"],
        default="1",
    ).lower()
    if route == "b":
        return None
    state = live_mode if route == "1" else "Direct-to-App"
    exp = Prompt.ask("Export CSV immediately after burst? (path, 'b'=back, Enter=skip)", default="").strip()
    if exp.lower() == "b":
        return None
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
    if act == "b":
        return last_burst
    if act == "e":
        custom_path = Prompt.ask("CSV output path (Enter for auto runner/results/wafbench_<ts>.csv, 'b'=cancel)", default="").strip()
        if custom_path.lower() == "b":
            return last_burst
        if custom_path and Path(custom_path).exists():
            console.print("Choose a new file to preserve the existing export.")
            return last_burst
        saved, count = export_session_csv(output_path=custom_path or None, fallback_target=active_target, review_legacy=True)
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
    console.print("  [bold cyan][B][/bold cyan] Back")
    pick = Prompt.ask("Select action", choices=["1", "2", "3", "B", "b"], default="1").lower()
    if pick == "b":
        return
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
            if active_target in _START_HINTS:
                console.print(f"  [yellow]Hint:[/yellow] [bold]{_START_HINTS[active_target]}[/bold]")
    else:
        inspect_correlated_evidence_and_export()


def _handle_corpus_and_qa(active_target: str) -> None:
    console.print("\n  [bold cyan][1][/bold cyan] Browse corpus cases for active target")
    console.print("  [bold cyan][2][/bold cyan] List all target profiles")
    console.print("  [bold cyan][3][/bold cyan] Benign HAR Replay (local FPR check)")
    console.print("  [bold cyan][4][/bold cyan] Run 4-Tier Methodology Ablation (on batch CSV)")
    console.print("  [bold cyan][B][/bold cyan] Back")
    pick = Prompt.ask("Select action", choices=["1", "2", "3", "4", "B", "b"], default="1").lower()
    if pick == "b":
        return
    if pick == "1":
        fam = Prompt.ask("Filter family (Enter for all, 'b'=back)", default="").strip()
        if fam.lower() == "b":
            return
        run_corpus_explorer_and_validator(filter_family=fam or None, target=active_target)
    elif pick == "2":
        from cli.commands.qa_local import run_targets_list
        run_targets_list()
    elif pick == "3":
        from cli.commands.qa_local import REPO_ROOT, run_benign_replay_cmd
        cap = Prompt.ask(
            "HAR/JSONL path (or 'b' to back)",
            default=str(REPO_ROOT / "corpus" / "benign_har" / "realistic_dev_browsing.har"),
        ).strip()
        if cap.lower() == "b":
            return
        prof = load_target_profile(active_target)
        args = Namespace(capture=Path(cap), gateway=prof.gateway_url, host=prof.host_header, max_requests=200)
        run_benign_replay_cmd(args)
    elif pick == "4":
        from cli.commands.qa_local import REPO_ROOT, run_ablation_cmd
        results_dir = REPO_ROOT / "runner" / "results"
        csvs = sorted(results_dir.glob("*.csv")) if results_dir.is_dir() else []
        if csvs:
            console.print("\nAvailable CSV files in runner/results/:")
            for idx, p in enumerate(csvs[:10], 1):
                console.print(f"  [cyan][{idx}][/cyan] {p.name}")
        default_csv = str(csvs[-1]) if csvs else ""
        chosen = Prompt.ask("CSV path or number ('b'=back)", default=default_csv).strip()
        if not chosen or chosen.lower() == "b":
            return
        if chosen.isdigit() and 1 <= int(chosen) <= len(csvs[:10]):
            csv_path = csvs[int(chosen) - 1]
        else:
            csv_path = Path(chosen)
        if not csv_path.is_file():
            console.print(f"[bold red][FAIL][/bold red] File not found: {csv_path}")
            return
        args = Namespace(csv=csv_path, target=active_target, gotestwaf_json=None)
        run_ablation_cmd(args)


def interactive_menu() -> None:
    """Main unified Rich CLI interactive menu."""
    active_target = "lab_express"
    last_burst: Optional[Dict[str, Any]] = None
    notice: str = ""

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
        if notice:
            console.print(f"[bold yellow]{notice}[/bold yellow]")
            notice = ""
        console.print()
        console.print("[bold white]WAFBench Interactive CLI Menu:[/bold white]\n")
        console.print("  [bold cyan][1][/bold cyan] Target & WAF Mode           [dim](switch target / DetectionOnly <-> Blocking)[/dim]")
        console.print("  [bold cyan][2][/bold cyan] Send Single Probe (3-Tier)  [dim](inspect Client + WAF + Oracle, auto-log)[/dim]")
        console.print("  [bold cyan][3][/bold cyan] Burst Wave (Flood Test)     [dim](concurrent requests + Donut + auto-log)[/dim]")
        console.print("  [bold cyan][4][/bold cyan] Full 3-State Batch Run      [dim](C0/C1 empirical benchmark suite)[/dim]")
        console.print(f"  [bold cyan][5][/bold cyan] Logs & Export CSV ({log_count})       [dim](Donut chart + table + pandas-ready CSV)[/dim]")
        console.print("  [bold cyan][6][/bold cyan] Health, Reset & Inspect     [dim](7 containers / reset DB / lookup UUID)[/dim]")
        console.print("  [bold cyan][7][/bold cyan] Corpus & Local QA           [dim](browse / targets / benign HAR / ablation)[/dim]")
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
        except KeyboardInterrupt:
            notice = "Action canceled. Returned to main menu."
        except EOFError:
            console.print("\n[bold cyan]Exiting WAFBench CLI.[/bold cyan]\n")
            sys.exit(0)
