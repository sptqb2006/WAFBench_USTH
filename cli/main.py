"""Main CLI argument parser and entrypoint for WAFBench."""

import argparse
import sys

STATES = ("Direct-to-App", "DetectionOnly", "Blocking")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="WAFBench CLI: Interactive & Scriptable WAF Evaluation Harness",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument("--docker", action="store_true", help="Run in the Docker Compose CLI image")
    parser.add_argument("--batch", type=str, metavar="REVISION", help="Execute headless batch evaluation (C0 or C1)")
    parser.add_argument("--target", type=str, default="lab_express", help="Target profile ID (lab_express, juiceshop, wordpress, custom_local, Website)")
    parser.add_argument("--export", type=str, metavar="FILE", help="Destination path for CSV export")
    parser.add_argument("--tui", action="store_true", help="Launch Textual TUI (default on interactive TTY)")
    parser.add_argument("--menu", action="store_true", help="Launch Rich numbered CLI menu")
    parser.add_argument("--test-run", action="store_true", help="Run headless TUI smoke test and exit")
    parser.add_argument("--reps", type=int, default=3, help="Repetitions per test case in batch mode (default: 3)")
    parser.add_argument("--case", type=str, default=None, help="Filter by specific Case ID in batch mode")
    parser.add_argument("--state", type=str, choices=STATES, default=None, help="Filter by specific State in batch mode")

    subparsers = parser.add_subparsers(dest="command", help="Operational subcommands")
    subparsers.add_parser("workflow", help="Show system architecture and data workflow diagram")

    mode_parser = subparsers.add_parser("mode", help="Switch wb-gateway ModSecurity mode (detection | blocking)")
    mode_parser.add_argument("value", type=str, help="Target mode: detection or blocking")

    target_parser = subparsers.add_parser("target", help="Switch wb-gateway upstream to a target profile (or select Website)")
    target_parser.add_argument("name", type=str, help="Target profile ID (lab_express, juiceshop, wordpress, custom_local, Website)")

    probe_parser = subparsers.add_parser("probe", help="Run single-probe 3-tier walkthrough (auto-logs to session)")
    probe_parser.add_argument("--case", type=str, default="SQLI-001", help="Case ID to test")
    probe_parser.add_argument("--state", type=str, choices=STATES, default="DetectionOnly", help="Evaluation state")
    probe_parser.add_argument("--target", type=str, default="lab_express", help="Local target profile ID")
    probe_parser.add_argument("--switch-mode", action="store_true", help="Attempt to switch wb-gateway mode to match --state")

    comp_parser = subparsers.add_parser("compare", help="Run 3-state comparative walkthrough for a single case")
    comp_parser.add_argument("--case", type=str, default="SQLI-001", help="Case ID to compare")
    comp_parser.add_argument("--target", type=str, default="lab_express", help="Local target profile ID")

    corp_parser = subparsers.add_parser("corpus", help="Browse corpus cases and validate schema")
    corp_parser.add_argument("--family", type=str, default=None, help="Filter by attack family")
    corp_parser.add_argument("--target", type=str, default="lab_express", help="Local target profile ID")

    bench_parser = subparsers.add_parser("run", help="Run automated benchmark suite")
    bench_parser.add_argument("--target", type=str, default="lab_express", help="Local target profile ID")
    bench_parser.add_argument("--profile", type=str, choices=["C0", "C1"], default="C0", help="WAF profile revision")
    bench_parser.add_argument("--reps", type=int, default=3, help="Repetitions per case")
    bench_parser.add_argument("--state", type=str, choices=STATES, default=None, help="Filter by state")
    bench_parser.add_argument("--export", type=str, default=None, help="Destination path for batch CSV export")

    burst_parser = subparsers.add_parser("burst", help="Simulate concurrent attack waves (auto-logs every request)")
    burst_parser.add_argument("--concurrency", "-c", type=int, default=10, help="Concurrent workers (default: 10)")
    burst_parser.add_argument("--total", "-n", type=int, default=50, help="Total requests to dispatch (default: 50)")
    burst_parser.add_argument("--family", type=str, default=None, help="Filter by attack family")
    burst_parser.add_argument("--state", type=str, choices=STATES, default="Blocking", help="Target state (default: Blocking)")
    burst_parser.add_argument("--target", type=str, default="lab_express", help="Local target profile ID")
    burst_parser.add_argument("--export", type=str, default=None, help="Optional CSV output path")

    logs_parser = subparsers.add_parser("logs", help="View unified session logs + donut chart, export CSV, or clear")
    logs_parser.add_argument("--export", nargs="?", const="", default=None, metavar="FILE", help="Export plotting-ready CSV")
    logs_parser.add_argument("--fallback-db", action="store_true", help="With --export: use the latest event-db batch if the session is empty")
    logs_parser.add_argument("--clear", action="store_true", help="Delete all stored CLI session logs, after a confirmation")
    logs_parser.add_argument("--yes", action="store_true", help="With --clear: do not ask for confirmation")
    logs_parser.add_argument("--refresh-audit", action="store_true", help="Recheck incomplete audit UUIDs in this session")
    logs_parser.add_argument("--tail", type=int, default=25, help="Number of recent rows to display (default: 25)")

    insp_parser = subparsers.add_parser("inspect", help="Inspect evidence for correlation ID")
    insp_parser.add_argument("uuid", type=str, help="X-Request-ID UUIDv4 to look up")

    subparsers.add_parser("status", help="Show system health and container topology status")

    from cli.commands import ops, qa_local, site_report
    ops.register(subparsers)
    site_report.register(subparsers)
    qa_local.register(subparsers)
    return parser


def main() -> None:
    from cli.runtime import require_runtime, select_runtime

    select_runtime(sys.argv[1:])
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "doctor":
        from cli.commands.ops import run_doctor
        sys.exit(run_doctor(fix=args.fix))
    if args.command == "init":
        from cli.commands.ops import run_init_env
        sys.exit(run_init_env())
    require_runtime()
    if args.command == "reset":
        from cli.commands.ops import run_reset_fixture
        sys.exit(run_reset_fixture())
    if args.command == "mode":
        from cli.commands.system import run_switch_mode_direct
        sys.exit(run_switch_mode_direct(args.value))
    if args.command == "target":
        from cli.commands.system import run_switch_target_direct
        sys.exit(run_switch_target_direct(args.name))
    if args.command == "logs":
        from cli.formatters import console
        from cli.session import confirm_and_clear, export_session_csv, render_session_logs
        if args.clear:
            confirm_and_clear(console, assume_yes=args.yes)
            return
        if args.refresh_audit:
            from cli.session import refresh_session_audits
            console.print(f"Late audit matches: {refresh_session_audits()}")
        if args.export is not None:
            if args.export:
                from pathlib import Path
                if Path(args.export).exists():
                    parser.error("Export path already exists. Select a new file.")
            out_arg = args.export if args.export != "" else None
            saved, count = export_session_csv(output_path=out_arg, fallback_target=args.target, review_legacy=True,
                                              include_db_fallback=args.fallback_db)
            if saved:
                console.print(f"[bold green][OK][/bold green] Saved [bold]{count}[/bold] rows -> [cyan]{saved}[/cyan]")
            else:
                console.print("[yellow]No logged requests yet. Run probe or burst first.[/yellow]")
                sys.exit(1)
            return
        render_session_logs(console, tail=args.tail)
        return
    if args.command == "site-report":
        from cli.commands.site_report import run
        return run(args)
    if args.command == "targets":
        from cli.commands.qa_local import run_targets_list
        sys.exit(run_targets_list())
    if args.command == "sync-malicious":
        from cli.commands.qa_local import run_sync_malicious_cmd
        sys.exit(run_sync_malicious_cmd())
    if args.command == "benign-replay":
        from cli.commands.qa_local import run_benign_replay_cmd
        sys.exit(run_benign_replay_cmd(args))
    if args.command == "ablation":
        from cli.commands.qa_local import run_ablation_cmd
        sys.exit(run_ablation_cmd(args))

    if args.test_run:
        import asyncio
        from textual.widgets import ContentSwitcher
        from tui.app import WAFBenchTUI

        async def _verify() -> None:
            app = WAFBenchTUI()
            async with app.run_test(size=(120, 36)) as pilot:
                await pilot.press("escape", "1")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view1"
                await pilot.press("2")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view2"
                await pilot.press("3")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view3"
                await pilot.press("r")
                await pilot.pause()
                await pilot.press("q")
                await pilot.pause()

        asyncio.run(_verify())
        print("[OK] WAFBench TUI test run passed.")
        return

    if args.menu:
        from cli.menu import interactive_menu
        interactive_menu()
        return

    if args.batch:
        from cli.commands.batch import run_headless_batch
        cases_filter = [args.case] if args.case else None
        states_filter = [args.state] if args.state else None
        sys.exit(run_headless_batch(
            revision=args.batch,
            export_path=args.export,
            reps=args.reps,
            cases_filter=cases_filter,
            states_filter=states_filter,
            target=args.target,
        ))

    if args.command == "workflow":
        from cli.formatters import show_workflow_diagram
        show_workflow_diagram()
    elif args.command == "probe":
        from cli.commands.probe import execute_probe_walkthrough
        from cli.config import get_case_by_id
        from cli.formatters import console
        case = get_case_by_id(args.case, target=args.target)
        if not case:
            console.print(f"[bold red]Unknown Case ID:[/] {args.case} (target={args.target})")
            sys.exit(1)
        execute_probe_walkthrough(case, args.state, target=args.target, switch_mode=args.switch_mode)
    elif args.command == "compare":
        from cli.commands.probe import execute_probe_walkthrough
        from cli.config import get_case_by_id
        from cli.formatters import console
        case = get_case_by_id(args.case, target=args.target)
        if not case:
            console.print(f"[bold red]Unknown Case ID:[/] {args.case} (target={args.target})")
            sys.exit(1)
        for s in STATES:
            execute_probe_walkthrough(case, s, target=args.target, switch_mode=True)
    elif args.command == "corpus":
        from cli.commands.probe import run_corpus_explorer_and_validator
        run_corpus_explorer_and_validator(filter_family=args.family, target=args.target)
    elif args.command == "run":
        from cli.commands.batch import run_headless_batch
        states_filter = [args.state] if args.state else None
        sys.exit(run_headless_batch(
            revision=args.profile,
            export_path=args.export,
            reps=args.reps,
            states_filter=states_filter,
            target=args.target,
        ))
    elif args.command == "inspect":
        from cli.commands.inspect import inspect_forensic_evidence_direct
        inspect_forensic_evidence_direct(args.uuid)
    elif args.command == "status":
        from cli.commands.system import run_preflight_health_check
        run_preflight_health_check()
    elif args.command == "burst":
        from cli.commands.batch import run_concurrent_burst
        res = run_concurrent_burst(
            concurrency=args.concurrency,
            total_requests=args.total,
            family=args.family,
            target_state=args.state,
            target=args.target,
            export_path=args.export,
        )
        sys.exit(res.get("returncode", 0))
    else:
        if args.tui or (sys.stdin.isatty() and sys.stdout.isatty()):
            from tui.app import WAFBenchTUI
            WAFBenchTUI().run()
        else:
            from cli.menu import interactive_menu
            interactive_menu()


if __name__ == "__main__":
    main()
