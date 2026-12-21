"""Main CLI argument parser and entrypoint for WAFBench."""

import argparse
import asyncio
import sys

STATES = ("Direct-to-App", "DetectionOnly", "Blocking")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="WAFBench CLI: Interactive Diagnostic & Empirical Replay Harness",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument("--batch", type=str, metavar="REVISION", help="Execute headless batch evaluation (e.g. C0 or C1)")
    parser.add_argument("--target", type=str, default="lab_express", help="Local target profile ID (lab_express, juiceshop, wordpress, custom_local)")
    parser.add_argument("--export", type=str, metavar="FILE", help="Destination path for batch CSV export")
    parser.add_argument("--tui", action="store_true", help="Launch full-screen interactive Textual TUI console (Default)")
    parser.add_argument("--menu", action="store_true", help="Launch classic text-based operational menu")
    parser.add_argument("--test-run", action="store_true", help="Run self-test headless verification and exit cleanly")
    parser.add_argument("--reps", type=int, default=3, help="Repetitions per test case in batch mode (default: 3)")
    parser.add_argument("--case", type=str, default=None, help="Filter by specific Case ID in batch mode")
    parser.add_argument("--state", type=str, choices=STATES, default=None, help="Filter by specific State in batch mode")
    parser.add_argument("--ascii", action="store_true", help="Force ASCII box drawing instead of SQUARE")

    subparsers = parser.add_subparsers(dest="command", help="Operational subcommands")
    subparsers.add_parser("workflow", help="Show system architecture and data workflow diagram")

    probe_parser = subparsers.add_parser("probe", help="Run interactive probe walkthrough")
    probe_parser.add_argument("--case", type=str, default="SQLI-001", help="Case ID to test")
    probe_parser.add_argument("--state", type=str, choices=STATES, default="Blocking", help="Evaluation state")

    comp_parser = subparsers.add_parser("compare", help="Run 3-state comparative matrix for a single case")
    comp_parser.add_argument("--case", type=str, default="SQLI-001", help="Case ID to compare")

    corp_parser = subparsers.add_parser("corpus", help="Browse corpus cases and validate contrast pairing")
    corp_parser.add_argument("--family", type=str, default=None, help="Filter by attack family")

    bench_parser = subparsers.add_parser("run", help="Run automated benchmark suite")
    bench_parser.add_argument("--target", type=str, default="lab_express", help="Local target profile ID")
    bench_parser.add_argument("--profile", type=str, choices=["C0", "C1"], default="C0", help="WAF profile revision")
    bench_parser.add_argument("--reps", type=int, default=3, help="Repetitions per case")
    bench_parser.add_argument("--state", type=str, choices=STATES, default=None, help="Filter by state")

    insp_parser = subparsers.add_parser("inspect", help="Inspect evidence for correlation ID")
    insp_parser.add_argument("uuid", type=str, help="X-Request-ID UUIDv4 to look up")

    subparsers.add_parser("status", help="Show system health and container topology status")

    burst_parser = subparsers.add_parser("burst", help="Simulate concurrent attack waves (flood / parallel stress test)")
    burst_parser.add_argument("--concurrency", "-c", type=int, default=10, help="Number of concurrent attack workers (default: 10)")
    burst_parser.add_argument("--total", "-n", type=int, default=50, help="Total attack requests to dispatch (default: 50)")
    burst_parser.add_argument("--family", type=str, default=None, choices=["SQL Injection", "Reflected XSS", "Path Traversal", "SSRF"], help="Filter by attack family")
    burst_parser.add_argument("--state", type=str, choices=STATES, default="Blocking", help="Target evaluation state (default: Blocking)")

    from cli.commands import ops, qa_local, site_report
    ops.register(subparsers)
    site_report.register(subparsers)
    qa_local.register(subparsers)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "doctor":
        from cli.commands.ops import run_doctor
        sys.exit(run_doctor(fix=args.fix))
    if args.command == "init":
        from cli.commands.ops import run_init_env
        sys.exit(run_init_env())
    if args.command == "reset":
        from cli.commands.ops import run_reset_fixture
        sys.exit(run_reset_fixture())
    if args.command == "site-report":
        from cli.commands.site_report import run
        return run(args)
    if args.command == "targets":
        from cli.commands.qa_local import run_targets_list
        sys.exit(run_targets_list())
    if args.command == "benign-replay":
        from cli.commands.qa_local import run_benign_replay_cmd
        sys.exit(run_benign_replay_cmd(args))
    if args.command == "ablation":
        from cli.commands.qa_local import run_ablation_cmd
        sys.exit(run_ablation_cmd(args))

    if args.test_run:
        from textual.widgets import ContentSwitcher
        from tui.app import WAFBenchTUI

        async def _verify() -> None:
            app = WAFBenchTUI(ascii_only=args.ascii)
            async with app.run_test() as pilot:
                await pilot.press("1")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view1"
                await pilot.press("2")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view2"
                await pilot.press("3")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view3"
                await pilot.press("4")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view4"
                await pilot.press("5")
                await pilot.pause()
                assert app.query_one("#view-switcher", ContentSwitcher).current == "view5"
                await pilot.press("r")
                await pilot.pause()
                await pilot.press("q")
                await pilot.pause()

        asyncio.run(_verify())
        print("[OK] WAFBench TUI headless test run passed.")
        return

    if args.batch:
        from cli.commands.batch import run_headless_batch
        cases_filter = [args.case] if args.case else None
        states_filter = [args.state] if args.state else None
        code = run_headless_batch(
            revision=args.batch,
            export_path=args.export,
            reps=args.reps,
            cases_filter=cases_filter,
            states_filter=states_filter,
            target=args.target,
        )
        sys.exit(code)

    if args.menu:
        from cli.menu import interactive_menu
        interactive_menu()
        return

    if args.command == "workflow":
        from cli.formatters import show_workflow_diagram
        show_workflow_diagram()
    elif args.command == "probe":
        from cli.commands.probe import execute_probe_walkthrough
        from cli.config import get_case_by_id
        from cli.formatters import console
        case = get_case_by_id(args.case)
        if not case:
            console.print(f"[bold red]Unknown Case ID:[/] {args.case}")
            sys.exit(1)
        execute_probe_walkthrough(case, args.state)
    elif args.command == "compare":
        from cli.commands.probe import execute_probe_walkthrough
        from cli.config import get_case_by_id
        from cli.formatters import console
        case = get_case_by_id(args.case)
        if not case:
            console.print(f"[bold red]Unknown Case ID:[/] {args.case}")
            sys.exit(1)
        for s in STATES:
            execute_probe_walkthrough(case, s)
    elif args.command == "corpus":
        from cli.commands.probe import run_corpus_explorer_and_validator
        run_corpus_explorer_and_validator(filter_family=args.family)
    elif args.command == "run":
        from cli.commands.batch import run_headless_batch
        states_filter = [args.state] if args.state else None
        code = run_headless_batch(
            revision=args.profile,
            export_path=args.export,
            reps=args.reps,
            states_filter=states_filter,
            target=args.target,
        )
        sys.exit(code)
    elif args.command == "inspect":
        from cli.commands.inspect import inspect_forensic_evidence_direct
        inspect_forensic_evidence_direct(args.uuid)
    elif args.command == "status":
        from cli.commands.system import run_preflight_health_check
        run_preflight_health_check()
    elif args.command == "burst":
        from cli.commands.batch import run_concurrent_burst
        code = run_concurrent_burst(
            concurrency=args.concurrency,
            total_requests=args.total,
            family=args.family,
            target_state=args.state,
        )
        sys.exit(code)
    else:
        if sys.stdin.isatty() and sys.stdout.isatty():
            from tui.app import WAFBenchTUI
            app = WAFBenchTUI(ascii_only=args.ascii)
            app.run()
        else:
            from cli.menu import interactive_menu
            interactive_menu()
