"""WAFBench Textual TUI: minimal 3-view console (Studio, Matrix, QA)."""

import argparse
import asyncio
import os
import shutil
import sys
from datetime import datetime
from typing import Dict

APP_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(APP_DIR)
RUNNER_DIR = os.path.join(REPO_ROOT, "runner")

if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if RUNNER_DIR not in sys.path:
    sys.path.insert(0, RUNNER_DIR)

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import ContentSwitcher, Footer, Input, Label, Static, TextArea

import manager
from cli.ui.renderables import build_lab_header
from cli.ui.sanitizers import safe_str
from cli.ui.theme import WAFBENCH_THEME
from tui.views.local_qa import LocalQAAblationView
from tui.views.matrix import OverviewMatrixView
from tui.views.studio import PostingStudioView

VIEW_NAMES = {
    "view1": "Studio",
    "view2": "Matrix",
    "view3": "QA",
}


class WAFBenchTUI(App[None]):
    """Streamlined 3-view Textual console: Studio, Matrix, QA."""

    TITLE = "WAFBench"
    SUB_TITLE = "ModSecurity v3 / OWASP CRS v4"
    CSS_PATH = "posting.tcss"
    COMMAND_PALETTE_BINDING = "f12"
    COMMAND_PALETTE_DISPLAY = "Settings"

    # Character/digit bindings intentionally omit priority=True so typing inside
    # Input/TextArea widgets never triggers navigation, quit, burst, or export.
    BINDINGS = [
        Binding("1", "switch_view('view1')", "Studio"),
        Binding("2", "switch_view('view2')", "Matrix"),
        Binding("3", "switch_view('view3')", "QA"),
        Binding("b", "trigger_burst", "Burst"),
        Binding("e", "trigger_export", "Export"),
        Binding("r", "refresh_status", "Refresh"),
        Binding("q", "clean_quit", "Quit"),
        Binding("escape", "unfocus_input", "Unfocus", show=False),
        Binding("f1", "switch_view('view1')", show=False, priority=True),
        Binding("f2", "switch_view('view2')", show=False, priority=True),
        Binding("f3", "switch_view('view3')", show=False, priority=True),
        Binding("f12", "command_palette", "Settings", show=False, priority=True),
        Binding("ctrl+p", "command_palette", "Palette", show=False),
    ]

    def __init__(self, initial_view: str = "view1", ascii_only: bool = False, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.initial_view = initial_view
        self.ascii_only = ascii_only
        self.stack_status: Dict[str, bool] = {
            "wb-gateway": False,
            "wb-app": False,
            "wb-app-db": False,
            "wb-mock": False,
            "wb-telemetry": False,
            "wb-event-db": False,
            "wb-dashboard": False,
        }
        remote_host = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
        transport_label = (
            "Local Docker"
            if shutil.which("docker")
            else (f"Remote SSH ({remote_host})" if remote_host else "Local Direct")
        )
        self.policy_meta: Dict[str, str] = {
            "mode": "DetectionOnly",
            "revision": "C1" if "c1" in os.getenv("WAF_PROFILE", "c0_baseline").lower() else "C0",
            "paranoia_level": os.getenv("CRS_PARANOIA_LEVEL", "1"),
            "inbound_threshold": os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"),
            "transport": transport_label,
        }

    def on_mount(self) -> None:
        self.console.push_theme(WAFBENCH_THEME)
        self.refresh_telemetry_status()

    def compose(self) -> ComposeResult:
        yield Static(build_lab_header(self.stack_status, self.policy_meta), id="lab-header-widget")

        with Container(id="content-container"):
            with ContentSwitcher(initial=self.initial_view, id="view-switcher"):
                yield PostingStudioView(id="view1")
                yield OverviewMatrixView(id="view2")
                yield LocalQAAblationView(id="view3")

        with Vertical(id="bottom-bar-container"):
            yield Static(self._format_status_bar(self.initial_view), id="status-bar-widget")
            yield Footer()
            with Horizontal(id="subfooter-row"):
                yield Label("v1.0.2", id="footer-version-label")
                yield Label("USTH Cybersecurity", id="footer-copyright-label")

    def _is_typing(self) -> bool:
        return isinstance(self.focused, (Input, TextArea))

    def _format_status_bar(self, active_view_id: str, extra_msg: str = "") -> str:
        view_title = VIEW_NAMES.get(active_view_id, active_view_id)
        mode = self.policy_meta.get("mode", "DetectionOnly")
        msg_suffix = f"  |  [yellow]{safe_str(extra_msg)}[/yellow]" if extra_msg else ""
        return (
            f"[bold cyan]View:[/] [bold white]{view_title}[/]  |  "
            f"[bold cyan]Mode:[/] [bold yellow]{mode}[/]  |  "
            f"[dim]Esc exits text input[/dim]{msg_suffix}"
        )

    def action_unfocus_input(self) -> None:
        self.set_focus(None)

    def action_switch_view(self, view_id: str) -> None:
        if self._is_typing():
            return
        try:
            switcher = self.query_one("#view-switcher", ContentSwitcher)
            switcher.current = view_id
            self.set_focus(None)
            self.query_one("#status-bar-widget", Static).update(self._format_status_bar(view_id))
        except Exception:
            pass

    def action_clean_quit(self) -> None:
        if self._is_typing():
            return
        self.exit()

    def action_trigger_burst(self) -> None:
        if self._is_typing():
            return
        try:
            self.query_one(PostingStudioView).action_run_burst()
        except Exception:
            pass

    def action_trigger_export(self) -> None:
        if self._is_typing():
            return
        try:
            self.query_one(PostingStudioView).export_report_results()
        except Exception:
            pass

    def action_refresh_status(self) -> None:
        if self._is_typing():
            return
        now_str = datetime.now().strftime("%H:%M:%S")
        self.refresh_telemetry_status()
        try:
            switcher = self.query_one("#view-switcher", ContentSwitcher)
            cur = switcher.current or "view1"
            active_widget = self.query_one(f"#{cur}")
            if hasattr(active_widget, "refresh_data"):
                active_widget.refresh_data()
            self.query_one("#status-bar-widget", Static).update(
                self._format_status_bar(cur, f"Refreshed {now_str}")
            )
        except Exception:
            pass

    def refresh_telemetry_status(self) -> None:
        """Checks container readiness via Docker or live loopback probes, detects real WAF mode."""
        services = ["wb-gateway", "wb-app", "wb-app-db", "wb-mock", "wb-telemetry", "wb-event-db", "wb-dashboard"]
        docker_ok = False
        try:
            p = manager._run_docker_cmd(["docker", "ps", "--format", "{{.Names}}"], timeout=3.0)
            if p.returncode == 0:
                docker_ok = True
                running_names = set(p.stdout.decode().splitlines())
                for svc in services:
                    self.stack_status[svc] = svc in running_names
        except Exception:
            docker_ok = False

        if not docker_ok:
            import requests
            from telemetry import db as telemetry_db

            for svc in services:
                self.stack_status[svc] = False
            try:
                gw = requests.get("http://127.0.0.1:8080/health", timeout=0.6, allow_redirects=False)
                self.stack_status["wb-gateway"] = gw.status_code == 200
            except Exception:
                pass
            try:
                ap = requests.get("http://127.0.0.1:8001/health", timeout=0.6, allow_redirects=False)
                if ap.status_code == 200:
                    self.stack_status["wb-app"] = True
                    self.stack_status["wb-app-db"] = ap.json().get("db") == "CONNECTED"
                    self.stack_status["wb-mock"] = True
            except Exception:
                pass
            try:
                rows = telemetry_db._execute("SELECT count(*) AS cnt FROM waf_audit_events;", fetch=True)
                if rows is not None:
                    self.stack_status["wb-event-db"] = True
                    self.stack_status["wb-telemetry"] = True
            except Exception:
                pass
            try:
                ui = requests.get("http://127.0.0.1:8501/_stcore/health", timeout=0.6, allow_redirects=False)
                self.stack_status["wb-dashboard"] = ui.status_code == 200
            except Exception:
                pass

        detected_mode = self.policy_meta.get("mode", "DetectionOnly")
        try:
            live_mode, _ = manager.detect_live_waf_mode()
            detected_mode = (
                "Blocking"
                if str(live_mode).lower() in ("blocking", "on", "enabled")
                else "DetectionOnly"
            )
        except Exception:
            pass

        try:
            studio = self.query_one(PostingStudioView)
            studio.live_gateway_mode = detected_mode
            if studio.is_switching_mode:
                self.query_one("#lab-header-widget", Static).update(
                    build_lab_header(self.stack_status, self.policy_meta)
                )
            else:
                effective_state = (
                    "Direct-to-App" if studio.active_state == "Direct-to-App" else detected_mode
                )
                self.policy_meta["mode"] = effective_state
                studio._apply_unified_state(effective_state, update_status_bar=True)
        except Exception:
            self.policy_meta["mode"] = detected_mode
            try:
                self.query_one("#lab-header-widget", Static).update(
                    build_lab_header(self.stack_status, self.policy_meta)
                )
            except Exception:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(prog="python3 -m tui.app", description="WAFBench Textual TUI")
    parser.add_argument("--view", dest="initial_view", choices=["1", "2", "3"], default="1")
    parser.add_argument("--ascii", dest="ascii_only", action="store_true")
    parser.add_argument("--test-run", action="store_true")
    args = parser.parse_args()

    view_map = {"1": "view1", "2": "view2", "3": "view3"}
    target_view = view_map.get(args.initial_view, "view1")

    if args.test_run:
        async def _verify() -> None:
            app = WAFBenchTUI(initial_view=target_view, ascii_only=args.ascii_only)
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
        sys.exit(0)

    WAFBenchTUI(initial_view=target_view, ascii_only=args.ascii_only).run()


if __name__ == "__main__":
    main()
