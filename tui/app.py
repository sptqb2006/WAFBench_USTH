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

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import ContentSwitcher, Footer, Input, Label, Static, TextArea

import manager
from cli.readiness import PS_FORMAT, SERVICES, compose_health
from cli.ui.renderables import build_lab_header
from cli.ui.sanitizers import safe_str
from cli.ui.theme import WAFBENCH_THEME
from tui.views.local_qa import LocalQAAblationView
from tui.views.matrix import OverviewMatrixView
from tui.views.studio import PostingStudioView

def _resolve_app_version() -> str:
    try:
        import re
        pyproject = os.path.join(REPO_ROOT, "pyproject.toml")
        if os.path.isfile(pyproject):
            with open(pyproject, "r", encoding="utf-8") as fp:
                m = re.search(r'^version\s*=\s*"([^"]+)"', fp.read(), re.MULTILINE)
                if m:
                    return f"v{m.group(1)}"
    except Exception:
        pass
    try:
        from importlib import metadata
        return f"v{metadata.version('wafbench')}"
    except Exception:
        pass
    return "v1.2.0"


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
        Binding("l", "open_logs_tab", "Logs"),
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
        self.stack_status: Dict[str, bool] = dict.fromkeys(SERVICES.values(), False)
        remote_host = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
        transport_label = (
            "Local Docker"
            if shutil.which("docker")
            else (f"Remote SSH ({remote_host})" if remote_host else "Local Direct")
        )
        self.policy_meta: Dict[str, str] = {
            "mode": "DetectionOnly",
            "mode_status": "checking",
            "revision": "C1" if "c1" in os.getenv("WAF_PROFILE", "c1_tuned").lower() else "C0",
            "paranoia_level": os.getenv("CRS_PARANOIA_LEVEL", "1"),
            "inbound_threshold": os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"),
            "transport": transport_label,
        }
        self._readiness_seq: int = 0
        self._current_view_id: str = initial_view

    def on_mount(self) -> None:
        self.console.push_theme(WAFBENCH_THEME)
        self.refresh_telemetry_status()
        # Activate initial view if starting directly on Matrix or QA (G5.3 lazy-load).
        if self.initial_view != "view1":
            try:
                active = self.query_one(f"#{self.initial_view}")
                if hasattr(active, "on_view_activated"):
                    active.on_view_activated()
            except Exception:
                pass

    def on_unmount(self) -> None:
        try:
            self.workers.cancel_all()
        except Exception:
            pass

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
                yield Label(_resolve_app_version(), id="footer-version-label")
                yield Label("USTH Cybersecurity", id="footer-copyright-label")

    def _is_typing(self) -> bool:
        return isinstance(self.focused, (Input, TextArea))

    def _format_status_bar(self, active_view_id: str, extra_msg: str = "") -> str:
        view_title = VIEW_NAMES.get(active_view_id, active_view_id)
        mode = self.policy_meta.get("mode", "DetectionOnly")
        m_status = self.policy_meta.get("mode_status", "checking")
        status_tag = {
            "verified": "[green]verified[/green]",
            "checking": "[yellow]checking...[/yellow]",
            "unverified": "[red]unverified[/red]",
        }.get(m_status, f"[dim]{safe_str(m_status)}[/dim]")
        msg_suffix = f"  |  [yellow]{safe_str(extra_msg)}[/yellow]" if extra_msg else ""
        return (
            f"[bold cyan]View:[/] [bold white]{view_title}[/]  |  "
            f"[bold cyan]Mode:[/] [bold yellow]{mode}[/] ({status_tag})  |  "
            f"[dim]Esc exits text input[/dim]{msg_suffix}"
        )

    def action_unfocus_input(self) -> None:
        self.set_focus(None)

    def action_switch_view(self, view_id: str) -> None:
        if self._is_typing():
            return
        try:
            switcher = self.query_one("#view-switcher", ContentSwitcher)
            prev_id = switcher.current or self._current_view_id
            if prev_id and prev_id != view_id:
                try:
                    prev_widget = self.query_one(f"#{prev_id}")
                    if hasattr(prev_widget, "on_view_deactivated"):
                        prev_widget.on_view_deactivated()
                except Exception:
                    pass
            switcher.current = view_id
            self._current_view_id = view_id
            self.set_focus(None)
            try:
                next_widget = self.query_one(f"#{view_id}")
                if hasattr(next_widget, "on_view_activated"):
                    next_widget.on_view_activated()
            except Exception:
                pass
            self.query_one("#status-bar-widget", Static).update(self._format_status_bar(view_id))
        except Exception:
            pass

    def action_clean_quit(self) -> None:
        if self._is_typing():
            return
        try:
            self.workers.cancel_all()
        except Exception:
            pass
        self.exit()

    def action_trigger_burst(self) -> None:
        if self._is_typing():
            return
        try:
            self.query_one(PostingStudioView).action_run_burst()
        except Exception:
            pass

    def action_open_logs_tab(self) -> None:
        if self._is_typing():
            return
        try:
            switcher = self.query_one("#view-switcher", ContentSwitcher)
            if switcher.current != "view1":
                self.action_switch_view("view1")
            studio = self.query_one(PostingStudioView)
            from textual.widgets import TabbedContent
            studio.query_one("#response-tabs", TabbedContent).active = "tab-resp-logs"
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

    def refresh_telemetry_status(self, target_id: str | None = None) -> int:
        """Starts a cancellable background readiness & mode check (non-blocking for Studio)."""
        self._readiness_seq += 1
        seq = self._readiness_seq
        active_target = target_id or "lab_express"
        gateway_url = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}")
        revision = self.policy_meta.get("revision", "C0")

        try:
            studio = self.query_one(PostingStudioView)
            active_target = target_id or studio.active_target_id
            studio.begin_mode_verification(seq, active_target)
        except Exception:
            pass

        self.policy_meta["mode_status"] = "checking"
        try:
            self.query_one("#status-bar-widget", Static).update(
                self._format_status_bar(self._current_view_id)
            )
        except Exception:
            pass

        self._telemetry_readiness_worker(seq, active_target, gateway_url, revision)
        return seq

    @work(thread=True, group="telemetry-readiness", exclusive=True)
    def _telemetry_readiness_worker(
        self,
        seq: int,
        target_id: str,
        gateway_url: str,
        revision: str,
    ) -> None:
        """Checks container health and live WAF mode off the UI thread with bounded timeouts."""
        new_status: Dict[str, bool] = dict.fromkeys(SERVICES.values(), False)
        docker_ok = False
        try:
            p = manager._run_docker_cmd(["docker", "ps", "--format", PS_FORMAT], timeout=2.0)
            if p.returncode == 0:
                statuses = compose_health(p.stdout.decode(), os.getenv("COMPOSE_PROJECT_NAME", ""))
                new_status.update(statuses)
                docker_ok = True
        except Exception:
            docker_ok = False

        if not docker_ok:
            import requests
            from telemetry import db as telemetry_db

            try:
                gw = requests.get(
                    f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}/health",
                    timeout=0.6,
                    allow_redirects=False,
                )
                new_status["wb-gateway"] = gw.status_code == 200
            except Exception:
                pass
            try:
                ap = requests.get(
                    f"http://127.0.0.1:{os.getenv('DIRECT_APP_PORT', '8001')}/health",
                    timeout=0.6,
                    allow_redirects=False,
                )
                if ap.status_code == 200:
                    new_status["wb-app"] = True
                    new_status["wb-app-db"] = ap.json().get("db") == "CONNECTED"
            except Exception:
                pass
            try:
                rows = telemetry_db._execute("SELECT count(*) AS cnt FROM waf_audit_events;", fetch=True)
                if rows is not None:
                    new_status["wb-event-db"] = True
            except Exception:
                pass
            try:
                ui = requests.get(
                    f"http://127.0.0.1:{os.getenv('DASHBOARD_PORT', '8501')}/_stcore/health",
                    timeout=0.6,
                    allow_redirects=False,
                )
                new_status["wb-dashboard"] = ui.status_code == 200
            except Exception:
                pass

        detected_mode: str | None = None
        verified = False
        reason = ""
        try:
            live_mode, detail = manager.detect_live_waf_mode(gateway_url)
            low = str(live_mode or "").strip().lower()
            if low in ("blocking", "on", "enabled"):
                detected_mode = "Blocking"
                verified = True
            elif low in ("detectiononly", "detection", "detection_only"):
                detected_mode = "DetectionOnly"
                verified = True
            else:
                reason = str(detail or f"unrecognized mode: {live_mode}")
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"

        live_profile: str | None = None
        if docker_ok:
            try:
                live_profile = manager.detect_live_waf_profile(timeout=1.5)
                if live_profile:
                    revision = "C1" if "c1" in live_profile.lower() else "C0"
            except Exception:
                pass

        try:
            self.call_from_thread(
                self._apply_readiness_result,
                seq,
                target_id,
                revision,
                new_status,
                detected_mode,
                verified,
                reason,
                live_profile,
            )
        except Exception:
            pass

    def _apply_readiness_result(
        self,
        seq: int,
        target_id: str,
        revision: str,
        new_status: Dict[str, bool],
        detected_mode: str | None,
        verified: bool,
        reason: str,
        live_profile: str | None = None,
    ) -> None:
        """Applies readiness result only if sequence and target are still current (drops stale A->B)."""
        if seq != self._readiness_seq:
            return

        self.stack_status.update(new_status)
        self.policy_meta["revision"] = revision
        if live_profile:
            self.policy_meta["profile"] = live_profile
        self.policy_meta["mode_status"] = "verified" if verified else "unverified"
        if verified and detected_mode:
            self.policy_meta["mode"] = detected_mode

        try:
            studio = self.query_one(PostingStudioView)
            if studio.active_target_id != target_id:
                return
            studio.apply_mode_verification(
                seq=seq,
                target_id=target_id,
                revision=revision,
                mode=detected_mode,
                verified=verified,
                reason=reason,
            )
            if verified and detected_mode and not studio.is_switching_mode:
                effective_state = (
                    "Direct-to-App" if studio.active_state == "Direct-to-App" else detected_mode
                )
                self.policy_meta["mode"] = effective_state
        except Exception:
            pass

        try:
            self.query_one("#lab-header-widget", Static).update(
                build_lab_header(self.stack_status, self.policy_meta)
            )
            self.query_one("#status-bar-widget", Static).update(
                self._format_status_bar(self._current_view_id)
            )
            qa_view = self.query_one(LocalQAAblationView)
            qa_view.query_one("#qa-target-card", Static).update(qa_view._render_target_card())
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
