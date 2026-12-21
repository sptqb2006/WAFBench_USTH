"""View 1: Studio (2 Request tabs: Payload, Info | 2 Response tabs: Probe, Logs)."""

import concurrent.futures
import json
import os
import random
import sys
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
RUNNER_DIR = os.path.join(REPO_ROOT, "runner")
if RUNNER_DIR not in sys.path:
    sys.path.insert(0, RUNNER_DIR)

import requests
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    Input,
    Label,
    OptionList,
    Select,
    Static,
    TabbedContent,
    TabPane,
    TextArea,
)
from textual.widgets.option_list import Option

import manager
from cli.session import (
    append_session_rows,
    clear_session_logs,
    export_session_csv,
    load_session_logs,
)
from cli.ui.renderables import (
    build_lab_header,
    build_three_tier_inspector,
    render_ascii_donut_chart,
)
from cli.ui.sanitizers import format_rule_list, safe_str
from cli.ui.theme import DEFAULT_BOX
from manager import (
    RequestManager,
    configure_gateway,
    detect_live_waf_mode,
    find_waf_evidence,
    seen_by_app,
    set_waf_mode,
)
from oracle.sqli_oracle import check_sqli_backend_effect
from runner.oracle.base import get_oracle_adapter
from runner.targets.schema import builtin_targets, ensure_local_target_url, load_target_profile

DIRECT_URL = os.getenv("DIRECT_APP_URL", "http://127.0.0.1:8001")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")
CASES_DIR = os.path.join(REPO_ROOT, "corpus", "cases")
STATES = ["DetectionOnly", "Blocking", "Direct-to-App"]
START_HINTS = {
    "juiceshop": "sudo make up-juiceshop",
    "wordpress": "sudo make up-wordpress",
    "custom_local": "Start local server on :8004",
}


def _load_all_cases(cases_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    target_dir = cases_dir or CASES_DIR
    cases = []
    if not os.path.exists(target_dir):
        return []
    for root, _, files in os.walk(target_dir):
        for f in files:
            if f.endswith(".json"):
                path = os.path.join(root, f)
                try:
                    with open(path, "r", encoding="utf-8") as fp:
                        cases.append(json.load(fp))
                except Exception:
                    pass
    return sorted(cases, key=lambda x: x.get("case_id", ""))


def _get_case_by_id(case_id: str, pool: Optional[List[Dict[str, Any]]] = None) -> Optional[Dict[str, Any]]:
    for c in (pool if pool is not None else _load_all_cases()):
        if c.get("case_id", "").lower() == case_id.lower():
            return c
    return None


def _evaluate_oracle(case: Dict[str, Any], client_res: Dict[str, Any], correlation_id: str) -> Dict[str, Any]:
    from oracle.xss_lfi_ssrf_oracle import (
        check_lfi_file_disclosure,
        check_ssrf_mock_access,
        check_xss_reflection,
        xss_probe_for,
    )

    fam = case.get("family", "")
    if fam == "SQL Injection":
        try:
            body_dict = json.loads(case.get("body") or "{}")
            submitted_user = body_dict.get("username", "")
            submitted_password = body_dict.get("password", "")
        except Exception:
            submitted_user = ""
            submitted_password = ""
        return check_sqli_backend_effect(submitted_user, submitted_password)
    if fam == "Reflected XSS":
        return check_xss_reflection(client_res, xss_probe_for(case))
    if fam == "Path Traversal":
        return check_lfi_file_disclosure(client_res)
    if fam == "SSRF":
        return check_ssrf_mock_access(correlation_id)
    return {"backend_effect": None, "observation": f"No oracle for {fam}"}


def _format_docker_error(prefix: str, msg: str) -> str:
    if "permission denied" in (msg or "").lower():
        return "Docker permission denied (run: sudo usermod -aG docker $USER && newgrp docker)"
    return f"{prefix}: {(msg or 'unknown error')[:120]}"


class PostingStudioView(Container):
    """View 1: Request Studio with 2-way mode sync, unified Logs, CSV export."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.active_target_id: str = "lab_express"
        self.all_cases: List[Dict[str, Any]] = _load_all_cases()
        self.selected_case: Dict[str, Any] = self.all_cases[0] if self.all_cases else {}
        self.current_mode: str = "DetectionOnly"
        self.active_state: str = "DetectionOnly"
        self._syncing_controls: bool = False
        self.is_probe_running: bool = False
        self.last_evidence: Dict[str, Any] = self._make_default_evidence(self.selected_case, self.active_state)
        self.case_option_map: Dict[int, str] = {}
        self.last_burst_data: Optional[Dict[str, Any]] = None
        self.run_history: List[Dict[str, Any]] = load_session_logs()

    def _reload_history(self) -> None:
        self.run_history = load_session_logs()
        self._update_export_button_label()

    def _update_export_button_label(self) -> None:
        try:
            self.query_one("#btn-export-csv", Button).label = f"Export CSV ({len(self.run_history)})"
        except Exception:
            pass

    def _set_status_message(self, msg: str) -> None:
        try:
            if hasattr(self.app, "_format_status_bar"):
                self.app.query_one("#status-bar-widget", Static).update(
                    self.app._format_status_bar("view1", msg)
                )
        except Exception:
            pass

    def _make_default_evidence(self, case: Dict[str, Any], state: str) -> Dict[str, Any]:
        return {
            "case_id": case.get("case_id"),
            "state": state,
            "method": case.get("method"),
            "endpoint": case.get("endpoint"),
            "raw_payload": case.get("body") or case.get("endpoint"),
            "client_status": "Not executed",
            "validity": "UNMEASURED",
            "verdict": "N/A",
            "metric_cell": None,
            "inbound_score": None,
            "correlation_id": None,
        }

    def compose(self) -> ComposeResult:
        with Horizontal(id="main-split"):
            with Vertical(id="sidebar"):
                with Horizontal(id="sidebar-header-box"):
                    yield Label("CASES", id="sidebar-title")
                    yield Label(f"{len(self.all_cases)}", id="sidebar-count-badge")

                yield Select.from_values(
                    list(builtin_targets().keys()),
                    value=self.active_target_id,
                    prompt="Target",
                    allow_blank=False,
                    id="target-select",
                )
                yield Input(placeholder="Filter (sqli, xss)", id="sidebar-filter")
                yield OptionList(id="cases-list")

                with Vertical(id="sidebar-actions"):
                    yield Button(f"Mode: {self.current_mode}", id="btn-toggle-mode")
                    yield Button("Reset DB", id="btn-fast-reset")
                    yield Button("Burst 50x", id="btn-run-burst")
                    yield Button("Clear Logs", id="btn-clear-logs")
                    yield Button(f"Export CSV ({len(self.run_history)})", id="btn-export-csv")

            with Vertical(id="workspace"):
                with Horizontal(id="url-bar-container"):
                    method_str = self.selected_case.get("method", "POST")
                    yield Label(Text(f"[{method_str}]"), id="method-badge", classes=f"method-{method_str.lower()}")
                    yield Select.from_values(
                        STATES,
                        value=self.active_state,
                        prompt="State",
                        allow_blank=False,
                        id="state-select",
                    )
                    target_endpoint = self.selected_case.get("endpoint", "/health")
                    yield Input(value=f"{GATEWAY_URL}{target_endpoint}", id="url-input")
                    yield Button("Send", id="send-button")
                    yield Button("Burst", id="burst-button")

                with Container(id="request-pane"):
                    with TabbedContent(id="request-tabs"):
                        with TabPane("Payload", id="tab-req-payload"):
                            yield TextArea(
                                self._format_body(self.selected_case),
                                language="json",
                                read_only=False,
                                id="request-body-text",
                            )
                        with TabPane("Info", id="tab-req-info"):
                            yield Static(self._render_info_view(), id="request-info-view")

                with Horizontal(id="response-status-bar"):
                    yield Label("READY", id="resp-status-badge", classes="status-badge status-200")
                    yield Label("Reset: --", id="resp-latency-badge", classes="metric-pill")
                    yield Label("Action: --", id="resp-action-badge", classes="metric-pill")
                    yield Label("Score: 0/5", id="resp-score-badge", classes="metric-pill")
                    yield Label("Verdict: --", id="resp-verdict-badge", classes="verdict-pill")

                with Container(id="response-pane"):
                    with TabbedContent(id="response-tabs"):
                        with TabPane("Probe", id="tab-resp-probe"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(build_three_tier_inspector(self.last_evidence), id="resp-probe-view")
                        with TabPane("Logs", id="tab-resp-logs"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(self._render_logs_view(), id="resp-logs-view")

    def on_mount(self) -> None:
        self._populate_sidebar()
        self._update_response_badges(self.last_evidence)
        self._update_export_button_label()
        self._init_live_mode_worker()
        try:
            self.query_one("#cases-list", OptionList).focus()
        except Exception:
            pass

    @work(thread=True)
    def _init_live_mode_worker(self) -> None:
        mode, _ = detect_live_waf_mode(GATEWAY_URL)
        self.app.call_from_thread(self._apply_detected_mode, mode)

    def _apply_detected_mode(self, mode: str) -> None:
        self.sync_mode_ui(mode, update_select=True)
        self._sync_url_input()

    def sync_mode_ui(self, mode: str, update_select: bool = True) -> None:
        normalized = "Blocking" if str(mode).lower() in ("blocking", "on", "enabled") else "DetectionOnly"
        self.current_mode = normalized
        try:
            btn = self.query_one("#btn-toggle-mode", Button)
            btn.label = f"Mode: {normalized}"
            btn.disabled = False
        except Exception:
            pass

        if update_select and self.active_state != "Direct-to-App":
            self.active_state = normalized
            try:
                sel = self.query_one("#state-select", Select)
                if sel.value != normalized:
                    with sel.prevent(Select.Changed):
                        sel.value = normalized
            except Exception:
                pass

        try:
            if hasattr(self.app, "policy_meta"):
                self.app.policy_meta["mode"] = normalized
                self.app.query_one("#lab-header-widget", Static).update(
                    build_lab_header(self.app.stack_status, self.app.policy_meta)
                )
        except Exception:
            pass

    def refresh_data(self) -> None:
        self._reload_history()
        self._refresh_response_tabs()

    def _populate_sidebar(self, filter_text: str = "") -> None:
        ol = self.query_one("#cases-list", OptionList)
        ol.clear_options()
        self.case_option_map.clear()

        query = filter_text.strip().lower()
        grouped: Dict[str, List[Dict[str, Any]]] = {}

        for c in self.all_cases:
            fam = c.get("family", "Unknown")
            cid = c.get("case_id", "")
            lbl = c.get("label", "")
            if query and (query not in cid.lower() and query not in fam.lower() and query not in lbl.lower()):
                continue
            grouped.setdefault(fam, []).append(c)

        opt_idx = 0
        for fam, items in grouped.items():
            ol.add_option(Option(Text(f"-- {fam.upper()} ({len(items)}) --", style="bold cyan"), disabled=True))
            opt_idx += 1
            for c in items:
                cid = c.get("case_id", "")
                meth = c.get("method", "GET").upper()
                lbl = str(c.get("label", "malicious"))
                meth_style = "bold yellow" if meth == "POST" else "bold green"
                tag_style = "red" if lbl == "malicious" else ("yellow" if lbl == "edge" else "green")
                line = Text()
                line.append(f"[{meth:4}] ", style=meth_style)
                line.append(f"{cid:12} ", style="bold white")
                line.append(f"[{lbl[:3].upper()}]", style=tag_style)
                ol.add_option(Option(line))
                self.case_option_map[opt_idx] = cid
                opt_idx += 1

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "sidebar-filter":
            self._populate_sidebar(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "sidebar-filter":
            try:
                self.query_one("#cases-list", OptionList).focus()
            except Exception:
                pass

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        cid = self.case_option_map.get(event.option_index)
        if cid:
            case = _get_case_by_id(cid, self.all_cases)
            if case:
                self.selected_case = case
                self._update_request_view(case)

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "state-select" and event.value != Select.BLANK:
            chosen = str(event.value)
            prof = load_target_profile(self.active_target_id)
            if chosen == "Direct-to-App":
                self.active_state = "Direct-to-App"
                self._sync_url_input()
                self.last_evidence["state"] = "Direct-to-App"
                try:
                    self.query_one("#resp-probe-view", Static).update(build_three_tier_inspector(self.last_evidence))
                    self.query_one("#request-info-view", Static).update(self._render_info_view())
                    self.query_one("#resp-action-badge", Label).update("Route: Direct")
                except Exception:
                    pass
                direct_url = prof.direct_url or DIRECT_URL
                notice = f"Route: Direct-to-App ({direct_url})"
                self.notify(notice)
                self._set_status_message(notice)
                return

            self.active_state = chosen
            self._sync_url_input()
            self.last_evidence["state"] = chosen
            try:
                self.query_one("#resp-probe-view", Static).update(build_three_tier_inspector(self.last_evidence))
                self.query_one("#request-info-view", Static).update(self._render_info_view())
            except Exception:
                pass
            if chosen != self.current_mode:
                self._start_mode_switch(chosen)
            else:
                try:
                    self.query_one("#resp-action-badge", Label).update("Action: --")
                except Exception:
                    pass
                notice = f"Route: WAF {chosen} ({prof.gateway_url})"
                self.notify(notice)
                self._set_status_message(notice)
        elif event.select.id == "target-select" and event.value != Select.BLANK:
            new_tid = str(event.value)
            if new_tid != self.active_target_id:
                self.active_target_id = new_tid
                prof = load_target_profile(new_tid)
                self.all_cases = _load_all_cases(str(prof.resolved_corpus_path()))
                try:
                    self.query_one("#sidebar-count-badge", Label).update(f"{len(self.all_cases)}")
                except Exception:
                    pass
                self._populate_sidebar()
                if self.all_cases:
                    self.selected_case = self.all_cases[0]
                    self._update_request_view(self.selected_case)
                self._switch_target_worker(prof)

    def _sync_url_input(self) -> None:
        prof = load_target_profile(self.active_target_id)
        direct = prof.direct_url or DIRECT_URL
        base = direct if self.active_state == "Direct-to-App" else prof.gateway_url
        endpoint = self.selected_case.get("endpoint", "/health")
        try:
            self.query_one("#url-input", Input).value = f"{base}{endpoint}"
        except Exception:
            pass

    def _format_body(self, case: Dict[str, Any]) -> str:
        raw = case.get("body")
        if not raw:
            return "/* No HTTP Body (GET) */"
        try:
            return json.dumps(json.loads(raw), indent=2)
        except Exception:
            return str(raw)

    def _update_request_view(self, case: Dict[str, Any]) -> None:
        meth = case.get("method", "POST").upper()
        try:
            badge = self.query_one("#method-badge", Label)
            badge.update(Text(f"[{meth}]"))
            badge.remove_class("method-post", "method-get")
            badge.add_class(f"method-{meth.lower()}")
        except Exception:
            pass
        self._sync_url_input()
        try:
            self.query_one("#request-body-text", TextArea).text = self._format_body(case)
            self.query_one("#request-info-view", Static).update(self._render_info_view())
        except Exception:
            pass
        self.last_evidence = self._make_default_evidence(case, self.active_state)
        self._update_response_badges(self.last_evidence)
        self._refresh_response_tabs()

    def _render_info_view(self) -> Table:
        prof = load_target_profile(self.active_target_id)
        c = self.selected_case
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Field", style="bold cyan", width=18)
        t.add_column("Value", style="white")
        t.add_row("Target", f"{prof.target_id} ({prof.evidence_mode})")
        route_url = (prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url
        route_label = f"{self.active_state} ({route_url})"
        t.add_row("Route", route_label)
        t.add_row("Case ID", safe_str(c.get("case_id")))
        t.add_row("Family", safe_str(c.get("family")))
        t.add_row("Label", safe_str(c.get("label")))
        t.add_row("Method", safe_str(c.get("method")))
        t.add_row("Endpoint", safe_str(c.get("endpoint")))
        t.add_row("Host Header", safe_str(prof.host_header))
        t.add_row("Content-Type", "application/json" if c.get("method") == "POST" else "text/html")
        return t

    def _update_response_badges(self, ev: Dict[str, Any]) -> None:
        st_code = safe_str(ev.get("client_status", "Not executed"))
        try:
            s_badge = self.query_one("#resp-status-badge", Label)
            s_badge.update(st_code.upper())
            s_badge.remove_class("status-403", "status-200", "status-waiting")
            s_badge.add_class("status-403" if "403" in st_code else "status-200")
            self.query_one("#resp-latency-badge", Label).update(f"Reset: {safe_str(ev.get('reset_latency_s', '--'))}s")
            self.query_one("#resp-action-badge", Label).update(f"Action: {safe_str(ev.get('disruptive_action', '--'))}")
            self.query_one("#resp-score-badge", Label).update(f"Score: {safe_str(ev.get('inbound_score', '0'))}/5")
            self.query_one("#resp-verdict-badge", Label).update(f"Verdict: {safe_str(ev.get('verdict', '--'))}")
        except Exception:
            pass

    def _refresh_response_tabs(self) -> None:
        try:
            self.query_one("#resp-probe-view", Static).update(build_three_tier_inspector(self.last_evidence))
            self.query_one("#resp-logs-view", Static).update(self._render_logs_view())
        except Exception:
            pass

    def _render_logs_view(self) -> Group:
        rows = self.run_history
        total = len(rows)
        if total == 0:
            empty_t = Table(box=DEFAULT_BOX, expand=True)
            empty_t.add_column("Logs", style="dim")
            empty_t.add_row("No requests logged. Click Send or Burst.")
            return Group(Panel(empty_t, title="[bold]SESSION LOGS[/bold]", box=DEFAULT_BOX))

        c_403 = sum(1 for r in rows if str(r.get("status_code")) == "403")
        c_200 = sum(1 for r in rows if str(r.get("status_code")) == "200")
        c_other = total - c_403 - c_200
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

        stats_t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        stats_t.add_column("Metric", style="bold cyan", width=22)
        stats_t.add_column("Value", style="bold white")
        stats_t.add_row("Total Rows", f"{total} (ready for CSV)")
        stats_t.add_row("HTTP 403", f"[bright_cyan]{c_403} ({c_403 / total * 100:.1f}%)[/bright_cyan]")
        stats_t.add_row("HTTP 200", f"[bright_green]{c_200} ({c_200 / total * 100:.1f}%)[/bright_green]")
        stats_t.add_row("Other/Error", f"[bright_magenta]{c_other} ({c_other / total * 100:.1f}%)[/bright_magenta]")
        if self.last_burst_data:
            d = self.last_burst_data
            stats_t.add_row("Burst RPS", f"[bold green]{d.get('rps', 0.0)} req/s[/bold green] ({d.get('total')} reqs)")
            stats_t.add_row("WAF Flagged (>=5)", f"[bold yellow]{d.get('audit_flagged', 0)} / {d.get('audit_matched', 0)}[/bold yellow]")
            stats_t.add_row("Latency", f"{d.get('min_lat')} / {d.get('avg_lat')} / {d.get('max_lat')} ms")

        top_grid = Table.grid(expand=True, padding=(0, 2))
        top_grid.add_column(width=24)
        top_grid.add_column(ratio=1)
        top_grid.add_row(donut, stats_t)

        log_t = Table(box=DEFAULT_BOX, expand=True, title=f"Last {min(total, 25)} of {total} rows")
        log_t.add_column("#", width=5, justify="right")
        log_t.add_column("Time", style="dim", width=8)
        log_t.add_column("Type", width=6)
        log_t.add_column("Target", width=12)
        log_t.add_column("State", width=13)
        log_t.add_column("Case", style="bold cyan", width=16)
        log_t.add_column("HTTP", width=5, justify="right")
        log_t.add_column("ms", width=7, justify="right")
        log_t.add_column("Action", width=8)
        log_t.add_column("Score", width=6, justify="right")

        start_idx = max(1, total - 24)
        for idx, r in enumerate(rows[-25:], start=start_idx):
            ts_raw = str(r.get("timestamp") or "")
            ts_short = ts_raw.split(" ")[-1] if " " in ts_raw else ts_raw
            code_str = str(r.get("status_code", ""))
            code_styled = (
                f"[bright_cyan]{code_str}[/]"
                if code_str == "403"
                else (f"[bright_green]{code_str}[/]" if code_str == "200" else f"[bright_magenta]{code_str or 'ERR'}[/]")
            )
            lat_val = r.get("latency_ms")
            sc_val = r.get("anomaly_score")
            log_t.add_row(
                str(idx),
                safe_str(ts_short),
                safe_str(str(r.get("run_type", "probe")).upper()),
                safe_str(r.get("target", "lab_express")),
                safe_str(r.get("state", "")),
                safe_str(r.get("case_id", "")),
                code_styled,
                safe_str(f"{lat_val}" if lat_val not in ("", None) else "-"),
                safe_str(r.get("waf_action", "") or "-"),
                safe_str(f"{sc_val}/5" if sc_val not in ("", None) else "-"),
            )

        return Group(
            Panel(top_grid, title="[bold]SUMMARY[/bold]", box=DEFAULT_BOX),
            Panel(log_t, title="[bold]REQUEST LOGS[/bold]", box=DEFAULT_BOX),
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "send-button":
            self.action_send_probe()
        elif bid in ("burst-button", "btn-run-burst"):
            self.action_run_burst()
        elif bid == "btn-clear-logs":
            self.action_clear_logs()
        elif bid == "btn-export-csv":
            self.export_csv_results()
        elif bid == "btn-toggle-mode":
            self.action_toggle_mode()
        elif bid == "btn-fast-reset":
            self.action_fast_reset()

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        try:
            event.pane.query_one(VerticalScroll).focus()
        except Exception:
            pass

    def action_clear_logs(self) -> None:
        clear_session_logs()
        self.run_history = []
        self.last_burst_data = None
        self._update_export_button_label()
        self._refresh_response_tabs()
        self.notify("Logs cleared")
        self._set_status_message("Logs cleared")

    def export_csv_results(self) -> str:
        path, count = export_session_csv(fallback_target=self.active_target_id)
        if not path:
            msg = "No rows to export"
            self.notify(msg, severity="warning")
            self._set_status_message(msg)
            return ""
        rel = os.path.relpath(path, REPO_ROOT)
        msg = f"Saved {count} rows -> {rel}"
        self.notify(msg, timeout=6)
        self._set_status_message(msg)
        return path

    def action_send_probe(self) -> None:
        if self.is_probe_running:
            return
        self.is_probe_running = True
        btn = self.query_one("#send-button", Button)
        btn.label = "Sending"
        btn.disabled = True
        s_badge = self.query_one("#resp-status-badge", Label)
        s_badge.update("SENDING")
        s_badge.remove_class("status-200", "status-403")
        s_badge.add_class("status-waiting")

        prof = load_target_profile(self.active_target_id)
        fallback_base = (prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url
        live_url = f"{fallback_base}{self.selected_case.get('endpoint', '/health')}"
        try:
            typed_url = self.query_one("#url-input", Input).value.strip()
            if typed_url:
                live_url = typed_url
        except Exception:
            pass

        live_case = dict(self.selected_case)
        try:
            body_text = self.query_one("#request-body-text", TextArea).text
            if body_text and not body_text.strip().startswith("/* No HTTP Body"):
                live_case["body"] = body_text
            elif live_case.get("method", "GET").upper() == "GET":
                live_case["body"] = ""
        except Exception:
            pass

        self._dispatch_probe_worker(live_url, live_case, self.active_state, self.active_target_id)

    @work(thread=True)
    def _dispatch_probe_worker(self, full_or_base_url: str, case: Dict[str, Any], state: str, target_id: str) -> None:
        cid = case.get("case_id", "PROBE")
        correlation_id = str(uuid.uuid4())
        is_waf = state != "Direct-to-App"
        prof = load_target_profile(target_id)
        adapter = get_oracle_adapter(prof)

        try:
            ensure_local_target_url(full_or_base_url)
            parsed = urlsplit(full_or_base_url.strip())
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            endpoint = parsed.path or case.get("endpoint", "/")
            if parsed.query:
                endpoint = f"{endpoint}?{parsed.query}"
            case = dict(case, endpoint=endpoint)
        except ValueError as scope_err:
            ev = self._make_default_evidence(case, state)
            ev.update(validity="E_SCOPE", verdict="INVALID", oracle_observation=str(scope_err))
            self.app.call_from_thread(self._finish_probe_dispatch, ev, None)
            return

        reset_lat = 0.0
        if prof.evidence_mode == "M3_WHITEBOX":
            t0 = time.monotonic()
            direct_for_reset = prof.direct_url or DIRECT_URL
            try:
                if prof.target_id == "lab_express":
                    r = requests.post(f"{direct_for_reset}/health/reset", headers=manager.reset_headers(), timeout=5.0, allow_redirects=False)
                    reset_lat = round(time.monotonic() - t0, 3)
                    if r.status_code != 200 or r.json().get("success") is not True or reset_lat > 5:
                        raise ValueError("Fixture reset failed")
                else:
                    ok_rst, rst_reason = adapter.reset_and_verify(direct_for_reset)
                    reset_lat = round(time.monotonic() - t0, 3)
                    if not ok_rst:
                        hint = START_HINTS.get(prof.target_id, "")
                        raise ValueError(f"{rst_reason} ({hint})" if hint else rst_reason)
            except Exception as rst_err:
                ev = self._make_default_evidence(case, state)
                ev.update(validity="E_FIXTURE", verdict="INVALID", oracle_observation=str(rst_err))
                self.app.call_from_thread(self._finish_probe_dispatch, ev, None)
                return

        req_mgr = RequestManager()
        try:
            client_res = req_mgr.send_request(base_url, case, correlation_id, host_header=prof.host_header)
        except Exception as req_err:
            client_res = {"success": False, "status_code": None, "latency_ms": None, "error": str(req_err)}

        waf_data: Dict[str, Any] = {"found": False, "matched_rule_ids": [], "anomaly_score": None, "waf_http_code": None}
        if is_waf:
            waf_data = find_waf_evidence(correlation_id, timeout=2.5)

        try:
            oracle_res = _evaluate_oracle(case, client_res, correlation_id) if prof.target_id == "lab_express" else adapter.evaluate(case, client_res, correlation_id)
        except Exception:
            oracle_res = {"backend_effect": None, "observation": "Oracle failed"}

        backend_effect = oracle_res.get("backend_effect")
        status_code = client_res.get("status_code")
        latency_ms = client_res.get("latency_ms")
        lat_round = round(float(latency_ms), 2) if latency_ms is not None else None
        matched_rules = waf_data.get("matched_rule_ids") or []
        validity_code = "I_UNPAIRED" if client_res.get("success") else "E_HEALTH"

        new_ev = {
            "case_id": cid,
            "run_id": f"ID-{correlation_id[:8]}",
            "correlation_id": correlation_id,
            "state": state,
            "method": case.get("method", "POST"),
            "endpoint": case.get("endpoint", "/"),
            "request_sha256": client_res.get("request_sha256", "N/A"),
            "client_status": f"{status_code} ({lat_round} ms)" if lat_round is not None else str(status_code),
            "raw_payload": case.get("body") or case.get("endpoint", ""),
            "waf_txn_id": waf_data.get("waf_txn_id"),
            "label": case.get("label", "unknown"),
            "config_revision": waf_data.get("waf_engine_mode") or "Unverified",
            "matched_rule_ids": format_rule_list(matched_rules),
            "inbound_score": waf_data.get("anomaly_score"),
            "disruptive_action": waf_data.get("disruptive_action"),
            "interrupt_phase": waf_data.get("interrupt_phase"),
            "audit_ref": waf_data.get("raw_log_ref"),
            "app_received": "Observed" if seen_by_app(correlation_id, timeout=1.0, client_res=client_res) else "Unknown",
            "oracle_target": case.get("family", "Unknown"),
            "oracle_observation": oracle_res.get("observation"),
            "backend_effect": backend_effect,
            "reset_latency_s": str(reset_lat),
            "validity": validity_code,
            "verdict": "INCONCLUSIVE" if validity_code.startswith("I_") else "INVALID",
            "metric_cell": None,
        }
        log_row = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "run_type": "probe",
            "target": target_id,
            "state": state,
            "case_id": cid,
            "family": case.get("family", "Unknown"),
            "label": case.get("label", "unknown"),
            "method": case.get("method", "POST"),
            "endpoint": case.get("endpoint", "/"),
            "status_code": status_code if status_code is not None else "",
            "latency_ms": lat_round if lat_round is not None else "",
            "waf_action": waf_data.get("disruptive_action") or ("direct" if not is_waf else ""),
            "anomaly_score": waf_data.get("anomaly_score") if waf_data.get("anomaly_score") is not None else "",
            "matched_rules": ";".join(str(r) for r in matched_rules),
            "backend_effect": "" if backend_effect is None else str(backend_effect),
            "correlation_id": correlation_id,
        }
        self.app.call_from_thread(self._finish_probe_dispatch, new_ev, log_row)

    def _finish_probe_dispatch(self, ev: Dict[str, Any], log_row: Optional[Dict[str, Any]]) -> None:
        self.is_probe_running = False
        btn = self.query_one("#send-button", Button)
        btn.label = "Send"
        btn.disabled = False

        self.last_evidence = ev
        if log_row:
            append_session_rows([log_row])
            self._reload_history()
        self._update_response_badges(ev)
        self._refresh_response_tabs()
        try:
            self.query_one("#response-tabs", TabbedContent).active = "tab-resp-probe"
        except Exception:
            pass

    def action_toggle_mode(self) -> None:
        self._start_mode_switch("Blocking" if self.current_mode == "DetectionOnly" else "DetectionOnly")

    def _start_mode_switch(self, target_mode: str) -> None:
        try:
            btn = self.query_one("#btn-toggle-mode", Button)
            btn.label = "Switching"
            btn.disabled = True
        except Exception:
            pass
        self._set_status_message(f"Switching mode to {target_mode}")
        self._toggle_mode_worker(target_mode)

    @work(thread=True)
    def _toggle_mode_worker(self, target_mode: str) -> None:
        ok, msg = set_waf_mode("On" if target_mode == "Blocking" else "DetectionOnly")
        self.app.call_from_thread(self._finish_mode_toggle, target_mode, ok, msg)

    def _finish_mode_toggle(self, new_mode: str, ok: bool, msg: str) -> None:
        if ok:
            self.sync_mode_ui(new_mode, update_select=True)
            self._sync_url_input()
            notice = f"Mode: {new_mode}"
            self.notify(notice)
            self._set_status_message(notice)
        else:
            self.sync_mode_ui(self.current_mode, update_select=True)
            self._sync_url_input()
            err = _format_docker_error("Mode switch failed", msg)
            self.notify(err, severity="error", timeout=8)
            self._set_status_message(err)

    @work(thread=True)
    def _switch_target_worker(self, prof) -> None:
        alive = False
        if prof.direct_url:
            try:
                r = requests.get(f"{prof.direct_url}{prof.health_path}", timeout=1.0, allow_redirects=False)
                alive = r.status_code < 500
            except Exception:
                alive = False
        if not alive:
            hint = START_HINTS.get(prof.target_id, "sudo docker compose up -d")
            self.app.call_from_thread(
                self._notify_target_offline,
                prof.target_id,
                f"{prof.target_id} offline ({hint})",
            )
            return
        ok, msg = configure_gateway(
            backend_host=prof.backend_host,
            backend_port=prof.backend_port,
            profile=prof.c0_profile,
        )
        self.app.call_from_thread(self._finish_target_switch, prof, ok, msg)

    def _notify_target_offline(self, target_id: str, msg: str) -> None:
        self.notify(msg, severity="warning", timeout=8)
        self._set_status_message(msg)

    def _finish_target_switch(self, prof, ok: bool, msg: str) -> None:
        if ok:
            notice = f"Upstream: {prof.backend_host}:{prof.backend_port}"
            self.notify(notice)
            self._set_status_message(notice)
        else:
            err = _format_docker_error("Upstream switch failed", msg)
            self.notify(err, severity="warning", timeout=8)
            self._set_status_message(err)

    def action_fast_reset(self) -> None:
        self._fast_reset_worker(self.active_target_id)

    @work(thread=True)
    def _fast_reset_worker(self, target_id: str) -> None:
        prof = load_target_profile(target_id)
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
        self.app.call_from_thread(self._finish_fast_reset, ok, round(time.monotonic() - t0, 3), reason)

    def _finish_fast_reset(self, ok: bool, lat: float, reason: str) -> None:
        try:
            self.query_one("#resp-latency-badge", Label).update(f"Reset: {lat:.3f}s")
        except Exception:
            pass
        if ok:
            self.notify(f"Reset OK ({lat:.3f}s)")
        else:
            self.notify(f"Reset failed: {reason[:100]}", severity="warning")

    def _update_burst_badges(self, d: Dict[str, Any]) -> None:
        try:
            s_badge = self.query_one("#resp-status-badge", Label)
            s_badge.update(f"BURST {d.get('total')}")
            s_badge.remove_class("status-403", "status-waiting")
            s_badge.add_class("status-200")
            self.query_one("#resp-latency-badge", Label).update(f"Avg: {d.get('avg_lat', 0.0)}ms")
            self.query_one("#resp-action-badge", Label).update(f"403: {d.get('c_403', 0)}")
            self.query_one("#resp-score-badge", Label).update(f"RPS: {d.get('rps', 0.0)}")
            self.query_one("#resp-verdict-badge", Label).update(f"Flagged: {d.get('audit_flagged', 0)}/{d.get('audit_matched', 0)}")
        except Exception:
            pass

    def action_run_burst(self) -> None:
        if self.is_probe_running:
            return
        self.is_probe_running = True
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Running"
            btn.disabled = True
            self.query_one("#btn-run-burst", Button).disabled = True
            self.query_one("#send-button", Button).disabled = True
        except Exception:
            pass

        s_badge = self.query_one("#resp-status-badge", Label)
        s_badge.update("BURSTING")
        s_badge.remove_class("status-200", "status-403")
        s_badge.add_class("status-waiting")
        self.query_one("#resp-verdict-badge", Label).update("50 parallel requests")

        prof = load_target_profile(self.active_target_id)
        target_base = (prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url
        self._dispatch_burst_worker(target_base, self.active_state, self.active_target_id, prof.host_header)

    @work(thread=True)
    def _dispatch_burst_worker(self, base_url: str, state: str, target_id: str, host_header: str) -> None:
        prof = load_target_profile(target_id)
        if prof.direct_url:
            try:
                r = requests.get(f"{prof.direct_url}{prof.health_path}", timeout=0.8, allow_redirects=False)
                alive = r.status_code < 500
            except Exception:
                alive = False
            if not alive:
                hint = START_HINTS.get(target_id, "sudo docker compose up -d")
                self.app.call_from_thread(
                    self._abort_burst_offline,
                    f"{target_id} offline ({hint})",
                )
                return

        malicious_cases = [c for c in self.all_cases if c.get("label") == "malicious"] or list(self.all_cases)
        concurrency = 10
        total_requests = 50
        req_mgr = RequestManager()
        results: List[Dict[str, Any]] = []
        t0 = time.monotonic()

        def _task(_idx: int) -> Dict[str, Any]:
            case = random.choice(malicious_cases)
            corr_id = str(uuid.uuid4())
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                res = req_mgr.send_request(base_url, case, corr_id, host_header=host_header)
                code = res.get("status_code")
                lat = res.get("latency_ms")
                return {
                    "timestamp": ts,
                    "run_type": "burst",
                    "target": target_id,
                    "state": state,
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
                    "target": target_id,
                    "state": state,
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
            for f in concurrent.futures.as_completed([executor.submit(_task, i) for i in range(total_requests)]):
                results.append(f.result())

        t_total = time.monotonic() - t0
        audit_matched = 0
        audit_flagged = 0
        if state != "Direct-to-App":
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
                clean_rules = [str(rid) for rid in (parsed.get("matched_rule_ids") or []) if is_valid_detection_rule(rid)]
                r["matched_rules"] = ";".join(clean_rules)

        latencies = [float(r["latency_ms"]) for r in results if r.get("latency_ms") not in ("", None)]
        burst_data = {
            "total": total_requests,
            "concurrency": concurrency,
            "duration": round(t_total, 3),
            "rps": round(total_requests / t_total, 1) if t_total > 0 else 0.0,
            "c_403": sum(1 for r in results if r.get("status_code") == 403),
            "c_200": sum(1 for r in results if r.get("status_code") == 200),
            "audit_matched": audit_matched,
            "audit_flagged": audit_flagged,
            "avg_lat": round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
            "min_lat": round(min(latencies), 1) if latencies else 0.0,
            "max_lat": round(max(latencies), 1) if latencies else 0.0,
            "state": state,
            "target": target_id,
        }
        self.app.call_from_thread(self._finish_burst_dispatch, burst_data, results)

    def _abort_burst_offline(self, msg: str) -> None:
        self.is_probe_running = False
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Burst"
            btn.disabled = False
            self.query_one("#btn-run-burst", Button).disabled = False
            self.query_one("#send-button", Button).disabled = False
            s_badge = self.query_one("#resp-status-badge", Label)
            s_badge.update("OFFLINE")
            s_badge.remove_class("status-200", "status-waiting")
            s_badge.add_class("status-403")
            self.query_one("#resp-verdict-badge", Label).update(msg[:48])
        except Exception:
            pass
        self.notify(msg, severity="warning", timeout=8)
        self._set_status_message(msg)

    def _finish_burst_dispatch(self, data: Dict[str, Any], rows: List[Dict[str, Any]]) -> None:
        self.is_probe_running = False
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Burst"
            btn.disabled = False
            self.query_one("#btn-run-burst", Button).disabled = False
            self.query_one("#send-button", Button).disabled = False
        except Exception:
            pass

        self.last_burst_data = data
        append_session_rows(rows)
        self._reload_history()
        self._update_burst_badges(data)
        self._refresh_response_tabs()
        try:
            self.query_one("#response-tabs", TabbedContent).active = "tab-resp-logs"
        except Exception:
            pass
        self._set_status_message(f"Burst done: {data['total']} reqs, flagged {data['audit_flagged']}/{data['audit_matched']}")


StudioView = PostingStudioView
