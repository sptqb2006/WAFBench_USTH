"""
WAFBench Posting-Inspired Interactive API Studio & 3-Tier Evidence Workbench.

View 1 provides:
- Left Sidebar: Target selector, filterable request corpus, and live controls
- Upper Pane: Method badge, synchronized State/Mode selector, URL bar, Send/Burst actions
- Lower Pane: Two connected tabs:
  1. Probe Result (unified 3-Tier Evidence Inspector for the latest single probe)
  2. Logs (live donut summary + Burst Wave stats + unified session log ready for CSV export)
"""

import concurrent.futures
import csv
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
from tui.db_client import fetch_events_and_config
from tui.renderables import (
    build_lab_header,
    build_three_tier_inspector,
    render_ascii_donut_chart,
)
from tui.sanitizers import format_rule_list, safe_str
from tui.theme import DEFAULT_BOX

DIRECT_URL = os.getenv("DIRECT_APP_URL", "http://127.0.0.1:8001")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")
CASES_DIR = os.path.join(REPO_ROOT, "corpus", "cases")
STATES = ["DetectionOnly", "Blocking", "Direct-to-App"]
MAX_HISTORY_ROWS = 5000
CSV_COLUMNS = [
    "timestamp",
    "run_type",
    "target",
    "state",
    "case_id",
    "family",
    "label",
    "method",
    "endpoint",
    "status_code",
    "latency_ms",
    "waf_action",
    "anomaly_score",
    "matched_rules",
    "backend_effect",
    "correlation_id",
]


def _load_all_cases(cases_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    """Loads all corpus cases from the specified target directory."""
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
    """Dispatches ground truth evaluation directly to family-specific oracle."""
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
        probe = xss_probe_for(case)
        return check_xss_reflection(client_res, probe)
    if fam == "Path Traversal":
        return check_lfi_file_disclosure(client_res)
    if fam == "SSRF":
        return check_ssrf_mock_access(correlation_id)
    return {"backend_effect": None, "observation": f"No oracle implemented for {fam}"}


def _format_docker_error(prefix: str, msg: str) -> str:
    low = (msg or "").lower()
    if "permission denied" in low:
        return (
            "Docker permission denied. Run: "
            "sudo usermod -aG docker $USER && newgrp docker (or sudo -E ./wafbench)"
        )
    return f"{prefix}: {(msg or 'unknown error')[:140]}"


class PostingStudioView(Container):
    """View 1: Synchronized Request Studio with unified Probe Result and Logs tabs."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.active_target_id: str = "lab_express"
        self.all_cases: List[Dict[str, Any]] = _load_all_cases()
        self.filtered_cases: List[Dict[str, Any]] = list(self.all_cases)
        self.selected_case: Dict[str, Any] = self.all_cases[0] if self.all_cases else {}
        self.current_mode: str = "DetectionOnly"
        self.active_state: str = "DetectionOnly"
        self._syncing_controls: bool = False
        self.is_probe_running: bool = False
        self.last_evidence: Dict[str, Any] = self._make_default_evidence(self.selected_case, self.active_state)
        self.case_option_map: Dict[int, str] = {}
        self.last_burst_data: Optional[Dict[str, Any]] = None
        self.history_file: str = os.path.join(REPO_ROOT, "runner", "results", "tui_observations_v2.json")
        self.run_history: List[Dict[str, Any]] = self._load_run_history()

    # --------------------------------------------------------------------------
    # History Persistence
    # --------------------------------------------------------------------------
    def _load_run_history(self) -> List[Dict[str, Any]]:
        try:
            if os.path.exists(self.history_file):
                with open(self.history_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    return data[-MAX_HISTORY_ROWS:]
        except Exception:
            pass
        return []

    def _save_run_history(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.history_file), exist_ok=True)
            with open(self.history_file, "w", encoding="utf-8") as f:
                json.dump(self.run_history[-MAX_HISTORY_ROWS:], f, indent=2)
        except Exception:
            pass

    def _update_export_button_label(self) -> None:
        try:
            btn = self.query_one("#btn-export-csv", Button)
            btn.label = f"Export CSV ({len(self.run_history)})"
        except Exception:
            pass

    def _set_status_message(self, msg: str) -> None:
        try:
            if hasattr(self.app, "_format_status_bar"):
                bar = self.app.query_one("#status-bar-widget", Static)
                bar.update(self.app._format_status_bar("view1", msg))
        except Exception:
            pass

    def _record_probe_row(self, ev: Dict[str, Any], case: Dict[str, Any], latency_ms: Optional[float], status_code: Optional[int], target_id: str) -> None:
        rules_raw = ev.get("matched_rule_ids")
        if isinstance(rules_raw, list):
            rules_str = ";".join(str(r) for r in rules_raw)
        elif rules_raw in (None, "None", "N/A"):
            rules_str = ""
        else:
            rules_str = str(rules_raw).replace(", ", ";")

        row = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "run_type": "probe",
            "target": target_id,
            "state": ev.get("state", self.active_state),
            "case_id": ev.get("case_id", "N/A"),
            "family": ev.get("oracle_target", case.get("family", "Unknown")),
            "label": ev.get("label", case.get("label", "unknown")),
            "method": ev.get("method", case.get("method", "GET")),
            "endpoint": ev.get("endpoint", case.get("endpoint", "/")),
            "status_code": status_code if status_code is not None else "",
            "latency_ms": round(float(latency_ms), 2) if latency_ms is not None else "",
            "waf_action": ev.get("disruptive_action") or "",
            "anomaly_score": ev.get("inbound_score") if ev.get("inbound_score") is not None else "",
            "matched_rules": rules_str,
            "backend_effect": "" if ev.get("backend_effect") is None else str(ev.get("backend_effect")),
            "correlation_id": ev.get("correlation_id") or "",
        }
        self.run_history.append(row)
        self.run_history = self.run_history[-MAX_HISTORY_ROWS:]
        self._save_run_history()
        self._update_export_button_label()

    def _record_burst_rows(self, rows: List[Dict[str, Any]]) -> None:
        self.run_history.extend(rows)
        self.run_history = self.run_history[-MAX_HISTORY_ROWS:]
        self._save_run_history()
        self._update_export_button_label()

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

    # --------------------------------------------------------------------------
    # UI Composition
    # --------------------------------------------------------------------------
    def compose(self) -> ComposeResult:
        with Horizontal(id="main-split"):
            # Left Sidebar
            with Vertical(id="sidebar"):
                with Horizontal(id="sidebar-header-box"):
                    yield Label("COLLECTIONS", id="sidebar-title")
                    yield Label(f"{len(self.all_cases)} cases", id="sidebar-count-badge")

                yield Select.from_values(
                    list(builtin_targets().keys()),
                    value=self.active_target_id,
                    prompt="Target...",
                    allow_blank=False,
                    id="target-select",
                )
                yield Input(placeholder="Filter requests (e.g. sqli, xss)...", id="sidebar-filter")
                yield OptionList(id="cases-list")

                with Vertical(id="sidebar-actions"):
                    yield Button(f"Mode: {self.current_mode}", id="btn-toggle-mode")
                    yield Button("Fast DB Reset", id="btn-fast-reset")
                    yield Button("Burst Wave (50x)", id="btn-run-burst")
                    yield Button("Clear Logs", id="btn-clear-logs")
                    yield Button(f"Export CSV ({len(self.run_history)})", id="btn-export-csv")

            # Right Workspace
            with Vertical(id="workspace"):
                with Horizontal(id="url-bar-container"):
                    method_str = self.selected_case.get("method", "POST")
                    yield Label(Text(f"[{method_str}]"), id="method-badge", classes=f"method-{method_str.lower()}")
                    yield Select.from_values(
                        STATES,
                        value=self.active_state,
                        prompt="State...",
                        allow_blank=False,
                        id="state-select",
                    )
                    target_endpoint = self.selected_case.get("endpoint", "/health")
                    init_url = f"{GATEWAY_URL}{target_endpoint}"
                    yield Input(value=init_url, id="url-input")
                    yield Button("Send Probe >", id="send-button")
                    yield Button("Burst Wave >", id="burst-button")

                with Container(id="request-pane"):
                    with TabbedContent(id="request-tabs"):
                        with TabPane("Body / Payload", id="tab-req-body"):
                            yield TextArea(
                                self._format_body(self.selected_case),
                                language="json",
                                read_only=False,
                                id="request-body-text",
                            )
                        with TabPane("Headers", id="tab-req-headers"):
                            yield Static(self._render_headers_view(), id="request-headers-view")
                        with TabPane("Parameters", id="tab-req-params"):
                            yield Static(self._render_params_view(), id="request-params-view")
                        with TabPane("Attack Profile", id="tab-req-profile"):
                            yield Static(self._render_profile_view(), id="request-profile-view")

                with Horizontal(id="response-status-bar"):
                    yield Label("READY", id="resp-status-badge", classes="status-badge status-200")
                    yield Label("Time: -- ms", id="resp-latency-badge", classes="metric-pill")
                    yield Label("Action: None", id="resp-action-badge", classes="metric-pill")
                    yield Label("Score: 0 / 5", id="resp-score-badge", classes="metric-pill")
                    yield Label("Verdict: --", id="resp-verdict-badge", classes="verdict-pill")

                # Unified 2-Tab Response Pane: Probe Result | Logs
                with Container(id="response-pane"):
                    with TabbedContent(id="response-tabs"):
                        with TabPane("Probe Result", id="tab-resp-probe"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    build_three_tier_inspector(self.last_evidence),
                                    id="resp-probe-view",
                                )
                        with TabPane("Logs", id="tab-resp-logs"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(
                                    self._render_logs_view(),
                                    id="resp-logs-view",
                                )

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
        mode, source = detect_live_waf_mode(GATEWAY_URL)
        self.app.call_from_thread(self._apply_detected_mode, mode, source)

    def _apply_detected_mode(self, mode: str, source: str) -> None:
        self.sync_mode_ui(mode, update_select=True)
        self._sync_url_input()

    def sync_mode_ui(self, mode: str, update_select: bool = True) -> None:
        """Synchronizes sidebar Mode button, URL State dropdown, and app Header."""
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
            self._syncing_controls = True
            try:
                sel = self.query_one("#state-select", Select)
                if sel.value != normalized:
                    sel.value = normalized
            except Exception:
                pass
            finally:
                self._syncing_controls = False

        try:
            if hasattr(self.app, "policy_meta"):
                self.app.policy_meta["mode"] = normalized
                header = self.app.query_one("#lab-header-widget", Static)
                header.update(build_lab_header(self.app.stack_status, self.app.policy_meta))
        except Exception:
            pass

    def refresh_data(self) -> None:
        """Called by app-level [R] refresh hotkey."""
        self._refresh_response_tabs()
        self._update_export_button_label()

    # --------------------------------------------------------------------------
    # Sidebar & Request Views
    # --------------------------------------------------------------------------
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
            ol.add_option(Option(Text(f"--- {fam.upper()} ({len(items)}) ---", style="bold cyan"), disabled=True))
            opt_idx += 1

            for c in items:
                cid = c.get("case_id", "")
                meth = c.get("method", "GET").upper()
                lbl = c.get("label", "malicious")
                is_mal = lbl == "malicious"
                meth_style = "bold yellow" if meth == "POST" else "bold green"
                tag_style = "red" if is_mal else "green"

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
        if self._syncing_controls:
            return
        if event.select.id == "state-select" and event.value != Select.BLANK:
            chosen = str(event.value)
            if chosen == "Direct-to-App":
                self.active_state = "Direct-to-App"
                self._sync_url_input()
                return
            self.active_state = chosen
            self._sync_url_input()
            if chosen != self.current_mode:
                self._start_mode_switch(chosen)
        elif event.select.id == "target-select" and event.value != Select.BLANK:
            new_tid = str(event.value)
            if new_tid != self.active_target_id:
                self.active_target_id = new_tid
                prof = load_target_profile(new_tid)
                self.all_cases = _load_all_cases(str(prof.resolved_corpus_path()))
                self.filtered_cases = list(self.all_cases)
                try:
                    self.query_one("#sidebar-count-badge", Label).update(f"{len(self.all_cases)} cases")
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
            return "/* No HTTP Body (GET Request) */"
        try:
            parsed = json.loads(raw)
            return json.dumps(parsed, indent=2)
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
        except Exception:
            pass

        try:
            self.query_one("#request-headers-view", Static).update(self._render_headers_view())
            self.query_one("#request-params-view", Static).update(self._render_params_view())
            self.query_one("#request-profile-view", Static).update(self._render_profile_view())
        except Exception:
            pass

        self.last_evidence = self._make_default_evidence(case, self.active_state)
        self._update_response_badges(self.last_evidence)
        self._refresh_response_tabs()

    def _render_headers_view(self) -> Table:
        prof = load_target_profile(self.active_target_id)
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Header Field", style="bold cyan", width=24)
        t.add_column("Configured Value", style="white")
        cid = self.selected_case.get("case_id", "N/A")
        t.add_row("X-Request-ID", f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, cid)}")
        t.add_row("Content-Type", "application/json" if self.selected_case.get("method") == "POST" else "text/html")
        t.add_row("Host", prof.host_header)
        t.add_row("User-Agent", "WAFBench-Posting-Client/1.0 (Headless Replay Harness)")
        t.add_row("Accept", "*/*")
        return t

    def _render_params_view(self) -> Table:
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Query / Body Key", style="bold cyan", width=24)
        t.add_column("Parameter Value", style="white")
        body_raw = self.selected_case.get("body")
        if body_raw:
            try:
                data = json.loads(body_raw)
                for k, v in data.items():
                    t.add_row(safe_str(k), safe_str(str(v)))
            except Exception:
                t.add_row("raw_body", safe_str(body_raw))
        else:
            ep = self.selected_case.get("endpoint", "")
            if "?" in ep:
                qs = ep.split("?", 1)[1]
                for pair in qs.split("&"):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        t.add_row(safe_str(k), safe_str(v))
            else:
                t.add_row("Status", "No query parameters defined.")
        return t

    def _render_profile_view(self) -> Table:
        prof = load_target_profile(self.active_target_id)
        t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        t.add_column("Attribute", style="bold cyan", width=24)
        t.add_column("Profile Specification", style="white")
        c = self.selected_case
        t.add_row("Target Profile", f"{prof.target_id} ({prof.evidence_mode})")
        t.add_row("Case Identifier", safe_str(c.get("case_id")))
        t.add_row("Attack Family", safe_str(c.get("family")))
        t.add_row("Ground-Truth Label", safe_str(c.get("label")))
        t.add_row("Endpoint", safe_str(c.get("endpoint")))
        t.add_row("HTTP Method", safe_str(c.get("method")))
        t.add_row("Paired Contrast", safe_str(c.get("paired_with", "N/A")))
        return t

    # --------------------------------------------------------------------------
    # Response Badges & Unified 2-Tab Rendering
    # --------------------------------------------------------------------------
    def _update_response_badges(self, ev: Dict[str, Any]) -> None:
        st_code = safe_str(ev.get("client_status", "Not executed"))
        is_403 = "403" in st_code
        try:
            s_badge = self.query_one("#resp-status-badge", Label)
            s_badge.update(st_code.upper())
            s_badge.remove_class("status-403", "status-200", "status-waiting")
            s_badge.add_class("status-403" if is_403 else "status-200")

            lat = safe_str(ev.get("reset_latency_s", "N/A"))
            self.query_one("#resp-latency-badge", Label).update(f"Reset: {lat}s")
            act = safe_str(ev.get("disruptive_action", "N/A"))
            self.query_one("#resp-action-badge", Label).update(f"Action: {act}")
            score = safe_str(ev.get("inbound_score", "N/A"))
            self.query_one("#resp-score-badge", Label).update(f"Score: {score}/5")
            verdict = safe_str(ev.get("verdict", "N/A"))
            self.query_one("#resp-verdict-badge", Label).update(f"Verdict: {verdict}")
        except Exception:
            pass

    def _refresh_response_tabs(self) -> None:
        try:
            self.query_one("#resp-probe-view", Static).update(build_three_tier_inspector(self.last_evidence))
            self.query_one("#resp-logs-view", Static).update(self._render_logs_view())
        except Exception:
            pass

    def _render_logs_view(self) -> Group:
        total = len(self.run_history)
        if total == 0:
            empty_t = Table(box=DEFAULT_BOX, expand=True)
            empty_t.add_column("Session Logs", style="dim")
            empty_t.add_row("No requests logged yet. Run [Send Probe >] or [Burst Wave >] to populate logs, donut chart, and CSV export.")
            return Group(
                Panel(empty_t, title="[bold]SESSION LOGS & BURST SUMMARY[/bold]", title_align="left", box=DEFAULT_BOX)
            )

        c_403 = sum(1 for r in self.run_history if str(r.get("status_code")) == "403")
        c_200 = sum(1 for r in self.run_history if str(r.get("status_code")) == "200")
        c_other = total - c_403 - c_200
        pct_403 = (c_403 / total) * 100.0
        pct_200 = (c_200 / total) * 100.0
        pct_other = (c_other / total) * 100.0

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
        stats_t.add_column("Summary Metric", style="bold cyan", width=26)
        stats_t.add_column("Value", style="bold white", width=24)
        stats_t.add_column("Notes", style="dim white")
        stats_t.add_row("Total Logged Rows", str(total), "Press [E] or [Export CSV] for plotting")
        stats_t.add_row("HTTP 403 (Blocked)", f"[bright_cyan]{c_403} ({pct_403:.1f}%)[/bright_cyan]", "Gateway denied requests")
        stats_t.add_row("HTTP 200 (Allowed)", f"[bright_green]{c_200} ({pct_200:.1f}%)[/bright_green]", "Allowed / passed requests")
        stats_t.add_row("Other / 5xx / Error", f"[bright_magenta]{c_other} ({pct_other:.1f}%)[/bright_magenta]", "404, 5xx, timeout, or connection errors")
        if self.last_burst_data:
            d = self.last_burst_data
            stats_t.add_row(
                "Latest Burst Wave",
                f"[bold green]{d.get('rps', 0.0)} req/s[/bold green] ({d.get('total', 0)} reqs)",
                f"c={d.get('concurrency', 10)} | {d.get('duration', 0.0)}s | lat {d.get('min_lat', 0)}/{d.get('avg_lat', 0)}/{d.get('max_lat', 0)} ms | {d.get('target', '')}/{d.get('state', '')}",
            )

        top_grid = Table.grid(expand=True, padding=(0, 2))
        top_grid.add_column(width=24)
        top_grid.add_column(ratio=1)
        top_grid.add_row(donut, stats_t)

        log_t = Table(
            box=DEFAULT_BOX,
            expand=True,
            title=f"Unified Request Log (Last {min(total, 25)} of {total} rows)",
            show_lines=False,
        )
        log_t.add_column("#", width=5, justify="right")
        log_t.add_column("Time", style="dim", width=8)
        log_t.add_column("Type", width=6)
        log_t.add_column("Target", width=12)
        log_t.add_column("State", width=13)
        log_t.add_column("Case ID", style="bold cyan", width=16)
        log_t.add_column("HTTP", width=6, justify="right")
        log_t.add_column("Latency", width=9, justify="right")
        log_t.add_column("Action", width=10)
        log_t.add_column("Score", width=6, justify="right")

        start_idx = max(1, total - 24)
        for idx, r in enumerate(self.run_history[-25:], start=start_idx):
            ts_raw = str(r.get("timestamp") or r.get("time") or "")
            ts_short = ts_raw.split(" ")[-1] if " " in ts_raw else ts_raw
            code_str = str(r.get("status_code", ""))
            code_styled = (
                f"[bright_cyan]{code_str}[/]"
                if code_str == "403"
                else (f"[bright_green]{code_str}[/]" if code_str == "200" else f"[bright_magenta]{code_str or 'ERR'}[/]")
            )
            lat_val = r.get("latency_ms")
            lat_str = f"{lat_val}ms" if lat_val not in ("", None) else "-"
            score_val = r.get("anomaly_score", r.get("score", ""))
            score_str = f"{score_val}/5" if score_val not in ("", None) else "-"
            log_t.add_row(
                str(idx),
                safe_str(ts_short),
                safe_str(str(r.get("run_type", "probe")).upper()),
                safe_str(r.get("target", "lab_express")),
                safe_str(r.get("state", "")),
                safe_str(r.get("case_id", "")),
                code_styled,
                safe_str(lat_str),
                safe_str(r.get("waf_action", "") or "-"),
                safe_str(score_str),
            )

        return Group(
            Panel(top_grid, title="[bold]SESSION & BURST OVERVIEW[/bold]", title_align="left", box=DEFAULT_BOX),
            Panel(log_t, title="[bold]UNIFIED PROBE & BURST LOGS[/bold]", title_align="left", box=DEFAULT_BOX),
        )

    # --------------------------------------------------------------------------
    # Live Action Handlers
    # --------------------------------------------------------------------------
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
        self.run_history.clear()
        self.last_burst_data = None
        self._save_run_history()
        self._update_export_button_label()
        self._refresh_response_tabs()
        self.notify("Session logs cleared")
        self._set_status_message("Session logs cleared")

    def export_csv_results(self) -> str:
        """Exports flat plotting-ready CSV from session Logs (or event-db fallback)."""
        rows_to_export: List[Dict[str, Any]] = []
        if self.run_history:
            for r in self.run_history:
                rows_to_export.append({col: r.get(col, "") for col in CSV_COLUMNS})
        else:
            events, _, source = fetch_events_and_config(limit=5000)
            if events and source == "PostgreSQL event-db":
                for ev in events:
                    rows_to_export.append({
                        "timestamp": ev.get("timestamp", ""),
                        "run_type": "batch",
                        "target": ev.get("target", self.active_target_id),
                        "state": ev.get("state", ""),
                        "case_id": ev.get("case_id", ""),
                        "family": ev.get("family", ""),
                        "label": ev.get("label", ""),
                        "method": ev.get("method", ""),
                        "endpoint": ev.get("endpoint", ""),
                        "status_code": ev.get("client_status", ""),
                        "latency_ms": ev.get("latency_ms", ""),
                        "waf_action": ev.get("disruptive_action", ""),
                        "anomaly_score": ev.get("inbound_score", ""),
                        "matched_rules": ev.get("matched_rule_ids", ""),
                        "backend_effect": ev.get("backend_effect", ""),
                        "correlation_id": ev.get("correlation_id", ""),
                    })

        if not rows_to_export:
            msg = "No logged requests yet. Run Send Probe or Burst Wave first."
            self.notify(msg, severity="warning")
            self._set_status_message(msg)
            return ""

        results_dir = os.path.join(REPO_ROOT, "runner", "results")
        os.makedirs(results_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(results_dir, f"wafbench_{stamp}.csv")
        suffix = 1
        while os.path.exists(path):
            path = os.path.join(results_dir, f"wafbench_{stamp}_{suffix}.csv")
            suffix += 1

        with open(path, "w", newline="", encoding="utf-8") as fp:
            writer = csv.DictWriter(fp, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            writer.writerows(rows_to_export)

        rel_path = os.path.relpath(path, REPO_ROOT)
        msg = f"Saved {len(rows_to_export)} rows -> {rel_path}"
        self.notify(msg, timeout=6)
        self._set_status_message(msg)
        return path

    # --------------------------------------------------------------------------
    # Send Probe (Single 3-Tier Inspection)
    # --------------------------------------------------------------------------
    def action_send_probe(self) -> None:
        if self.is_probe_running:
            return
        self.is_probe_running = True
        btn = self.query_one("#send-button", Button)
        btn.label = "Sending..."
        btn.disabled = True
        s_badge = self.query_one("#resp-status-badge", Label)
        s_badge.update("DISPATCHING")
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
    def _dispatch_probe_worker(
        self,
        full_or_base_url: str,
        case: Dict[str, Any],
        state: str,
        target_id: str = "lab_express",
    ) -> None:
        cid = case.get("case_id", "QA-PROBE")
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
            self.app.call_from_thread(self._finish_probe_dispatch, ev, case, None, None, target_id)
            return

        reset_lat = 0.0
        if prof.evidence_mode == "M3_WHITEBOX":
            t0 = time.monotonic()
            direct_for_reset = prof.direct_url or DIRECT_URL
            try:
                if prof.target_id == "lab_express":
                    r = requests.post(
                        f"{direct_for_reset}/health/reset",
                        headers=manager.reset_headers(),
                        timeout=5.0,
                        allow_redirects=False,
                    )
                    reset_lat = round(time.monotonic() - t0, 3)
                    if r.status_code != 200 or r.json().get("success") is not True or reset_lat > 5:
                        raise ValueError("Fixture was not verified")
                else:
                    ok_rst, rst_reason = adapter.reset_and_verify(direct_for_reset)
                    reset_lat = round(time.monotonic() - t0, 3)
                    if not ok_rst:
                        raise ValueError(rst_reason or "Target fixture reset failed")
            except Exception as rst_err:
                ev = self._make_default_evidence(case, state)
                ev.update(validity="E_FIXTURE", verdict="INVALID", oracle_observation=str(rst_err))
                self.app.call_from_thread(self._finish_probe_dispatch, ev, case, None, None, target_id)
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
            if prof.target_id == "lab_express":
                oracle_res = _evaluate_oracle(case, client_res, correlation_id)
            else:
                oracle_res = adapter.evaluate(case, client_res, correlation_id)
        except Exception:
            oracle_res = {"backend_effect": None, "observation": "Oracle failed"}

        backend_effect = oracle_res.get("backend_effect")
        status_code = client_res.get("status_code")
        latency_ms = client_res.get("latency_ms")
        lat_display = f"{round(latency_ms, 1)} ms" if latency_ms is not None else "N/A"
        label = case.get("label", "unknown")
        validity_code = "I_UNPAIRED" if client_res.get("success") else "E_HEALTH"

        new_ev = {
            "case_id": cid,
            "run_id": f"ID-{correlation_id[:8]}",
            "correlation_id": correlation_id,
            "state": state,
            "method": case.get("method", "POST"),
            "endpoint": case.get("endpoint", "/"),
            "request_sha256": client_res.get("request_sha256", "N/A"),
            "client_status": f"{status_code} ({lat_display})",
            "raw_payload": case.get("body") or case.get("endpoint", ""),
            "waf_txn_id": waf_data.get("waf_txn_id"),
            "label": label,
            "config_revision": waf_data.get("waf_engine_mode") or "Unverified",
            "matched_rule_ids": format_rule_list(waf_data.get("matched_rule_ids")),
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

        self.app.call_from_thread(self._finish_probe_dispatch, new_ev, case, latency_ms, status_code, target_id)

    def _finish_probe_dispatch(
        self,
        ev: Dict[str, Any],
        case: Dict[str, Any],
        latency_ms: Optional[float],
        status_code: Optional[int],
        target_id: str,
    ) -> None:
        self.is_probe_running = False
        btn = self.query_one("#send-button", Button)
        btn.label = "Send Probe >"
        btn.disabled = False

        self.last_evidence = ev
        if ev.get("correlation_id"):
            self._record_probe_row(ev, case, latency_ms, status_code, target_id)
        self._update_response_badges(ev)
        self._refresh_response_tabs()
        try:
            self.query_one("#response-tabs", TabbedContent).active = "tab-resp-probe"
        except Exception:
            pass

    # --------------------------------------------------------------------------
    # Live Mode & Target Switching (2-Way Sync)
    # --------------------------------------------------------------------------
    def action_toggle_mode(self) -> None:
        target_mode = "Blocking" if self.current_mode == "DetectionOnly" else "DetectionOnly"
        self._start_mode_switch(target_mode)

    def _start_mode_switch(self, target_mode: str) -> None:
        try:
            btn = self.query_one("#btn-toggle-mode", Button)
            btn.label = "Switching..."
            btn.disabled = True
        except Exception:
            pass
        self._set_status_message(f"Switching wb-gateway to {target_mode}...")
        self._toggle_mode_worker(target_mode)

    @work(thread=True)
    def _toggle_mode_worker(self, target_mode: str) -> None:
        engine_val = "On" if target_mode == "Blocking" else "DetectionOnly"
        ok, msg = set_waf_mode(engine_val)
        self.app.call_from_thread(self._finish_mode_toggle, target_mode, ok, msg)

    def _finish_mode_toggle(self, new_mode: str, ok: bool, msg: str) -> None:
        if ok:
            self.sync_mode_ui(new_mode, update_select=True)
            self._sync_url_input()
            notice = f"WAF gateway switched to {new_mode}"
            self.notify(notice)
            self._set_status_message(notice)
        else:
            # Revert controls to real running mode so UI never lies
            self.sync_mode_ui(self.current_mode, update_select=True)
            self._sync_url_input()
            err_msg = _format_docker_error("Mode switch failed", msg)
            self.notify(err_msg, severity="error", timeout=8)
            self._set_status_message(err_msg)

    @work(thread=True)
    def _switch_target_worker(self, prof) -> None:
        ok, msg = configure_gateway(
            backend_host=prof.backend_host,
            backend_port=prof.backend_port,
            profile=prof.c0_profile,
        )
        self.app.call_from_thread(self._finish_target_switch, prof, ok, msg)

    def _finish_target_switch(self, prof, ok: bool, msg: str) -> None:
        if ok:
            notice = f"Gateway upstream -> {prof.backend_host}:{prof.backend_port} ({prof.c0_profile})"
            self.notify(notice)
            self._set_status_message(notice)
        else:
            err_msg = _format_docker_error("Upstream switch failed", msg)
            self.notify(err_msg, severity="warning", timeout=8)
            self._set_status_message(err_msg)

    # --------------------------------------------------------------------------
    # Fast DB Reset
    # --------------------------------------------------------------------------
    def action_fast_reset(self) -> None:
        self._fast_reset_worker(self.active_target_id)

    @work(thread=True)
    def _fast_reset_worker(self, target_id: str) -> None:
        prof = load_target_profile(target_id)
        direct = prof.direct_url or DIRECT_URL
        t0 = time.monotonic()
        ok = False
        reason = ""
        try:
            if prof.target_id == "lab_express":
                r = requests.post(f"{direct}/health/reset", headers=manager.reset_headers(), timeout=5.0, allow_redirects=False)
                ok = r.status_code == 200 and r.json().get("success") is True
                reason = "" if ok else f"HTTP {r.status_code}"
            else:
                adapter = get_oracle_adapter(prof)
                ok, reason = adapter.reset_and_verify(direct)
        except Exception as exc:
            reason = str(exc)
        lat = round(time.monotonic() - t0, 3)
        self.app.call_from_thread(self._finish_fast_reset, ok, lat, reason)

    def _finish_fast_reset(self, ok: bool, lat: float, reason: str) -> None:
        try:
            self.query_one("#resp-latency-badge", Label).update(f"Reset: {lat:.3f}s")
        except Exception:
            pass
        if ok:
            self.notify(f"Fixture reset OK ({lat:.3f}s)")
        else:
            self.notify(f"Fixture reset failed: {reason}", severity="warning")

    # --------------------------------------------------------------------------
    # Burst Wave (Records All Individual Requests Into Unified Logs + CSV)
    # --------------------------------------------------------------------------
    def _update_burst_badges(self, d: Dict[str, Any]) -> None:
        try:
            s_badge = self.query_one("#resp-status-badge", Label)
            s_badge.update(f"BURST {d.get('total')} OK")
            s_badge.remove_class("status-403", "status-waiting")
            s_badge.add_class("status-200")

            self.query_one("#resp-latency-badge", Label).update(f"Avg: {d.get('avg_lat', 0.0)}ms")
            self.query_one("#resp-action-badge", Label).update(f"Blocked: {d.get('c_403', 0)} ({d.get('rate_403', 0.0)}%)")
            self.query_one("#resp-score-badge", Label).update(f"RPS: {d.get('rps', 0.0)}")
            self.query_one("#resp-verdict-badge", Label).update(f"BURST: {d.get('rate_403', 0.0)}% BLOCKED")
        except Exception:
            pass

    def action_run_burst(self) -> None:
        if self.is_probe_running:
            return
        self.is_probe_running = True
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Bursting..."
            btn.disabled = True
            self.query_one("#btn-run-burst", Button).disabled = True
            self.query_one("#send-button", Button).disabled = True
        except Exception:
            pass

        s_badge = self.query_one("#resp-status-badge", Label)
        s_badge.update("BURSTING")
        s_badge.remove_class("status-200", "status-403")
        s_badge.add_class("status-waiting")
        self.query_one("#resp-verdict-badge", Label).update("Running 50 parallel requests...")

        prof = load_target_profile(self.active_target_id)
        target_base = (prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url
        self._dispatch_burst_worker(target_base, self.active_state, self.active_target_id, prof.host_header)

    @work(thread=True)
    def _dispatch_burst_worker(self, base_url: str, state: str, target_id: str, host_header: str) -> None:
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
            futures = [executor.submit(_task, i) for i in range(total_requests)]
            for f in concurrent.futures.as_completed(futures):
                results.append(f.result())

        t_total = time.monotonic() - t0
        rps = round(total_requests / t_total, 1) if t_total > 0 else 0.0
        c_403 = sum(1 for r in results if r.get("status_code") == 403)
        c_200 = sum(1 for r in results if r.get("status_code") == 200)
        c_other = sum(1 for r in results if r.get("status_code") not in (200, 403))
        latencies = [float(r["latency_ms"]) for r in results if r.get("latency_ms") not in ("", None)]
        avg_lat = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
        min_lat = round(min(latencies), 1) if latencies else 0.0
        max_lat = round(max(latencies), 1) if latencies else 0.0
        rate_403 = round((c_403 / total_requests) * 100, 1) if total_requests else 0.0

        burst_data = {
            "total": total_requests,
            "concurrency": concurrency,
            "duration": round(t_total, 3),
            "rps": rps,
            "c_403": c_403,
            "rate_403": rate_403,
            "c_200": c_200,
            "rate_200": round((c_200 / total_requests) * 100, 1) if total_requests else 0.0,
            "c_other": c_other,
            "avg_lat": avg_lat,
            "min_lat": min_lat,
            "max_lat": max_lat,
            "state": state,
            "target": target_id,
        }

        self.app.call_from_thread(self._finish_burst_dispatch, burst_data, results)

    def _finish_burst_dispatch(self, data: Dict[str, Any], rows: List[Dict[str, Any]]) -> None:
        self.is_probe_running = False
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Burst Wave >"
            btn.disabled = False
            self.query_one("#btn-run-burst", Button).disabled = False
            self.query_one("#send-button", Button).disabled = False
        except Exception:
            pass

        self.last_burst_data = data
        self._record_burst_rows(rows)
        self._update_burst_badges(data)
        self._refresh_response_tabs()
        try:
            self.query_one("#response-tabs", TabbedContent).active = "tab-resp-logs"
        except Exception:
            pass
        self._set_status_message(f"Burst complete: {data['total']} reqs, {data['c_403']} blocked, {data['c_other']} errors ({len(self.run_history)} rows ready for CSV)")


StudioView = PostingStudioView
