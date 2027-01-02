"""View 1: Studio (2 Request tabs: Payload, Info | 2 Response tabs: Probe, Logs)."""

import concurrent.futures
import json
import os
import random
import sys
import time
import uuid
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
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
from cli.log_filter import (
    ACTIVE,
    ALL,
    LEGACY_RUN,
    LogFilter,
    Selection,
    count_new,
    filter_record,
    filter_rows,
    list_runs,
    resolve,
    run_of,
)
from cli.observation import RETRY, limits, probe_row, reconcile, snapshot
from cli.session import (
    SESSION_RUN_ID,
    evidence_summary,
    refresh_session_audits,
    review_session,
    score_text,
    append_session_rows,
    clear_session_logs,
    compute_session_metrics,
    export_session_csv,
    latency_table,
    load_session_logs,
)
from cli.ui.renderables import (
    build_lab_header,
    build_three_tier_inspector,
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
from runner.targets.schema import builtin_targets, load_target_profile, normalize_target_url
from cli.severity import format_severity, severity_legend
from telemetry.correlation import correlate_event
from telemetry.log_parser import is_valid_detection_rule
from tui.views.confirm import ConfirmScreen

DIRECT_URL = os.getenv("DIRECT_APP_URL", "http://127.0.0.1:8001")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")
CASES_DIR = os.path.join(REPO_ROOT, "corpus", "cases")
STATES = ["Direct-to-App", "DetectionOnly", "Blocking"]
STATE_SHORT = {"Direct-to-App": "Direct", "DetectionOnly": "Detect", "Blocking": "Blocking"}
LOG_PAGE_SIZE = 100


class _CachedRichRenderable:
    """Caches materialized Rich segments per width for one immutable render snapshot."""

    def __init__(self, renderable: Any) -> None:
        self._renderable = renderable
        self._cache: Dict[Tuple[int, bool], List[Any]] = {}

    def __rich_console__(self, console: Any, options: Any):
        key = (int(options.max_width), bool(getattr(options, "legacy_windows", False)))
        segments = self._cache.get(key)
        if segments is None:
            segments = list(console.render(self._renderable, options))
            self._cache[key] = segments
        return iter(segments)
LOG_DIMENSIONS = ("target", "run", "mode", "http", "time")
DEFAULT_LOG_SCOPE = {"target": ACTIVE, "run": ACTIVE, "mode": ACTIVE, "http": ALL, "time": ALL}
MODE_CHOICES = [("This mode", ACTIVE), ("All modes", ALL)] + [(STATE_SHORT[s], s) for s in STATES]
HTTP_CHOICES = [("All HTTP", ALL), ("HTTP 200", "200"), ("HTTP 403", "403"), ("Other", "other")]
TIME_CHOICES = [("All time", ALL), ("15 min", "15"), ("1 hour", "60"), ("24 hours", "1440")]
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


def _log_filter(view) -> LogFilter:
    scope = getattr(view, "log_scope", {})
    return resolve(scope, view.active_target_id, view.active_state, SESSION_RUN_ID)


def _rows_in_scope(view) -> List[Dict[str, Any]]:
    """Rows the operator asked for. Target and mode follow the active ones unless widened."""
    return filter_rows(view.run_history, _log_filter(view))


def _describe_scope(view) -> str:
    scope = getattr(view, "log_scope", {})
    target = scope.get("target", ACTIVE)
    mode = scope.get("mode", ACTIVE)
    mode = view.active_state if mode == ACTIVE else mode
    run = scope.get("run")
    run_text = {ACTIVE: "this run", ALL: "all runs", LEGACY_RUN: "old session (run unknown)"}.get(run)
    if run and not run_text:
        run_text = "run " + next((label for label, rid in list_runs(view.run_history) if rid == run), run)
    parts = [
        {ACTIVE: view.active_target_id, ALL: "all apps"}.get(target, target),
        run_text,
        "all modes" if mode == ALL else STATE_SHORT.get(mode, mode),
        {"200": "HTTP 200", "403": "HTTP 403", "other": "other HTTP"}.get(scope.get("http")),
        next((f"last {label}" for label, v in TIME_CHOICES if v != ALL and v == scope.get("time")), None),
    ]
    return " / ".join(p for p in parts if p)


# Gaps in seconds between lookups of an audit that has not arrived yet.
AUDIT_RETRY_S = (2, 3, 5, 10, 15)
BADGE_CLASSES = ("status-200", "status-403", "status-error", "status-idle", "status-waiting")


def status_badge_class(status: Any) -> str:
    """Badge colour for one response. Only a 2xx or 3xx answer may be green."""
    text = str(status or "").strip()
    if text.lower() == "not executed":
        return "status-idle"
    code = text.split(" ")[0]  # "200 (12.5 ms)" carries the latency as well
    if code == "403":
        return "status-403"
    return "status-200" if code.isdigit() and 200 <= int(code) < 400 else "status-error"


def _format_docker_error(prefix: str, msg: str) -> str:
    if "permission denied" in (msg or "").lower():
        return "Docker permission denied (run: sudo usermod -aG docker $USER && newgrp docker)"
    return f"{prefix}: {(msg or 'unknown error')[:120]}"


class PostingStudioView(Container):
    """View 1: Request Studio with unified 3-state sync, session Logs, PDF Export Report."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.active_target_id: str = "lab_express"
        self.all_cases: List[Dict[str, Any]] = _load_all_cases()
        self.selected_case: Dict[str, Any] = self.all_cases[0] if self.all_cases else {}
        self.active_state: str = "DetectionOnly"
        self.live_gateway_mode: str = "DetectionOnly"
        self.mode_verification_state: str = "checking"
        self._mode_verified_target: Optional[str] = None
        self._mode_verified_revision: Optional[str] = None
        self._mode_error_reason: str = ""
        self._readiness_seq: int = 0
        self._user_set_state: bool = False
        self.is_switching_mode: bool = False
        self.is_switching_target: bool = False
        self.is_probe_running: bool = False
        self.is_exporting: bool = False
        self._mounted: bool = False
        self.last_evidence: Dict[str, Any] = self._make_default_evidence(self.selected_case, self.active_state)
        self.case_option_map: Dict[int, str] = {}
        self.last_burst_data: Optional[Dict[str, Any]] = None
        self.run_history: List[Dict[str, Any]] = load_session_logs()
        self.log_scope: Dict[str, str] = dict(DEFAULT_LOG_SCOPE)
        self._log_shown: List[Dict[str, Any]] = []
        self._log_page_size: int = LOG_PAGE_SIZE
        self._log_rendered_limit: int = LOG_PAGE_SIZE
        self._logs_dirty: bool = True
        self._log_epoch: int = 0
        self._failed_direct_baselines: set = set()
        self._audit_timer = None

    def _get_policy_defaults(self) -> tuple[int, str]:
        try:
            meta = getattr(self.app, "policy_meta", None) or {}
        except Exception:
            meta = {}
        raw_thresh = meta.get("inbound_threshold") or os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5")
        try:
            in_thresh = int(raw_thresh)
        except (TypeError, ValueError):
            in_thresh = 5
        rev = str(meta.get("revision") or ("C1" if "c1" in os.getenv("WAF_PROFILE", "c1_tuned").lower() else "C0"))
        return in_thresh, rev

    def _reload_history(self) -> None:
        self.run_history = load_session_logs()
        self._sync_log_choices()
        self._update_export_button_label()

    def _update_export_button_label(self, matched: Optional[int] = None) -> None:
        """Both actions cover exactly the rows matching the log filter, on screen or not."""
        if matched is None:
            matched = len(_rows_in_scope(self))
        try:
            btn = self.query_one("#btn-export-report", Button)
            if not self.is_exporting:
                btn.label = f"Export Report ({matched})"
            self.query_one("#btn-clear-logs", Button).label = f"Clear Logs ({matched})"
        except Exception:
            pass

    def _set_status_message(self, msg: str) -> None:
        try:
            if hasattr(self.app, "_format_status_bar"):
                cur_view = "view1"
                try:
                    cur_view = self.app.query_one("#view-switcher").current or "view1"
                except Exception:
                    pass
                self.app.query_one("#status-bar-widget", Static).update(
                    self.app._format_status_bar(cur_view, msg)
                )
        except Exception:
            pass

    def _make_default_evidence(self, case: Dict[str, Any], state: str) -> Dict[str, Any]:
        in_thresh, rev = self._get_policy_defaults()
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
            "inbound_threshold": in_thresh,
            "config_revision": rev,
            "correlation_id": None,
        }

    def compose(self) -> ComposeResult:
        in_thresh, _ = self._get_policy_defaults()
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
                    yield Button(f"Mode: {self.active_state}", id="btn-toggle-mode")
                    yield Button("Reset DB", id="btn-fast-reset")
                    yield Button("Burst 50x", id="btn-run-burst")
                    yield Button("Clear Logs", id="btn-clear-logs")
                    yield Button("Export Report", id="btn-export-report")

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
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(self._render_info_view(), id="request-info-view")

                with Horizontal(id="response-status-bar"):
                    yield Label("READY", id="resp-status-badge", classes="status-badge status-idle")
                    yield Label("Reset: --", id="resp-latency-badge", classes="metric-pill")
                    yield Label("Action: --", id="resp-action-badge", classes="metric-pill")
                    yield Label(f"Score: --/{in_thresh}", id="resp-score-badge", classes="metric-pill")
                    yield Label("Verdict: --", id="resp-verdict-badge", classes="verdict-pill")

                with Container(id="response-pane"):
                    with TabbedContent(id="response-tabs"):
                        with TabPane("Probe", id="tab-resp-probe"):
                            with VerticalScroll(classes="evidence-scroll-container"):
                                yield Static(build_three_tier_inspector(self.last_evidence), id="resp-probe-view")
                        with TabPane("Logs", id="tab-resp-logs"):
                            with Horizontal(id="log-filter-bar"):
                                for name in LOG_DIMENSIONS:
                                    yield Select(
                                        self._log_choices(name),
                                        value=self.log_scope[name],
                                        allow_blank=False,
                                        id=f"log-{name}",
                                    )
                            with Horizontal(id="log-scope-bar"):
                                yield Static("", id="log-scope-text")
                                yield Button("Load more (+100)", id="btn-log-more")
                                yield Button("Show latest", id="btn-log-latest")
                            with VerticalScroll(id="resp-logs-scroll", classes="evidence-scroll-container"):
                                yield Static("", id="resp-logs-view")

    def on_mount(self) -> None:
        self._populate_sidebar()
        self._update_response_badges(self.last_evidence)
        self._update_export_button_label()
        self._sync_mode_lock_ui()
        self._refresh_logs(latest=True)
        self.watch(self.query_one("#resp-logs-scroll"), "scroll_y", self._on_log_scrolled, init=False)
        try:
            self.query_one("#cases-list", OptionList).focus()
        except Exception:
            pass
        self.call_after_refresh(self._mark_mounted)

    def _mark_mounted(self) -> None:
        self._mounted = True
        self._schedule_audit_refresh()

    def _is_mode_action_allowed(self) -> bool:
        """Mode-dependent dispatch is locked until live mode is verified for active target/revision."""
        if self.active_target_id == "Website" or self.active_state == "Direct-to-App":
            return True
        _, rev = self._get_policy_defaults()
        return (
            self.mode_verification_state == "verified"
            and self._mode_verified_target == self.active_target_id
            and self._mode_verified_revision == rev
        )

    def _sync_mode_lock_ui(self) -> None:
        allowed = (
            not self.is_probe_running
            and not self.is_switching_mode
            and not self.is_switching_target
            and self._is_mode_action_allowed()
        )
        for bid in ("#send-button", "#burst-button", "#btn-run-burst"):
            try:
                self.query_one(bid, Button).disabled = not allowed
            except Exception:
                pass

    def begin_mode_verification(self, seq: int, target_id: str) -> None:
        if seq < self._readiness_seq:
            return
        self._readiness_seq = seq
        if target_id == "Website":
            self.mode_verification_state = "verified"
            self._mode_verified_target = target_id
            self._mode_verified_revision = self._get_policy_defaults()[1]
            self._mode_error_reason = ""
        else:
            self.mode_verification_state = "checking"
            self._mode_verified_target = None
            self._mode_verified_revision = None
            self._mode_error_reason = ""
        self._sync_mode_lock_ui()

    def apply_mode_verification(
        self,
        *,
        seq: int,
        target_id: str,
        revision: str,
        mode: Optional[str],
        verified: bool,
        reason: str = "",
    ) -> bool:
        """Applies background mode check result, dropping stale or mismatched-target results."""
        if seq < self._readiness_seq or target_id != self.active_target_id:
            return False
        self._readiness_seq = seq
        if verified and mode:
            detected = "Blocking" if str(mode).lower() in ("blocking", "on", "enabled") else "DetectionOnly"
            self.live_gateway_mode = detected
            self.mode_verification_state = "verified"
            self._mode_verified_target = target_id
            self._mode_verified_revision = revision
            self._mode_error_reason = ""
            if self.active_state != "Direct-to-App" and not self._user_set_state and not self.is_switching_mode:
                self._apply_unified_state(detected, update_status_bar=True)
            else:
                self._sync_mode_lock_ui()
            return True

        self.mode_verification_state = "unverified"
        self._mode_verified_target = None
        self._mode_verified_revision = None
        self._mode_error_reason = reason
        self._sync_mode_lock_ui()
        return True

    @work(thread=True, group="studio-mode-check", exclusive=True)
    def _init_live_mode_worker(self) -> None:
        self._readiness_seq += 1
        seq = self._readiness_seq
        target_id = self.active_target_id
        _, rev = self._get_policy_defaults()
        try:
            mode, detail = detect_live_waf_mode(GATEWAY_URL)
            low = str(mode or "").strip().lower()
            verified = low in ("blocking", "on", "enabled", "detectiononly", "detection", "detection_only")
            reason = "" if verified else str(detail or "unrecognized mode")
        except Exception as exc:
            mode, verified, reason = None, False, str(exc)
        self.app.call_from_thread(
            self.apply_mode_verification,
            seq=seq,
            target_id=target_id,
            revision=rev,
            mode=mode,
            verified=verified,
            reason=reason,
        )

    def _apply_detected_mode(self, mode: str) -> None:
        _, rev = self._get_policy_defaults()
        self.apply_mode_verification(
            seq=self._readiness_seq,
            target_id=self.active_target_id,
            revision=rev,
            mode=mode,
            verified=bool(mode),
        )

    def _apply_unified_state(self, state: str, update_status_bar: bool = True) -> None:
        if state not in STATES:
            state = "Blocking" if str(state).lower() in ("blocking", "on", "enabled") else "DetectionOnly"
        changed = state != self.active_state
        self.active_state = state
        if changed:
            self._follow_active("mode")

        try:
            sel = self.query_one("#state-select", Select)
            if sel.value != state:
                with sel.prevent(Select.Changed):
                    sel.value = state
            sel.disabled = False
        except Exception:
            pass

        try:
            btn = self.query_one("#btn-toggle-mode", Button)
            btn.label = f"Mode: {state}"
            btn.disabled = False
        except Exception:
            pass

        try:
            if hasattr(self.app, "policy_meta"):
                self.app.policy_meta["mode"] = state
                self.app.query_one("#lab-header-widget", Static).update(
                    build_lab_header(self.app.stack_status, self.app.policy_meta)
                )
        except Exception:
            pass

        if update_status_bar:
            try:
                cur_view = "view1"
                try:
                    cur_view = self.app.query_one("#view-switcher").current or "view1"
                except Exception:
                    pass
                if hasattr(self.app, "_format_status_bar"):
                    self.app.query_one("#status-bar-widget", Static).update(
                        self.app._format_status_bar(cur_view)
                    )
            except Exception:
                pass

        self._sync_url_input()
        self._sync_mode_lock_ui()
        self.last_evidence["state"] = state
        try:
            self.query_one("#resp-probe-view", Static).update(build_three_tier_inspector(self.last_evidence))
            self.query_one("#request-info-view", Static).update(self._render_info_view())
            if not self.last_evidence.get("correlation_id"):
                self.query_one("#resp-action-badge", Label).update(
                    "Route: Direct" if state == "Direct-to-App" else "Action: --"
                )
        except Exception:
            pass

    def sync_mode_ui(self, mode: str, update_select: bool = True) -> None:
        normalized = "Blocking" if str(mode).lower() in ("blocking", "on", "enabled") else "DetectionOnly"
        self.live_gateway_mode = normalized
        target_state = (
            self.active_state
            if (self.active_state == "Direct-to-App" or not update_select)
            else normalized
        )
        self._apply_unified_state(target_state, update_status_bar=True)

    def refresh_data(self) -> None:
        self._reload_history()
        self._refresh_response_tabs()
        self._schedule_audit_refresh()

    def _awaiting_audit(self, rows: List[Dict[str, Any]]) -> int:
        """Requests of this run whose audit may still arrive. Older runs are not asked for again."""
        return sum(1 for r in rows if r.get("audit_status") in RETRY and run_of(r) == SESSION_RUN_ID)

    def _schedule_audit_refresh(self, attempt: int = 0) -> None:
        """Look for late audits with growing gaps, then stop. A new request starts over."""
        if self._audit_timer is not None:
            self._audit_timer.stop()
            self._audit_timer = None
        first_look = attempt == 0 and any(
            r.get("audit_status") in RETRY or "schema_version" not in r for r in self.run_history
        )
        if first_look or (attempt < len(AUDIT_RETRY_S) and self._awaiting_audit(self.run_history)):
            self._audit_timer = self.set_timer(AUDIT_RETRY_S[attempt], partial(self._recheck_audits, attempt))

    @work(thread=True, group="late-audits", exclusive=True)
    def _recheck_audits(self, attempt: int = 0):
        epoch = self._log_epoch
        refresh_session_audits()
        original = load_session_logs()
        reviewed = review_session(original)
        self.app.call_from_thread(self._apply_audit_refresh, original, reviewed, epoch, attempt)

    def _apply_audit_refresh(self, original, reviewed, epoch, attempt=0):
        if epoch != self._log_epoch or load_session_logs() != original:
            # The view or the log changed while this lookup was in flight. Its rows are out of date.
            self._schedule_audit_refresh(attempt)
            return
        self.run_history = reviewed
        latest = self.last_burst_data or {}
        ids = set(latest.get("ids", []))
        subset = [r for r in self.run_history if r.get("correlation_id") in ids]
        if subset and len(subset) == len(ids):
            summary = compute_session_metrics(subset)
            latest.update(flagged_ratio=summary["flagged_ratio"], audit_matched=summary["audit_matched"],
                          audit_flagged=summary["waf_flagged"])
            self._update_burst_badges(latest)
        for r in self.run_history:
            if r.get("correlation_id") and r["correlation_id"] == self.last_evidence.get("correlation_id"):
                self.last_evidence.update({k: r.get(k) for k in ("audit_status", "inbound_score",
                                           "outbound_score", "score_source", "audit_ref", "waf_txn_id")})
                self.last_evidence["disruptive_action"] = r.get("waf_action")
                if not ids:
                    self._update_response_badges(self.last_evidence)
        self._refresh_response_tabs()
        self._schedule_audit_refresh(attempt + 1)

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

        if self.case_option_map:
            try:
                ol.highlighted = next(iter(self.case_option_map))
            except Exception:
                pass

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
        name = (event.select.id or "").removeprefix("log-")
        if name in LOG_DIMENSIONS:
            self._set_log_scope(name, str(event.value))
        elif event.select.id == "state-select" and event.value != Select.BLANK:
            self._transition_state(str(event.value))
        elif event.select.id == "target-select" and event.value != Select.BLANK:
            new_tid = str(event.value)
            if self.is_switching_target or self.is_switching_mode or self.is_probe_running:
                try:
                    sel = self.query_one("#target-select", Select)
                    if sel.value != self.active_target_id:
                        with sel.prevent(Select.Changed):
                            sel.value = self.active_target_id
                except Exception:
                    pass
                self.notify("Gateway is busy, please wait a moment", severity="warning")
                return
            if new_tid != self.active_target_id:
                self.active_target_id = new_tid
                self.last_burst_data = None
                self._follow_active("target")
                self._readiness_seq += 1
                switch_seq = self._readiness_seq
                self.begin_mode_verification(switch_seq, new_tid)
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
                if prof.target_id == "Website":
                    notice = f"Website target selected — enter a URL in the address bar ({prof.gateway_url})"
                    self.notify(notice)
                    self._set_status_message(notice)
                    return
                self.is_switching_target = True
                self._set_dispatch_buttons_enabled(False)
                self._set_status_message(f"Switching target to {new_tid} (reloading gateway)...")
                self._switch_target_worker(prof)

    def _transition_state(self, target_state: str) -> None:
        if target_state not in STATES:
            return
        if self.is_probe_running or self.is_switching_mode:
            try:
                sel = self.query_one("#state-select", Select)
                if sel.value != self.active_state:
                    with sel.prevent(Select.Changed):
                        sel.value = self.active_state
            except Exception:
                pass
            self.notify("Cannot switch mode while probe is running", severity="warning")
            return

        if target_state == self.active_state:
            return

        self._user_set_state = True
        prof = load_target_profile(self.active_target_id)

        if prof.target_id == "Website":
            self._apply_unified_state(target_state, update_status_bar=True)
            notice = f"Website: {target_state} ({prof.gateway_url})"
            self.notify(notice)
            self._set_status_message(notice)
            return

        if target_state == "Direct-to-App":
            self._apply_unified_state("Direct-to-App", update_status_bar=True)
            direct_url = prof.direct_url or DIRECT_URL
            notice = f"Mode: Direct-to-App ({direct_url})"
            self.notify(notice)
            self._set_status_message(notice)
            return

        if target_state == self.live_gateway_mode:
            self._apply_unified_state(target_state, update_status_bar=True)
            notice = f"Mode: {target_state} ({prof.gateway_url})"
            self.notify(notice)
            self._set_status_message(notice)
            return

        prev_state = self.active_state
        self.is_switching_mode = True
        try:
            btn = self.query_one("#btn-toggle-mode", Button)
            btn.label = "Switching"
            btn.disabled = True
            self.query_one("#state-select", Select).disabled = True
        except Exception:
            pass
        self._set_status_message(f"Switching mode to {target_state}")
        self._toggle_mode_worker(target_state, prev_state)

    def _sync_url_input(self) -> None:
        prof = load_target_profile(self.active_target_id)
        if prof.target_id == "Website":
            base = prof.gateway_url
        else:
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
        route_url = (
            prof.gateway_url
            if prof.target_id == "Website"
            else ((prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url)
        )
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

    def _set_status_badge(self, text: str, css_class: str) -> None:
        badge = self.query_one("#resp-status-badge", Label)
        badge.update(text)
        badge.remove_class(*BADGE_CLASSES)
        badge.add_class(css_class)

    def _update_response_badges(self, ev: Dict[str, Any]) -> None:
        st_code = safe_str(ev.get("client_status", "Not executed"))
        in_thresh = ev.get("inbound_threshold") or self._get_policy_defaults()[0]
        reset_val = ev.get("reset_latency_s")
        reset_str = f"Reset: {safe_str(reset_val)}s" if reset_val not in (None, "", "--") else "Reset: --"
        score_str = f"Score: {score_text(dict(ev, inbound_threshold=in_thresh))}"
        if ev.get("state") == "Direct-to-App" and not ev.get("correlation_id"):
            action_str = "Route: Direct"
        else:
            action_str = f"Action: {safe_str(ev.get('disruptive_action', '--'))}"
        try:
            self._set_status_badge(st_code.upper(), status_badge_class(st_code))
            self.query_one("#resp-latency-badge", Label).update(reset_str)
            self.query_one("#resp-action-badge", Label).update(action_str)
            self.query_one("#resp-score-badge", Label).update(score_str)
            self.query_one("#resp-verdict-badge", Label).update(f"Verdict: {safe_str(ev.get('verdict', '--'))}")
        except Exception:
            pass

    def _refresh_response_tabs(self) -> None:
        try:
            self.query_one("#resp-probe-view", Static).update(build_three_tier_inspector(self.last_evidence))
        except Exception:
            pass
        self._refresh_logs()

    def _log_choices(self, name: str) -> List[tuple[str, str]]:
        if name == "target":
            known = dict.fromkeys(builtin_targets())
            known.update(dict.fromkeys(str(r["target"]) for r in self.run_history if r.get("target")))
            return [("This app", ACTIVE), ("All apps", ALL)] + [(t, t) for t in known]
        if name == "run":
            unknown = sum(1 for r in self.run_history if not run_of(r))
            fixed = [("This run", ACTIVE), ("All runs", ALL), (f"Old session ({unknown})", LEGACY_RUN)]
            return fixed + [c for c in list_runs(self.run_history) if c[1] != SESSION_RUN_ID]
        return {"mode": MODE_CHOICES, "http": HTTP_CHOICES, "time": TIME_CHOICES}[name]

    def _sync_log_choices(self) -> None:
        """Rebuild the target and run lists. Keep the choice unless its rows were cleared."""
        for name in ("target", "run"):
            choices = self._log_choices(name)
            if self.log_scope[name] not in {value for _, value in choices}:
                self.log_scope[name] = ACTIVE
            try:
                sel = self.query_one(f"#log-{name}", Select)
                with sel.prevent(Select.Changed):
                    sel.set_options(choices)
                    sel.value = self.log_scope[name]
            except Exception:
                pass

    def _set_log_scope(self, name: str, value: str) -> None:
        if self.log_scope[name] == value:
            return
        self.log_scope[name] = value
        if name in ("target", "run"):
            self._log_epoch += 1
        self._refresh_logs(latest=True)

    def _follow_active(self, name: str) -> None:
        """The active target or mode changed. Only an explicit All stays wider than it."""
        if name == "target":
            self._log_epoch += 1
        if self.log_scope[name] not in (ACTIVE, ALL):
            self.log_scope[name] = ACTIVE
            try:
                sel = self.query_one(f"#log-{name}", Select)
                with sel.prevent(Select.Changed):
                    sel.value = ACTIVE
            except Exception:
                pass
        self._refresh_logs(latest=True)

    def _is_logs_tab_active(self) -> bool:
        try:
            return self.query_one("#response-tabs", TabbedContent).active == "tab-resp-logs"
        except Exception:
            return False

    def _refresh_logs(self, latest: bool = False) -> None:
        """Redraw the paginated table, or hold it still while the operator is reading further down."""
        try:
            scroll = self.query_one("#resp-logs-scroll", VerticalScroll)
            view = self.query_one("#resp-logs-view", Static)
        except Exception:
            return
        rows = _rows_in_scope(self)
        if latest or scroll.scroll_y <= 0:
            self._log_shown = rows
            if latest:
                self._log_rendered_limit = self._log_page_size
            if self._is_logs_tab_active():
                view.update(self._render_logs_view(self._log_shown))
                self._logs_dirty = False
            else:
                self._logs_dirty = True
            if latest:
                scroll.scroll_home(animate=False)
        shown_count = min(len(self._log_shown), self._log_rendered_limit)
        text = f"{len(rows)} of {len(self.run_history)} rows (showing {shown_count}): {_describe_scope(self)}"
        if rows is self._log_shown:
            held = False
            new = 0
        else:
            new = count_new(self._log_shown, rows)
            held = rows != self._log_shown
        if held:
            text = f"PAUSED, {new} new / {text}" if new else f"PAUSED, rows updated / {text}"
        self.query_one("#log-scope-text", Static).update(Text(text, no_wrap=True, overflow="ellipsis"))
        self.query_one("#btn-log-latest", Button).display = held
        try:
            more_btn = self.query_one("#btn-log-more", Button)
            remaining = max(0, len(self._log_shown) - self._log_rendered_limit)
            more_btn.display = remaining > 0
            if remaining > 0:
                step = min(self._log_page_size, remaining)
                more_btn.label = f"Load more (+{step})"
        except Exception:
            pass
        self._update_export_button_label(matched=len(rows))

    def _load_more_logs(self) -> None:
        """Extends the rendered page over the pinned snapshot without duplicating or shifting scope."""
        if len(self._log_shown) <= self._log_rendered_limit:
            return
        self._log_rendered_limit = min(len(self._log_shown), self._log_rendered_limit + self._log_page_size)
        try:
            self.query_one("#resp-logs-view", Static).update(self._render_logs_view(self._log_shown))
            self._logs_dirty = False
        except Exception:
            pass
        shown_count = min(len(self._log_shown), self._log_rendered_limit)
        rows = _rows_in_scope(self)
        text = f"{len(rows)} of {len(self.run_history)} rows (showing {shown_count}): {_describe_scope(self)}"
        new = count_new(self._log_shown, rows)
        held = rows != self._log_shown
        if held:
            text = f"PAUSED, {new} new / {text}" if new else f"PAUSED, rows updated / {text}"
        try:
            self.query_one("#log-scope-text", Static).update(Text(text, no_wrap=True, overflow="ellipsis"))
            more_btn = self.query_one("#btn-log-more", Button)
            remaining = max(0, len(self._log_shown) - self._log_rendered_limit)
            more_btn.display = remaining > 0
            if remaining > 0:
                more_btn.label = f"Load more (+{min(self._log_page_size, remaining)})"
        except Exception:
            pass

    def _select_rows(self) -> Selection:
        """Fix the matching rows now. Requests logged later do not join an export or a delete."""
        chosen = _log_filter(self)
        rows = [dict(r) for r in filter_rows(self.run_history, chosen)]
        return Selection(rows, len(self.run_history), filter_record(chosen))

    def _on_log_scrolled(self, scroll_y: float) -> None:
        if scroll_y <= 0 and _rows_in_scope(self) != self._log_shown:
            self._refresh_logs()

    @staticmethod
    def _order_logs_stable(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Deterministic newest-first ordering by (timestamp, correlation_id) for stable paging."""
        return sorted(
            rows,
            key=lambda r: (str(r.get("timestamp") or ""), str(r.get("correlation_id") or "")),
            reverse=True,
        )

    def _render_logs_view(self, pinned_rows: Optional[List[Dict[str, Any]]] = None) -> Any:
        log_shown = getattr(self, "_log_shown", None)
        source_rows = log_shown if (pinned_rows is None and log_shown) else (
            pinned_rows if pinned_rows is not None else _rows_in_scope(self)
        )
        total = len(source_rows)
        if total == 0:
            empty_t = Table(box=DEFAULT_BOX, expand=True)
            empty_t.add_column("Logs", style="dim")
            if self.run_history:
                empty_t.add_row(f"0 of {len(self.run_history)} rows match: {safe_str(_describe_scope(self))}.")
                empty_t.add_row("Click Send or Burst, or widen a filter above. Old rows are under Run: Old session.")
            else:
                empty_t.add_row("No requests logged. Click Send or Burst.")
            return Group(Panel(empty_t, title="[bold]SESSION LOGS[/bold]", box=DEFAULT_BOX))

        in_thresh, _ = self._get_policy_defaults()
        m = compute_session_metrics(source_rows, inbound_threshold=in_thresh)

        ordered = PostingStudioView._order_logs_stable(source_rows)
        render_limit = getattr(self, "_log_rendered_limit", LOG_PAGE_SIZE)
        page = [snapshot(r) for r in ordered[:render_limit]]
        shown_count = len(page)

        stats_t = Table(box=DEFAULT_BOX, expand=True, show_header=True)
        stats_t.add_column("Metric", style="bold cyan", width=26)
        stats_t.add_column("Value", style="bold white")
        stats_t.add_row("Rows In View", f"{m['total']} of {len(self.run_history)} logged (rendered {shown_count})")
        stats_t.add_row("HTTP 403", f"[bright_cyan]{m['c_403']} ({m['pct_403']:.1f}%)[/bright_cyan]")
        stats_t.add_row("HTTP 200 (WAF Flagged)", f"[bright_yellow]{m['http_200_flagged']}[/bright_yellow]")
        stats_t.add_row("HTTP 200 (WAF Unflagged)", f"[bright_magenta]{m['http_200_waf_unflagged']}[/bright_magenta]")
        stats_t.add_row("HTTP 200 (Direct)", f"[bright_cyan]{m['http_200_direct']}[/bright_cyan]")
        stats_t.add_row("Other / Error", f"[bright_magenta]{m['c_other']} ({m['pct_other']:.1f}%)[/bright_magenta]")
        for name, value in evidence_summary(m):
            stats_t.add_row(name, value)
        if m["top_rules"]:
            top_rule_text = ", ".join(f"{rid} ({cnt})" for rid, cnt in m["top_rules"][:3])
            stats_t.add_row("Top CRS Rules", safe_str(top_rule_text))
        stats_t.add_row(
            "Severity Levels",
            severity_legend(m["threshold_label"], has_website=any(r.get("target") == "Website" for r in source_rows)),
        )

        log_t = Table(
            box=DEFAULT_BOX,
            expand=True,
            padding=(0, 1),
            title=f"Newest first (showing {shown_count} of {total} rows in view)",
        )
        log_t.add_column("#", width=4, justify="right", no_wrap=True)
        log_t.add_column("Time", style="dim", width=8, no_wrap=True)
        log_t.add_column("State", width=10, no_wrap=True)
        log_t.add_column("Case", style="bold cyan", no_wrap=True, overflow="ellipsis")
        log_t.add_column("HTTP", width=4, justify="right", no_wrap=True)
        log_t.add_column("ms", width=7, justify="right", no_wrap=True)
        log_t.add_column("Action", width=7, no_wrap=True)
        log_t.add_column("Audit", width=12, no_wrap=True)
        log_t.add_column("Score / limit", width=14, no_wrap=True)
        log_t.add_column("Severity", width=10, justify="center", no_wrap=True)

        for offset, r in enumerate(page):
            idx = total - offset
            ts_raw = str(r.get("timestamp") or "")
            ts_short = ts_raw.split(" ")[-1] if " " in ts_raw else ts_raw
            code_str = str(r.get("status_code", ""))
            code_styled = (
                f"[bright_cyan]{code_str}[/]"
                if code_str == "403"
                else (f"[bright_green]{code_str}[/]" if code_str == "200" else f"[bright_magenta]{code_str or 'ERR'}[/]")
            )
            lat_val = r.get("latency_ms")
            sev_styled = format_severity(r, in_thresh)

            st_full = str(r.get("state", ""))
            st_disp = STATE_SHORT.get(st_full, st_full)
            log_t.add_row(
                str(idx),
                safe_str(ts_short),
                safe_str(st_disp),
                safe_str(r.get("case_id", "")),
                code_styled,
                safe_str(f"{lat_val}" if lat_val not in ("", None) else "-"),
                safe_str(r.get("waf_action", "") or "-"),
                r["audit_status"], score_text(r), sev_styled,
            )

        return _CachedRichRenderable(
            Group(
                Panel(stats_t, title="[bold]SUMMARY[/bold]", box=DEFAULT_BOX),
                Panel(latency_table(m["latency"]), title="[bold]LATENCY (ms)[/bold]", box=DEFAULT_BOX),
                Panel(log_t, title="[bold]REQUEST LOGS[/bold]", box=DEFAULT_BOX),
            )
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "send-button":
            self.action_send_probe()
        elif bid in ("burst-button", "btn-run-burst"):
            self.action_run_burst()
        elif bid == "btn-log-latest":
            self._refresh_logs(latest=True)
        elif bid == "btn-log-more":
            self._load_more_logs()
        elif bid == "btn-clear-logs":
            self.action_clear_logs()
        elif bid == "btn-export-report":
            self.export_report_results()
        elif bid == "btn-toggle-mode":
            self.action_toggle_mode()
        elif bid == "btn-fast-reset":
            self.action_fast_reset()

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        if getattr(event.pane, "id", "") == "tab-resp-logs" and self._logs_dirty:
            self._refresh_logs()
        if not self._mounted:
            return
        try:
            event.pane.query_one(VerticalScroll).focus()
        except Exception:
            pass

    def action_clear_logs(self) -> None:
        chosen = self._select_rows()
        count = len(chosen.rows)
        if not count:
            self.notify(f"No rows match: {_describe_scope(self)}", severity="warning")
            return
        self.app.push_screen(
            ConfirmScreen(
                f"Delete {count} of {chosen.total} log rows?\n\nScope: {_describe_scope(self)}\n"
                f"{chosen.total - count} other rows stay. This cannot be undone.",
                f"Delete {count}",
            ),
            lambda sure: self._finish_clear(chosen, bool(sure)),
        )

    def _finish_clear(self, chosen: Selection, sure: bool) -> None:
        if not sure:
            self._set_status_message("Nothing deleted")
            return
        removed = clear_session_logs(chosen.rows)
        self.last_burst_data = None
        self._reload_history()
        self._refresh_response_tabs()
        self._refresh_logs(latest=True)
        msg = f"Deleted {removed} log rows, {len(self.run_history)} left"
        self.notify(msg)
        self._set_status_message(msg)

    def export_csv_results(self) -> None:
        self.export_report_results()

    def export_report_results(self) -> None:
        if self.is_exporting:
            return
        chosen = self._select_rows()
        if not chosen.rows:
            msg = f"Nothing to export, no rows match: {_describe_scope(self)}"
            self.notify(msg, severity="warning")
            self._set_status_message(msg)
            return
        self.is_exporting = True
        try:
            btn = self.query_one("#btn-export-report", Button)
            btn.label = "Exporting..."
            btn.disabled = True
        except Exception:
            pass
        self._set_status_message("Generating CSV/PDF report...")
        waiting = sum(1 for r in chosen.rows if r.get("audit_status") in RETRY)
        if waiting:
            self.notify(f"{waiting} of {len(chosen.rows)} rows have no audit record. Their WAF score is missing in this file.",
                        severity="warning", timeout=8)
        self._export_report_worker(chosen)

    @work(thread=True)
    def _export_report_worker(self, chosen: Selection) -> None:
        csv_path, count = export_session_csv(selection=chosen, review_legacy=True)
        if not csv_path or count == 0:
            self.app.call_from_thread(
                self._finish_export_report,
                "",
                "",
                0,
                False,
                "No rows in current session to export",
                None,
            )
            return

        try:
            from cli.report_pdf import generate_pdf_report, open_pdf_safely

            pdf_out = Path(csv_path).with_suffix(".pdf")
            pdf_path = str(generate_pdf_report(csv_path, pdf_path=pdf_out))
            opened, open_reason = open_pdf_safely(
                pdf_path,
                allow_open=not self.app.is_headless,
            )
            self.app.call_from_thread(
                self._finish_export_report,
                csv_path,
                pdf_path,
                count,
                opened,
                open_reason,
                None,
            )
        except Exception as exc:
            self.app.call_from_thread(
                self._finish_export_report,
                csv_path,
                "",
                count,
                False,
                "",
                str(exc),
            )

    def _finish_export_report(
        self,
        csv_path: str,
        pdf_path: str,
        count: int,
        opened: bool,
        open_reason: str,
        err: Optional[str],
    ) -> None:
        self.is_exporting = False
        try:
            btn = self.query_one("#btn-export-report", Button)
            btn.disabled = False
            self._update_export_button_label()
        except Exception:
            pass

        if count == 0 and not err:
            msg = "No rows in current session to export"
            self.notify(msg, severity="warning")
            self._set_status_message(msg)
            return

        if err:
            csv_rel = os.path.relpath(csv_path, REPO_ROOT) if csv_path else ""
            msg = f"Report export failed ({err[:100]})"
            if csv_rel:
                msg = f"{msg} | CSV: {csv_rel}"
            self.notify(msg, severity="error", timeout=8)
            self._set_status_message(msg)
            return

        pdf_rel = os.path.relpath(pdf_path, REPO_ROOT)
        csv_rel = os.path.relpath(csv_path, REPO_ROOT)
        viewer_note = "opened" if opened else (f"saved ({open_reason})" if open_reason else "saved")
        msg = f"Report ({count} filtered rows): {pdf_rel} [{viewer_note}]"
        self.notify(f"CSV: {csv_rel} | PDF: {pdf_rel}", timeout=8)
        self._set_status_message(msg)

    def action_send_probe(self) -> None:
        if self.is_probe_running:
            return
        if self.is_switching_mode or self.is_switching_target:
            self.notify("Gateway is reloading, please wait a moment", severity="warning")
            return
        if not self._is_mode_action_allowed():
            msg = f"WAF mode is {self.mode_verification_state} — Send locked until mode is verified"
            self.notify(msg, severity="warning")
            self._set_status_message(msg)
            return
        self.is_probe_running = True
        btn = self.query_one("#send-button", Button)
        btn.label = "Sending"
        btn.disabled = True
        self._set_status_badge("SENDING", "status-waiting")

        prof = load_target_profile(self.active_target_id)
        fallback_base = (
            prof.gateway_url
            if prof.target_id == "Website"
            else ((prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url)
        )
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

        in_thresh, rev = self._get_policy_defaults()
        self._dispatch_probe_worker(
            live_url,
            live_case,
            self.active_state,
            self.active_target_id,
            in_thresh,
            rev,
        )

    @work(thread=True)
    def _dispatch_probe_worker(
        self,
        full_or_base_url: str,
        case: Dict[str, Any],
        state: str,
        target_id: str,
        inbound_threshold: int = 5,
        config_revision: str = "C0",
    ) -> None:
        cid = case.get("case_id", "PROBE")
        correlation_id = str(uuid.uuid4())
        prof = load_target_profile(target_id)
        is_website = prof.target_id == "Website"
        is_waf = state != "Direct-to-App" and not is_website
        adapter = get_oracle_adapter(prof)

        try:
            normalized_url = normalize_target_url(full_or_base_url)
            full_or_base_url = normalized_url
            parsed = urlsplit(full_or_base_url.strip())
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            endpoint = parsed.path or case.get("endpoint", "/")
            if parsed.query:
                endpoint = f"{endpoint}?{parsed.query}"
            case = dict(case, endpoint=endpoint)
        except ValueError as scope_err:
            ev = self._make_default_evidence(case, state)
            ev.update(
                inbound_threshold=inbound_threshold,
                config_revision=config_revision,
                validity="E_SCOPE",
                verdict="INVALID",
                oracle_observation=str(scope_err),
            )
            self.app.call_from_thread(self._finish_probe_dispatch, ev, None)
            return

        if is_waf:
            gw_alive = False
            gw_health_path = prof.health_path or "/"
            gw_headers = {"Host": prof.host_header} if prof.host_header else None
            try:
                gr = requests.get(
                    f"{base_url}{gw_health_path}",
                    headers=gw_headers,
                    timeout=2.5,
                    allow_redirects=False,
                )
                gw_alive = gr.status_code < 500
            except requests.RequestException:
                gw_alive = False
            if not gw_alive:
                self.app.call_from_thread(
                    self._abort_dispatch_offline,
                    f"WAF gateway ({base_url}) reloading or offline — retry in a few seconds",
                )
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
                elif prof.target_id == "juiceshop" and hasattr(adapter, "verify_fixture"):
                    ok_rst, rst_reason = adapter.verify_fixture(direct_for_reset)
                    reset_lat = round(time.monotonic() - t0, 3)
                    if not ok_rst:
                        hint = START_HINTS.get(prof.target_id, "")
                        raise ValueError(f"{rst_reason} ({hint})" if hint else rst_reason)
                else:
                    ok_rst, rst_reason = adapter.reset_and_verify(direct_for_reset)
                    reset_lat = round(time.monotonic() - t0, 3)
                    if not ok_rst:
                        hint = START_HINTS.get(prof.target_id, "")
                        raise ValueError(f"{rst_reason} ({hint})" if hint else rst_reason)
            except Exception as rst_err:
                ev = self._make_default_evidence(case, state)
                ev.update(
                    inbound_threshold=inbound_threshold,
                    config_revision=config_revision,
                    validity="E_FIXTURE",
                    verdict="INVALID",
                    oracle_observation=str(rst_err),
                )
                self.app.call_from_thread(self._finish_probe_dispatch, ev, None)
                return

        req_mgr = RequestManager()
        try:
            client_res = req_mgr.send_request(
                base_url,
                case,
                correlation_id,
                host_header=None if is_website else prof.host_header,
            )
        except Exception as req_err:
            client_res = {"success": False, "status_code": None, "latency_ms": None, "error": str(req_err)}

        label_val = str(case.get("label") or "unknown").lower()
        status_code = client_res.get("status_code")
        waf_data: Dict[str, Any] = {
            "found": False,
            "matched_rule_ids": [],
            "anomaly_score": None,
            "waf_http_code": None,
        }
        if is_waf:
            waf_data = find_waf_evidence(
                correlation_id,
                timeout=2.5,
                client_status=status_code,
                is_benign=(label_val in ("benign", "edge")),
                state=state,
                inbound_threshold=inbound_threshold,
            )

        try:
            oracle_res = (
                _evaluate_oracle(case, client_res, correlation_id)
                if prof.target_id == "lab_express"
                else adapter.evaluate(case, client_res, correlation_id)
            )
        except Exception:
            oracle_res = {"backend_effect": None, "observation": "Oracle failed"}

        backend_effect = oracle_res.get("backend_effect")
        latency_ms = client_res.get("latency_ms")
        lat_round = round(float(latency_ms), 2) if latency_ms is not None else None
        matched_rules = waf_data.get("matched_rule_ids") or []
        app_seen = False if is_website else seen_by_app(correlation_id, timeout=1.0, client_res=client_res)

        if label_val in ("malicious", "benign", "edge"):
            client_data = {
                "correlation_id": correlation_id,
                "label": label_val,
                "client_status": status_code,
                "validity": "VALID" if client_res.get("success") else "E_HEALTH",
                "invalid_reason": client_res.get("error"),
            }
            waf_ctx = (
                {
                    "correlation_id": waf_data.get("correlation_id"),
                    "found": bool(waf_data.get("found")),
                    "matched_rule_ids": matched_rules,
                    "inbound_score": waf_data.get("anomaly_score"),
                    "outbound_score": waf_data.get("outbound_score"),
                    "disruptive_action": waf_data.get("disruptive_action"),
                    "waf_engine_mode": waf_data.get("waf_engine_mode"),
                    "waf_http_code": waf_data.get("waf_http_code"),
                }
                if is_waf
                else None
            )
            oracle_data = {
                "backend_effect": backend_effect,
                "oracle_observation": oracle_res.get("observation"),
            }
            corr = correlate_event(
                client_data,
                waf_ctx,
                oracle_data,
                state,
                inbound_threshold=inbound_threshold,
            )
            validity_code = corr["validity"]
            verdict = corr["verdict"]
            metric_cell = corr["metric_cell"]
            baseline_key = (target_id, cid)
            if state == "Direct-to-App":
                if validity_code == "VALID" and verdict == "PASS":
                    self._failed_direct_baselines.discard(baseline_key)
                else:
                    self._failed_direct_baselines.add(baseline_key)
            elif is_waf and baseline_key in self._failed_direct_baselines and validity_code == "VALID":
                validity_code = "I_BASELINE_CONFLICT"
                verdict = "INCONCLUSIVE"
                metric_cell = None
        else:
            validity_code = "I_UNPAIRED" if client_res.get("success") else "E_HEALTH"
            verdict = "INCONCLUSIVE" if validity_code.startswith("I_") else "INVALID"
            metric_cell = None

        engine_mode = waf_data.get("waf_engine_mode")
        cfg_rev = f"{config_revision} ({engine_mode})" if (is_waf and engine_mode) else config_revision
        action_val = "unknown" if is_waf else "N/A"

        display_rules = [r for r in matched_rules if is_valid_detection_rule(r)] or matched_rules

        new_ev = {
            "case_id": cid,
            "run_id": SESSION_RUN_ID,
            "correlation_id": correlation_id,
            "state": state,
            "method": case.get("method", "POST"),
            "endpoint": case.get("endpoint", "/"),
            "request_sha256": client_res.get("request_sha256", "N/A"),
            "client_status": f"{status_code} ({lat_round} ms)" if lat_round is not None else str(status_code),
            "raw_payload": case.get("body") or case.get("endpoint", ""),
            "waf_txn_id": waf_data.get("waf_txn_id"),
            "label": case.get("label", "unknown"),
            "config_revision": cfg_rev,
            "matched_rule_ids": format_rule_list(display_rules),
            "inbound_score": waf_data.get("anomaly_score"),
            "inbound_threshold": inbound_threshold,
            "disruptive_action": action_val,
            "interrupt_phase": waf_data.get("interrupt_phase"),
            "audit_ref": waf_data.get("raw_log_ref"),
            "root_rule_id": waf_data.get("root_rule_id"),
            "root_rule_name": waf_data.get("root_rule_name"),
            "waf_matched_variable": waf_data.get("waf_matched_variable"),
            "waf_payload_snippet": waf_data.get("waf_payload_snippet"),
            "app_received": "Observed" if app_seen else "Unknown",
            "oracle_target": case.get("family", "Unknown"),
            "oracle_observation": oracle_res.get("observation"),
            "backend_effect": backend_effect,
            "reset_latency_s": str(reset_lat),
            "validity": validity_code,
            "verdict": verdict,
            "metric_cell": metric_cell,
        }
        clean_probe_rules = [str(r) for r in matched_rules if is_valid_detection_rule(r)]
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
            "waf_action": action_val,
            "anomaly_score": waf_data.get("anomaly_score") if waf_data.get("anomaly_score") is not None else "",
            "matched_rules": ";".join(clean_probe_rules),
            "backend_effect": "" if backend_effect is None else str(backend_effect),
            "correlation_id": correlation_id,
        }
        log_row.update(validity=validity_code, verdict=verdict, metric_cell=metric_cell,
                       reason=(corr.get("invalid_reason") if label_val in ("malicious", "benign", "edge") else None)
                       or validity_code)
        log_row = probe_row(log_row, waf_data, limits(inbound_threshold))
        new_ev.update({k: log_row.get(k) for k in ("target", "inbound_score", "outbound_score", "score_source",
                      "outbound_threshold", "audit_status", "validity", "verdict", "metric_cell")})
        new_ev["disruptive_action"] = log_row["waf_action"]
        self.app.call_from_thread(self._finish_probe_dispatch, new_ev, log_row)

    def _finish_probe_dispatch(self, ev: Dict[str, Any], log_row: Optional[Dict[str, Any]]) -> None:
        self.is_probe_running = False
        btn = self.query_one("#send-button", Button)
        btn.label = "Send"
        btn.disabled = False

        self.last_evidence = ev
        self.last_burst_data = None
        if log_row:
            append_session_rows([log_row])
            self._reload_history()
            self._schedule_audit_refresh()
        self._update_response_badges(ev)
        self._refresh_response_tabs()
        try:
            self.query_one("#response-tabs", TabbedContent).active = "tab-resp-probe"
        except Exception:
            pass

    def action_toggle_mode(self) -> None:
        idx = STATES.index(self.active_state) if self.active_state in STATES else 0
        next_state = STATES[(idx + 1) % len(STATES)]
        self._transition_state(next_state)

    @work(thread=True)
    def _toggle_mode_worker(self, target_mode: str, prev_state: str) -> None:
        ok, msg = set_waf_mode("On" if target_mode == "Blocking" else "DetectionOnly")
        self.app.call_from_thread(self._finish_mode_toggle, target_mode, prev_state, ok, msg)

    def _finish_mode_toggle(self, new_mode: str, prev_state: str, ok: bool, msg: str) -> None:
        self.is_switching_mode = False
        if ok:
            self.live_gateway_mode = new_mode
            self.mode_verification_state = "verified"
            self._mode_verified_target = self.active_target_id
            self._mode_verified_revision = self._get_policy_defaults()[1]
            self._mode_error_reason = ""
            self._apply_unified_state(new_mode, update_status_bar=True)
            notice = f"Mode: {new_mode}"
            self.notify(notice)
            self._set_status_message(notice)
        else:
            self._apply_unified_state(prev_state, update_status_bar=True)
            err = _format_docker_error("Mode switch failed", msg)
            self.notify(err, severity="error", timeout=8)
            self._set_status_message(err)

    @work(thread=True, group="target-switch", exclusive=True)
    def _switch_target_worker(self, prof) -> None:
        seq = self._readiness_seq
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
                seq,
            )
            return
        chosen_profile = manager.resolve_profile_for_target(prof)
        ok, msg = configure_gateway(
            backend_host=prof.backend_host,
            backend_port=prof.backend_port,
            profile=chosen_profile,
        )
        self.app.call_from_thread(self._finish_target_switch, prof, ok, msg, seq)

    def _set_dispatch_buttons_enabled(self, enabled: bool) -> None:
        dispatch_ok = enabled and self._is_mode_action_allowed()
        for bid in ("#send-button", "#burst-button", "#btn-run-burst"):
            try:
                self.query_one(bid, Button).disabled = not dispatch_ok
            except Exception:
                pass
        try:
            self.query_one("#btn-toggle-mode", Button).disabled = not enabled
        except Exception:
            pass
        for sid in ("#target-select", "#state-select"):
            try:
                self.query_one(sid, Select).disabled = not enabled
            except Exception:
                pass

    def _notify_target_offline(self, target_id: str, msg: str, seq: Optional[int] = None) -> None:
        if seq is not None and (seq != self._readiness_seq or target_id != self.active_target_id):
            return
        self.is_switching_target = False
        self.mode_verification_state = "unverified"
        self._mode_verified_target = None
        self._mode_error_reason = msg
        if not self.is_probe_running and not self.is_switching_mode:
            self._set_dispatch_buttons_enabled(True)
        self.notify(msg, severity="warning", timeout=8)
        self._set_status_message(msg)

    def _finish_target_switch(self, prof, ok: bool, msg: str, seq: Optional[int] = None) -> None:
        if seq is not None and (seq != self._readiness_seq or prof.target_id != self.active_target_id):
            return
        self.is_switching_target = False
        if not self.is_probe_running and not self.is_switching_mode:
            self._set_dispatch_buttons_enabled(True)
        if ok:
            notice = f"Upstream: {prof.backend_host}:{prof.backend_port}"
            self.notify(notice)
            self._set_status_message(notice)
            if hasattr(self.app, "refresh_telemetry_status"):
                self.app.refresh_telemetry_status(prof.target_id)
        else:
            self.mode_verification_state = "unverified"
            self._mode_verified_target = None
            self._mode_error_reason = msg
            self._sync_mode_lock_ui()
            err = _format_docker_error("Upstream switch failed", msg)
            self.notify(err, severity="warning", timeout=8)
            self._set_status_message(err)

    def action_fast_reset(self) -> None:
        if self.active_target_id == "Website":
            self.notify("Website target has no local fixtures to reset", severity="warning")
            return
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
            msg = f"Reset OK ({lat:.3f}s)"
            self._set_status_message(msg)
            self.notify(msg)
        else:
            msg = f"Reset failed: {reason[:100]}"
            self._set_status_message(msg)
            self.notify(msg, severity="warning")

    def _update_burst_badges(self, d: Dict[str, Any]) -> None:
        try:
            failed = d.get("c_failed", 0)
            self._set_status_badge(
                f"BURST {d.get('total')}" + (f", {failed} FAILED" if failed else ""),
                "status-error" if failed else "status-200",
            )
            self.query_one("#resp-latency-badge", Label).update(f"Avg: {d.get('avg_lat', 0.0)}ms")
            self.query_one("#resp-action-badge", Label).update(f"403: {d.get('c_403', 0)}")
            self.query_one("#resp-score-badge", Label).update(f"RPS: {d.get('rps', 0.0)}")
            if d.get("state") == "Direct-to-App":
                self.query_one("#resp-verdict-badge", Label).update(
                    f"Direct 200: {d.get('c_200', 0)}/{d.get('total', 0)}"
                )
            else:
                self.query_one("#resp-verdict-badge", Label).update(
                    f"Flagged: {d.get('flagged_ratio', 'N/A')}"
                )
        except Exception:
            pass

    def action_run_burst(self) -> None:
        if self.is_probe_running:
            return
        if self.is_switching_mode or self.is_switching_target:
            self.notify("Gateway is reloading, please wait a moment", severity="warning")
            return
        if not self._is_mode_action_allowed():
            msg = f"WAF mode is {self.mode_verification_state} — Burst locked until mode is verified"
            self.notify(msg, severity="warning")
            self._set_status_message(msg)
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

        self._set_status_badge("BURSTING", "status-waiting")
        self.query_one("#resp-verdict-badge", Label).update("50 parallel requests")

        prof = load_target_profile(self.active_target_id)
        is_website = prof.target_id == "Website"
        target_base = (
            prof.gateway_url
            if is_website
            else ((prof.direct_url or DIRECT_URL) if self.active_state == "Direct-to-App" else prof.gateway_url)
        )
        cases_snapshot = list(self.all_cases)
        in_thresh, _ = self._get_policy_defaults()
        self._dispatch_burst_worker(
            target_base,
            self.active_state,
            self.active_target_id,
            None if is_website else prof.host_header,
            cases_snapshot,
            in_thresh,
        )

    @work(thread=True)
    def _dispatch_burst_worker(
        self,
        base_url: str,
        state: str,
        target_id: str,
        host_header: str,
        cases_snapshot: List[Dict[str, Any]],
        inbound_threshold: int = 5,
    ) -> None:
        prof = load_target_profile(target_id)
        is_website = prof.target_id == "Website"
        if prof.direct_url and not is_website:
            try:
                r = requests.get(f"{prof.direct_url}{prof.health_path}", timeout=0.8, allow_redirects=False)
                alive = r.status_code < 500
            except Exception:
                alive = False
            if not alive:
                hint = START_HINTS.get(target_id, "sudo docker compose up -d")
                self.app.call_from_thread(
                    self._abort_dispatch_offline,
                    f"{target_id} offline ({hint})",
                )
                return

        malicious_cases = [c for c in cases_snapshot if c.get("label") == "malicious"] or list(cases_snapshot)
        if not malicious_cases:
            self.app.call_from_thread(
                self._abort_dispatch_offline,
                f"No cases loaded for {target_id}",
            )
            return

        is_waf = state != "Direct-to-App" and not is_website
        if is_waf:
            gw_alive = False
            gw_health_path = prof.health_path or "/"
            gw_headers = {"Host": prof.host_header} if prof.host_header else None
            try:
                gr = requests.get(
                    f"{base_url}{gw_health_path}",
                    headers=gw_headers,
                    timeout=2.5,
                    allow_redirects=False,
                )
                gw_alive = gr.status_code < 500
            except requests.RequestException:
                gw_alive = False
            if not gw_alive:
                self.app.call_from_thread(
                    self._abort_dispatch_offline,
                    f"WAF gateway ({base_url}) reloading or offline — retry in a few seconds",
                )
                return
        concurrency = 10
        total_requests = 50
        req_mgr = RequestManager()
        results: List[Dict[str, Any]] = []
        captured_limits = limits(inbound_threshold)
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
                    "waf_action": "unknown",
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
                    "waf_action": "unknown",
                    "anomaly_score": "",
                    "matched_rules": "",
                    "backend_effect": None, "reason": type(exc).__name__,
                    "correlation_id": corr_id,
                }

        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
            for f in concurrent.futures.as_completed([executor.submit(_task, i) for i in range(total_requests)]):
                results.append(f.result())

        t_total = time.monotonic() - t0
        results = reconcile([snapshot(r, captured_limits) for r in results], timeout=1.5)
        metrics = compute_session_metrics(results)
        latencies = [float(r["latency_ms"]) for r in results if r.get("latency_ms") not in ("", None)]
        burst_data = {
            "total": total_requests,
            "concurrency": concurrency,
            "duration": round(t_total, 3),
            "rps": round(total_requests / t_total, 1) if t_total > 0 else 0.0,
            "c_403": sum(1 for r in results if r.get("status_code") == 403),
            "c_200": sum(1 for r in results if r.get("status_code") == 200),
            "c_failed": sum(1 for r in results if not r.get("status_code") or int(r["status_code"]) >= 500),
            "audit_matched": metrics["audit_matched"],
            "flagged_ratio": metrics["flagged_ratio"],
            "ids": [r["correlation_id"] for r in results],
            "audit_flagged": metrics["waf_flagged"],
            "inbound_threshold": inbound_threshold,
            "avg_lat": round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
            "min_lat": round(min(latencies), 1) if latencies else 0.0,
            "max_lat": round(max(latencies), 1) if latencies else 0.0,
            "state": state,
            "target": target_id,
        }
        self.app.call_from_thread(self._finish_burst_dispatch, burst_data, results)

    def _abort_dispatch_offline(self, msg: str) -> None:
        self.is_probe_running = False
        try:
            btn = self.query_one("#burst-button", Button)
            btn.label = "Burst"
            btn.disabled = False
            self.query_one("#btn-run-burst", Button).disabled = False
            send_btn = self.query_one("#send-button", Button)
            send_btn.label = "Send"
            send_btn.disabled = False
            self._set_status_badge("OFFLINE", "status-error")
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
        self._schedule_audit_refresh()
        self._update_burst_badges(data)
        self._refresh_response_tabs()
        try:
            self.query_one("#response-tabs", TabbedContent).active = "tab-resp-logs"
        except Exception:
            pass
        if data.get("state") == "Direct-to-App":
            self._set_status_message(f"Burst done: {data['total']} reqs (Direct 200: {data['c_200']})")
        else:
            self._set_status_message(
                f"Burst done: {data['total']} reqs, flagged {data['flagged_ratio']}"
            )


StudioView = PostingStudioView
