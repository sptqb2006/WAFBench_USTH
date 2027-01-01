"""View 3: Local QA (Benign HAR Replay, 4-Tier Ablation)."""

from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

from runner.csv_utils import read_csv_records
import requests
from rich.align import Align
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Label, Select, Static, TabbedContent, TabPane

from cli.ui.db_client import fetch_events_and_config
from cli.ui.renderables import render_ascii_donut_chart
from cli.ui.sanitizers import safe_str
from cli.ui.theme import DEFAULT_BOX
from runner.ablation import compute_four_tier_ablation
from runner.benign_replay import replay_benign_capture
from runner.targets.schema import builtin_targets
from runner.targets.sync import sync_exploitable_malicious

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BENIGN_HAR = REPO_ROOT / "corpus" / "benign_har" / "realistic_dev_browsing.har"


class LocalQAAblationView(Container):
    """View 3: Benign HAR Replay, 4-Tier Ablation."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.active_target_id: str = "lab_express"
        self.target_online: Optional[bool] = None
        self.last_replay_summary: Optional[Dict[str, Any]] = None
        self.last_ablation_rows: List[Dict[str, Any]] = []
        self.ablation_source_label: str = "No batch loaded"
        self.donut_counts: Dict[str, int] = {"TP": 0, "FN": 0, "TN": 0, "FP": 0}
        self._is_busy: bool = False
        self._has_activated: bool = False
        self._case_count_cache: Dict[str, int] = {}
        self.cancelled_loads: int = 0

    def compose(self) -> ComposeResult:
        target_ids = list(builtin_targets().keys())
        with Horizontal(id="qa-main-split"):
            with Vertical(id="qa-sidebar"):
                yield Label("LOCAL QA", id="qa-sidebar-title")
                yield Select.from_values(
                    target_ids,
                    value=self.active_target_id,
                    prompt="Target",
                    allow_blank=False,
                    id="qa-target-select",
                )
                yield Static(self._render_target_card(), id="qa-target-card")
                with Vertical(id="qa-actions"):
                    yield Button("Replay HAR (20x)", id="qa-btn-replay")
                    yield Button("Load Ablation", id="qa-btn-ablation")
                    yield Button("Sync Malicious", id="qa-btn-sync")

            with Vertical(id="qa-workspace"):
                yield Label(
                    "Status: Ready | Local targets + Website",
                    id="qa-status-banner",
                )
                with TabbedContent(id="qa-tabs"):
                    with TabPane("Replay", id="qa-tab-replay"):
                        with VerticalScroll(classes="evidence-scroll-container"):
                            yield Static(self._render_replay_panel(), id="qa-replay-panel")
                    with TabPane("Ablation", id="qa-tab-ablation"):
                        with VerticalScroll(classes="evidence-scroll-container"):
                            yield Static(self._render_ablation_panel(), id="qa-ablation-panel")

    def on_mount(self) -> None:
        # Lazy-load: do not probe target health or scan corpus until View 3 is opened (G5.3-S1).
        pass

    def on_view_activated(self) -> None:
        if not self._has_activated:
            self._has_activated = True
            self.refresh_data()

    def on_view_deactivated(self) -> None:
        try:
            workers = getattr(self.app, "workers", None)
            if workers is not None:
                for grp in ("qa-health", "qa-ablation"):
                    cancelled = workers.cancel_group(self, grp)
                    if cancelled:
                        self.cancelled_loads += len(cancelled)
        except Exception:
            pass

    def refresh_data(self) -> None:
        self._has_activated = True
        self.target_online = None
        try:
            self.query_one("#qa-target-card", Static).update(self._render_target_card())
        except Exception:
            pass
        self._check_target_health_worker(self.active_target_id)

    def _render_target_card(self) -> Panel:
        prof = builtin_targets()[self.active_target_id]
        if self._has_activated:
            if self.active_target_id not in self._case_count_cache:
                c_path = prof.resolved_corpus_path()
                self._case_count_cache[self.active_target_id] = (
                    sum(1 for _ in c_path.rglob("*.json")) if c_path.exists() else 0
                )
            count_str = str(self._case_count_cache[self.active_target_id])
        else:
            count_str = "--"
        if self.target_online is True:
            state_txt = "[bold green]Online[/bold green]"
        elif self.target_online is False:
            state_txt = "[bold red]Offline[/bold red]"
        else:
            state_txt = "[dim]Checking[/dim]" if self._has_activated else "[dim]Open QA tab[/dim]"

        policy = getattr(self.app, "policy_meta", None) or {}
        live_mode = safe_str(policy.get("mode", "Unknown"))
        live_prof = safe_str(policy.get("profile") or policy.get("revision") or prof.c1_profile)

        t = Table(box=DEFAULT_BOX, expand=True, show_header=False)
        t.add_column("K", style="bold cyan", width=10)
        t.add_column("V", style="white")
        t.add_row("Target", safe_str(prof.target_id))
        t.add_row("Health", state_txt)
        t.add_row("WAF Mode", f"[bold yellow]{live_mode}[/bold yellow]")
        t.add_row("Profile", f"[bold cyan]{live_prof}[/bold cyan]")
        t.add_row("Evidence", safe_str(prof.evidence_mode))
        t.add_row("Direct", safe_str((prof.direct_url or "N/A").replace("http://", "")))
        t.add_row("Gateway", safe_str(prof.gateway_url.replace("http://", "")))
        t.add_row("Cases", count_str)
        return Panel(t, title="[bold]Target Profile[/bold]", box=DEFAULT_BOX)

    def _render_replay_panel(self) -> Panel:
        t = Table(title="Benign HAR Replay", box=DEFAULT_BOX, expand=True)
        t.add_column("Metric", style="bold cyan", width=24)
        t.add_column("Value", style="bold white")
        t.add_column("Notes", style="dim white")

        if not self.last_replay_summary:
            t.add_row("Status", "Not run", "Click Replay HAR (20x) to test false positives on 127.0.0.1:8080")
            return Panel(t, title="[bold]BENIGN REPLAY[/bold]", box=DEFAULT_BOX)

        s = self.last_replay_summary
        fpr_d = f"{s['detection_fpr_pct']}%" if s["detection_fpr_pct"] is not None else "N/A"
        fpr_b = f"{s['blocking_fpr_pct']}%" if s["blocking_fpr_pct"] is not None else "N/A"
        rules = ", ".join(f"{k}:{v}" for k, v in s["top_triggered_rules"].items()) or "None"
        eng_mode = safe_str(s.get("waf_engine_mode") or "Unknown")
        prof_lbl = safe_str(s.get("waf_profile") or "unknown")
        fpr_b_note = (
            "Blocking false positives"
            if s["blocking_fpr_pct"] is not None
            else f"Gateway ran in {eng_mode} (switch Mode to Blocking in Studio)"
        )
        t.add_row("Capture", safe_str(s["capture_file"]), safe_str(s["input_sha256"][:12]))
        t.add_row("Gateway", f"{eng_mode} | {prof_lbl}", "Live mode & profile during replay")
        t.add_row("Matched Audit", f"{s['evaluable_with_audit']} / {s['total_replayed']}", "Correlated by X-Request-ID")
        t.add_row("FPR_D", f"{fpr_d} ({s['fp_d']} / {s['tn_d']})", "DetectionOnly false positives")
        t.add_row("FPR_B", f"{fpr_b} ({s['fp_b']} / {s['tn_b']})", fpr_b_note)
        t.add_row("Unattributed 403", str(s["unattributed_403_count"]), "403 without WAF deny")
        t.add_row("Latency p50/p95/p99", f"{s['p50_ms']} / {s['p95_ms']} / {s['p99_ms']} ms", "Round-trip time")
        t.add_row("Top Rules", safe_str(rules), "Detection rules only (meta excluded)")
        return Panel(t, title="[bold]BENIGN REPLAY[/bold]", box=DEFAULT_BOX)

    def _render_ablation_panel(self) -> Panel:
        note = Text(f"Source: {self.ablation_source_label}", style="bold cyan")
        t = Table(title="4-Tier Ablation", box=DEFAULT_BOX, expand=True)
        t.add_column("Tier", style="bold cyan", no_wrap=True)
        t.add_column("Method", style="white")
        t.add_column("Eval", justify="right")
        t.add_column("DR %", justify="right")
        t.add_column("BR %", justify="right", style="bold yellow")
        t.add_column("FPR_B %", justify="right")
        t.add_column("Excl", justify="right")
        t.add_column("FN*", justify="right")
        t.add_column("Delta", justify="right", style="bold magenta")

        if not self.last_ablation_rows:
            t.add_row("PENDING", "Click Load Ablation after running a batch", "0", "N/A", "N/A", "N/A", "0", "0", "N/A")
            return Panel(Group(note, t), title="[bold]4-TIER ABLATION[/bold]", box=DEFAULT_BOX)

        for row in self.last_ablation_rows:
            dr_s = f"{row['detection_rate_pct']:.2f}%" if row["detection_rate_pct"] is not None else "N/A"
            br_s = f"{row['blocking_or_obr_pct']:.2f}%" if row["blocking_or_obr_pct"] is not None else "N/A"
            fpr_s = f"{row['fpr_blocking_pct']:.2f}%" if row["fpr_blocking_pct"] is not None else "N/A"
            inf_s = f"{row['br_inflation_vs_m3_pct']:+.2f}%" if row["br_inflation_vs_m3_pct"] is not None else "N/A"
            t.add_row(
                safe_str(row["evidence_tier"]),
                safe_str(row["methodology"]),
                str(row["evaluable_blocking"]),
                dr_s,
                br_s,
                fpr_s,
                str(row["unattributed_or_unresolved"]),
                str(row["fn_b_star_caught"]),
                inf_s,
            )

        body: Any = Group(note, t)
        if sum(self.donut_counts.values()) > 0:
            donut = render_ascii_donut_chart(
                [
                    ("TP", self.donut_counts["TP"], "bright_cyan", "*"),
                    ("FN", self.donut_counts["FN"], "bright_magenta", "*"),
                    ("TN", self.donut_counts["TN"], "bright_green", "*"),
                    ("FP", self.donut_counts["FP"], "bright_yellow", "*"),
                ],
                radius=9.0,
                r_inner=5.0,
                include_callouts=False,
            )
            body = Group(note, Align.center(donut), t)
        return Panel(body, title="[bold]4-TIER ABLATION[/bold]", box=DEFAULT_BOX)

    def _set_banner(self, text: str) -> None:
        try:
            self.query_one("#qa-status-banner", Label).update(text)
        except Exception:
            pass

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "qa-target-select" and event.value != Select.BLANK:
            tid = str(event.value)
            if tid != self.active_target_id:
                self.active_target_id = tid
                self.target_online = None
                try:
                    self.query_one("#qa-target-card", Static).update(self._render_target_card())
                except Exception:
                    pass
                self._check_target_health_worker(tid)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._is_busy:
            return
        if event.button.id == "qa-btn-replay":
            self._is_busy = True
            self._set_banner("Status: Replaying benign HAR against local gateway")
            self._run_replay_worker(self.active_target_id)
        elif event.button.id == "qa-btn-ablation":
            self._is_busy = True
            self._set_banner("Status: Loading ablation data")
            self._run_ablation_worker()
        elif event.button.id == "qa-btn-sync":
            manifest = sync_exploitable_malicious()
            msg = (
                f"Synced {manifest['case_count']} malicious samples across "
                f"{len(manifest['modes'])} states / {len(manifest['evidence_modes'])} modes"
            )
            self._set_banner(f"Status: {msg}")
            self.notify(msg)

    @work(thread=True, group="qa-health", exclusive=True)
    def _check_target_health_worker(self, tid: str) -> None:
        prof = builtin_targets()[tid]
        online = False
        probe_url = f"{prof.gateway_url}{prof.health_path}" if prof.target_id == "Website" else (
            f"{prof.direct_url}{prof.health_path}" if prof.direct_url else None
        )
        if probe_url:
            try:
                r = requests.get(probe_url, timeout=1.0, allow_redirects=False)
                online = r.status_code < 500
            except Exception:
                online = False
        self.app.call_from_thread(self._apply_target_health, tid, online)

    def _apply_target_health(self, tid: str, online: bool) -> None:
        if tid != self.active_target_id:
            return
        self.target_online = online
        try:
            self.query_one("#qa-target-card", Static).update(self._render_target_card())
        except Exception:
            pass

    @work(thread=True)
    def _run_replay_worker(self, tid: str) -> None:
        prof = builtin_targets()[tid]
        out_dir = REPO_ROOT / "runner" / "results" / "benign_replay" / uuid.uuid4().hex
        try:
            summary = replay_benign_capture(
                capture_path=DEFAULT_BENIGN_HAR,
                gateway_url=prof.gateway_url,
                host_header=prof.host_header,
                output_dir=out_dir,
                max_requests=20,
            )
            err = None
        except Exception as exc:
            summary = None
            err = str(exc)
        self.app.call_from_thread(self._finish_replay, summary, err)

    def _finish_replay(self, summary: Optional[Dict[str, Any]], err: Optional[str]) -> None:
        self._is_busy = False
        if err:
            self._set_banner(f"Status: Replay failed ({err[:100]})")
            return
        self.last_replay_summary = summary
        try:
            self.query_one("#qa-replay-panel", Static).update(self._render_replay_panel())
            self.query_one("#qa-tabs", TabbedContent).active = "qa-tab-replay"
        except Exception:
            pass
        if summary:
            self._set_banner(f"Status: Replay done ({summary['evaluable_with_audit']}/{summary['total_replayed']} matched)")

    @work(thread=True, group="qa-ablation", exclusive=True)
    def _run_ablation_worker(self) -> None:
        records: List[Dict[str, Any]] = []
        source_lbl = "No batch found"
        try:
            events, _, db_src = fetch_events_and_config(limit=10000)
            if events and db_src == "PostgreSQL event-db":
                records = events
                source_lbl = f"PostgreSQL event-db ({len(events)} rows)"
            else:
                results_dir = REPO_ROOT / "runner" / "results"
                csvs = sorted(results_dir.glob("*.csv")) if results_dir.is_dir() else []
                if csvs:
                    latest = csvs[-1]
                    csv_rows = read_csv_records(latest, empty_as_none=True)
                    if csv_rows and "state" in csv_rows[0] and "client_status" in csv_rows[0]:
                        records = csv_rows
                        source_lbl = latest.name
            ablation_rows = compute_four_tier_ablation(records) if records else []
        except Exception as exc:
            ablation_rows = []
            source_lbl = f"Error: {str(exc)[:80]}"
        self.app.call_from_thread(self._finish_ablation, ablation_rows, records, source_lbl)

    def _finish_ablation(self, rows: List[Dict[str, Any]], records: List[Dict[str, Any]], source_lbl: str) -> None:
        self._is_busy = False
        self.last_ablation_rows = rows
        self.ablation_source_label = source_lbl
        tp = sum(1 for r in records if r.get("metric_cell") == "TP_B")
        fn = sum(1 for r in records if r.get("metric_cell") in ("FN_B", "FN_B_STAR"))
        tn = sum(1 for r in records if r.get("metric_cell") == "TN_B")
        fp = sum(1 for r in records if r.get("metric_cell") == "FP_B")
        self.donut_counts = {"TP": tp, "FN": fn, "TN": tn, "FP": fp}
        try:
            self.query_one("#qa-ablation-panel", Static).update(self._render_ablation_panel())
            self.query_one("#qa-tabs", TabbedContent).active = "qa-tab-ablation"
        except Exception:
            pass
        self._set_banner(f"Status: {source_lbl}")
