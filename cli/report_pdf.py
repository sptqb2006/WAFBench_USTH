"""Standalone CSV-to-Python-to-PDF analytics report generator for WAFBench."""

from __future__ import annotations

import argparse
import html
import math
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from PIL import Image, ImageDraw, ImageFont

from cli.session import LATENCY_COLUMNS, LATENCY_LEGEND, compute_session_metrics, latency_rows, latency_warning
from cli.observation import inbound_flag, snapshot
from runner.csv_utils import is_missing, read_csv_records
from telemetry.export_snapshot import describe_csv

DEFAULT_INBOUND_THRESHOLD = 5
MAX_TIME_BUCKETS = 10
MAX_LABEL_LEN = 22

PALETTE = [
    "#5b7be9",
    "#c0395b",
    "#2a9d8f",
    "#7c4dff",
    "#d97706",
    "#0284c7",
    "#64748b",
    "#be185d",
]

OUTCOME_COLORS = {
    "HTTP 403": "#c0395b",
    "HTTP 200": "#2a9d8f",
    "WAF Flagged": "#7c4dff",
    "HTTP 200 (WAF Flagged)": "#7c4dff",
    "HTTP 200 (WAF Unflagged)": "#d97706",
    "HTTP 200 (Direct)": "#2a9d8f",
    "Other / Error": "#64748b",
}


def _clean_text(value: Any, default: str = "") -> str:
    if is_missing(value):
        return default
    if isinstance(value, float):
        if not math.isfinite(value):
            return default
        if value.is_integer():
            return str(int(value))
    text = str(value).strip()
    return text if text else default


def _to_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool) or is_missing(value):
        return None
    try:
        num = float(str(value).strip())
        if not math.isfinite(num):
            return None
        return int(round(num))
    except (TypeError, ValueError):
        return None


def _to_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool) or is_missing(value):
        return None
    try:
        num = float(str(value).strip())
        if not math.isfinite(num) or num < 0.0:
            return None
        return num
    except (TypeError, ValueError):
        return None


def _parse_rules(value: Any) -> List[str]:
    if is_missing(value):
        return []
    if isinstance(value, float):
        if not math.isfinite(value):
            return []
        raw = str(int(value)) if value.is_integer() else str(value)
    else:
        raw = str(value)
    parts: List[str] = []
    for chunk in raw.replace(",", ";").split(";"):
        token = chunk.strip()
        if token:
            parts.append(token)
    return parts


def _truncate(label: str, max_len: int = MAX_LABEL_LEN) -> str:
    text = label.strip()
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def _nice_ceil(val: float, steps: int = 4) -> int:
    if val <= 0:
        return steps
    raw_step = max(1.0, val / max(1, steps))
    mag = 10 ** math.floor(math.log10(raw_step))
    norm = raw_step / mag
    if norm <= 1.0:
        nice_step = 1.0 * mag
    elif norm <= 2.0:
        nice_step = 2.0 * mag
    elif norm <= 5.0:
        nice_step = 5.0 * mag
    else:
        nice_step = 10.0 * mag
    step_int = max(1, int(math.ceil(nice_step)))
    return step_int * steps


def _parse_timestamp(ts_str: str) -> Optional[datetime]:
    if not ts_str:
        return None
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1]
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M",
    ):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def _normalize_rows(raw_rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for rec in raw_rows:
        rec = snapshot(rec)
        ts_raw = _clean_text(rec.get("timestamp"))
        state = _clean_text(rec.get("state"), "Unknown")
        family = _clean_text(rec.get("family"), "Unknown")
        target = _clean_text(rec.get("target"), "lab_express")
        run_type = _clean_text(rec.get("run_type"), "probe")
        case_id = _clean_text(rec.get("case_id"), "-")
        label = _clean_text(rec.get("label"), "unknown")
        method = _clean_text(rec.get("method"), "-")
        endpoint = _clean_text(rec.get("endpoint"), "-")
        status_code = _to_int(rec.get("status_code"))
        latency_ms = _to_float(rec.get("latency_ms"))
        waf_action = _clean_text(rec.get("waf_action"), "-")
        anomaly_score = _to_int(rec.get("anomaly_score"))
        rules = _parse_rules(rec.get("matched_rules"))
        effect = _clean_text(rec.get("backend_effect")) or _clean_text(rec.get("oracle_effect"))
        corr_id = _clean_text(rec.get("correlation_id"))
        rows.append(
            {
                **rec,
                "timestamp": ts_raw,
                "dt": _parse_timestamp(ts_raw),
                "run_type": run_type,
                "target": target,
                "state": state,
                "case_id": case_id,
                "family": family,
                "label": label,
                "method": method,
                "endpoint": endpoint,
                "status_code": status_code,
                "latency_ms": latency_ms,
                "waf_action": waf_action,
                "anomaly_score": anomaly_score,
                "matched_rules": rules,
                "rules": rules,
                "backend_effect": effect,
                "correlation_id": corr_id,
            }
        )
    return rows


def _is_waf_flagged(row: Dict[str, Any], inbound_threshold: int) -> bool:
    return inbound_flag(row) is True


def _build_timeline_buckets(
    rows: List[Dict[str, Any]],
    inbound_threshold: int,
) -> Tuple[List[Dict[str, Any]], str, str]:
    """Builds up to MAX_TIME_BUCKETS timeline buckets with fallback to sequential windows."""
    total = len(rows)
    valid_dts = [r["dt"] for r in rows if r["dt"] is not None]
    distinct_ts_keys = {dt.strftime("%Y-%m-%d %H:%M:%S") for dt in valid_dts}

    if valid_dts:
        min_dt = min(valid_dts)
        max_dt = max(valid_dts)
        if min_dt == max_dt:
            time_window = min_dt.strftime("%Y-%m-%d %H:%M:%S")
        else:
            time_window = f"{min_dt.strftime('%Y-%m-%d %H:%M:%S')} to {max_dt.strftime('%H:%M:%S')}"
    else:
        time_window = "Timestamps unavailable"

    use_time_axis = len(valid_dts) == total and len(distinct_ts_keys) >= 3

    buckets: List[Dict[str, Any]] = []
    if use_time_axis:
        min_ts = min(dt.timestamp() for dt in valid_dts)
        max_ts = max(dt.timestamp() for dt in valid_dts)
        span = max_ts - min_ts
        if len(distinct_ts_keys) <= MAX_TIME_BUCKETS:
            ordered_keys = sorted(distinct_ts_keys)
            key_to_idx = {k: i for i, k in enumerate(ordered_keys)}
            same_day = len({dt.date() for dt in valid_dts}) == 1
            for k in ordered_keys:
                dt_obj = datetime.strptime(k, "%Y-%m-%d %H:%M:%S")
                lbl = dt_obj.strftime("%H:%M:%S") if same_day else dt_obj.strftime("%m-%d %H:%M")
                buckets.append({"label": lbl, "rows": []})
            for r in rows:
                idx = key_to_idx[r["dt"].strftime("%Y-%m-%d %H:%M:%S")]
                buckets[idx]["rows"].append(r)
            axis_caption = f"Time buckets ({time_window})"
        else:
            n_buckets = MAX_TIME_BUCKETS
            step = max(span / n_buckets, 1e-6)
            same_day = len({dt.date() for dt in valid_dts}) == 1
            for i in range(n_buckets):
                mid_dt = datetime.fromtimestamp(min_ts + (i + 0.5) * step)
                lbl = mid_dt.strftime("%H:%M:%S") if same_day else mid_dt.strftime("%m-%d %H:%M")
                buckets.append({"label": lbl, "rows": []})
            for r in rows:
                pos = int((r["dt"].timestamp() - min_ts) / step)
                idx = min(max(pos, 0), n_buckets - 1)
                buckets[idx]["rows"].append(r)
            axis_caption = f"Time windows ({time_window})"
    else:
        n_buckets = 1 if total == 1 else min(MAX_TIME_BUCKETS, total)
        chunk_size = math.ceil(total / n_buckets)
        for start in range(0, total, chunk_size):
            end = min(start + chunk_size, total)
            lbl = f"#{start + 1}" if start + 1 == end else f"#{start + 1}-{end}"
            buckets.append({"label": lbl, "rows": rows[start:end]})
        axis_caption = f"Sequential request windows ({time_window})"

    enriched: List[Dict[str, Any]] = []
    for b in buckets:
        b_rows = b["rows"]
        c_403 = sum(1 for r in b_rows if r["status_code"] == 403)
        c_200 = sum(1 for r in b_rows if r["status_code"] == 200)
        flagged = sum(1 for r in b_rows if _is_waf_flagged(r, inbound_threshold))
        fam_counts: Counter[str] = Counter(r["family"] for r in b_rows)
        enriched.append(
            {
                "label": b["label"],
                "c_403": c_403,
                "c_200": c_200,
                "flagged": flagged,
                "fam_counts": fam_counts,
            }
        )

    return enriched, axis_caption, time_window


def compute_report_metrics(
    csv_path: str | Path,
    inbound_threshold: Optional[int] = None,
) -> Dict[str, Any]:
    """Reads CSV and computes verified metrics via compute_session_metrics()."""
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"CSV file not found: {path}")

    raw_rows = read_csv_records(path, empty_as_none=True)
    if not raw_rows:
        raise ValueError("CSV contains no request rows")

    rows = _normalize_rows(raw_rows)
    total = len(rows)
    if total == 0:
        raise ValueError("CSV contains no request rows")

    core = compute_session_metrics(rows, inbound_threshold=inbound_threshold)
    resolved_threshold = core["inbound_threshold"]
    by_state = core["by_state"]
    by_family = core["by_family"]

    buckets, axis_caption, time_window = _build_timeline_buckets(rows, resolved_threshold)

    # Top families for charts (keep charts clean with up to 5 series in line chart, 8 bars in totals)
    family_order = list(by_family.keys())
    line_families = family_order[:5]
    has_other_line = len(family_order) > 5
    line_series_names = list(line_families) + (["Other"] if has_other_line else [])

    bar_families = family_order[:8]
    bar_items: List[Tuple[str, int]] = [(f, by_family[f]["total"]) for f in bar_families]
    if len(family_order) > 8:
        other_tot = sum(by_family[f]["total"] for f in family_order[8:])
        bar_items.append(("Other", other_tot))

    targets = sorted({r["target"] for r in rows})
    thresholds_from = sorted({str(r.get("threshold_source") or "unknown") for r in rows})
    core["limit_provenance"] = ", ".join(thresholds_from)
    states = list(by_state.keys())
    run_types = sorted({r["run_type"] for r in rows})

    return {
        "source_csv": str(path),
        "csv_name": path.name,
        "scope": describe_csv(path),
        **core,
        "buckets": buckets,
        "axis_caption": axis_caption,
        "time_window": time_window,
        "line_series_names": line_series_names,
        "line_families_explicit": set(line_families),
        "bar_items": bar_items,
        "targets": targets,
        "states": states,
        "run_types": run_types,
    }


def _fmt_ms(val: Optional[float]) -> str:
    return f"{val:.2f} ms" if val is not None else "N/A"


def _fmt_score_sources(sources: Any) -> str:
    if isinstance(sources, dict):
        parts = [f"{k}: {v}" for k, v in sources.items() if v]
        return ", ".join(parts) if parts else "none"
    return str(sources)


def _fmt_pct(num: int, den: int) -> str:
    if den <= 0:
        return "0.0%"
    return f"{(num / den) * 100.0:.1f}%"


def _svg_line_chart(
    buckets: List[Dict[str, Any]],
    series: List[Tuple[str, str, List[int]]],
    x_caption: str,
    width: int = 620,
    height: int = 232,
) -> str:
    pad_l, pad_r, pad_t, pad_b = 46, 20, 14, 40
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    n = len(buckets)

    max_val = max([v for _, _, vals in series for v in vals] + [0])
    y_max = _nice_ceil(max_val, steps=4)

    parts: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" xmlns="http://www.w3.org/2000/svg">',
    ]

    # Horizontal gridlines + Y ticks
    for step in range(5):
        y_val = (y_max * step) / 4.0
        y_px = pad_t + plot_h - (step / 4.0) * plot_h
        parts.append(
            f'<line x1="{pad_l}" y1="{y_px:.1f}" x2="{width - pad_r}" y2="{y_px:.1f}" '
            'stroke="#e5e7eb" stroke-width="1"/>'
        )
        lbl = str(int(round(y_val)))
        parts.append(
            f'<text x="{pad_l - 8}" y="{y_px + 3.5:.1f}" text-anchor="end" '
            'font-size="10" fill="#6b7280">' + html.escape(lbl) + "</text>"
        )

    # X positions
    if n == 1:
        xs = [pad_l + plot_w / 2.0]
    else:
        xs = [pad_l + (i / (n - 1)) * plot_w for i in range(n)]

    # X ticks + labels (guarantee first & last ticks with collision-free spacing)
    min_lbl_px = 68.0
    label_indices = {0}
    if n > 1:
        label_indices.add(n - 1)
        last_x = xs[0]
        for i in range(1, n - 1):
            if xs[i] - last_x >= min_lbl_px and xs[-1] - xs[i] >= min_lbl_px:
                label_indices.add(i)
                last_x = xs[i]
    for i, x_px in enumerate(xs):
        parts.append(
            f'<line x1="{x_px:.1f}" y1="{pad_t + plot_h}" x2="{x_px:.1f}" '
            f'y2="{pad_t + plot_h + 4}" stroke="#d1d5db" stroke-width="1"/>'
        )
        if i in label_indices:
            lbl = html.escape(_truncate(buckets[i]["label"], 14))
            parts.append(
                f'<text x="{x_px:.1f}" y="{pad_t + plot_h + 16}" text-anchor="middle" '
                f'font-size="9.5" fill="#4b5563">{lbl}</text>'
            )

    # X caption
    parts.append(
        f'<text x="{pad_l + plot_w / 2.0:.1f}" y="{height - 5}" text-anchor="middle" '
        f'font-size="9.5" font-weight="600" fill="#374151">{html.escape(_truncate(x_caption, 64))}</text>'
    )

    # Series lines + markers
    for _, color, vals in series:
        pts = [(xs[i], pad_t + plot_h - (vals[i] / y_max) * plot_h) for i in range(n)]
        if n >= 2:
            pt_str = " ".join(f"{px:.1f},{py:.1f}" for px, py in pts)
            parts.append(
                f'<polyline fill="none" stroke="{color}" stroke-width="2" '
                f'stroke-linejoin="round" stroke-linecap="round" points="{pt_str}"/>'
            )
            for px, py in pts:
                parts.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="2.3" fill="{color}"/>')
        else:
            px, py = pts[0]
            parts.append(
                f'<circle cx="{px:.1f}" cy="{py:.1f}" r="4.5" fill="{color}" '
                'stroke="#ffffff" stroke-width="1.5"/>'
            )

    parts.append("</svg>")
    return "".join(parts)


def _relax_callout_positions(items: List[Dict[str, Any]], y_min: float, y_max: float, min_gap: float = 28.0) -> None:
    if not items:
        return
    items.sort(key=lambda d: d["y"])
    for idx in range(1, len(items)):
        if items[idx]["y"] - items[idx - 1]["y"] < min_gap:
            items[idx]["y"] = items[idx - 1]["y"] + min_gap
    if items[-1]["y"] > y_max:
        shift = items[-1]["y"] - y_max
        for item in items:
            item["y"] -= shift
    for idx in range(len(items) - 2, -1, -1):
        if items[idx + 1]["y"] - items[idx]["y"] < min_gap:
            items[idx]["y"] = items[idx + 1]["y"] - min_gap
    if items[0]["y"] < y_min:
        items[0]["y"] = y_min
        for idx in range(1, len(items)):
            if items[idx]["y"] - items[idx - 1]["y"] < min_gap:
                items[idx]["y"] = min(y_max, items[idx - 1]["y"] + min_gap)


def _svg_donut_chart(
    slices: List[Tuple[str, int, str]],
    total: int,
    width: int = 480,
    height: int = 232,
) -> str:
    cx, cy = width / 2.0, height / 2.0 + 2
    r_outer = 54.0
    r_inner = 29.0

    non_zero = [(lbl, cnt, col) for lbl, cnt, col in slices if cnt > 0]
    parts: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" xmlns="http://www.w3.org/2000/svg">'
    ]

    if not non_zero or total <= 0:
        parts.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r_outer:.1f}" fill="#e5e7eb"/>'
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r_inner:.1f}" fill="#ffffff"/>'
            "</svg>"
        )
        return "".join(parts)

    callouts_left: List[Dict[str, Any]] = []
    callouts_right: List[Dict[str, Any]] = []

    if len(non_zero) == 1:
        lbl, cnt, col = non_zero[0]
        r_mid = (r_outer + r_inner) / 2.0
        stroke_w = r_outer - r_inner
        parts.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r_mid:.1f}" fill="none" '
            f'stroke="{col}" stroke-width="{stroke_w:.1f}"/>'
        )
        mid_ang = -math.pi / 4.0
        ax = cx + r_outer * math.cos(mid_ang)
        ay = cy + r_outer * math.sin(mid_ang)
        ex = cx + (r_outer + 15) * math.cos(mid_ang)
        ey = cy + (r_outer + 15) * math.sin(mid_ang)
        callouts_right.append(
            {
                "label": lbl,
                "count": cnt,
                "pct": 100.0,
                "ax": ax,
                "ay": ay,
                "ex": ex,
                "ey": ey,
                "y": ey,
                "side": "right",
            }
        )
    else:
        angle = -math.pi / 2.0
        for lbl, cnt, col in non_zero:
            sweep = (cnt / total) * (2.0 * math.pi)
            a0 = angle
            a1 = angle + sweep
            angle = a1
            large_arc = 1 if sweep > math.pi else 0

            x0_out = cx + r_outer * math.cos(a0)
            y0_out = cy + r_outer * math.sin(a0)
            x1_out = cx + r_outer * math.cos(a1)
            y1_out = cy + r_outer * math.sin(a1)
            x1_in = cx + r_inner * math.cos(a1)
            y1_in = cy + r_inner * math.sin(a1)
            x0_in = cx + r_inner * math.cos(a0)
            y0_in = cy + r_inner * math.sin(a0)

            path_d = (
                f"M {x0_out:.2f} {y0_out:.2f} "
                f"A {r_outer:.2f} {r_outer:.2f} 0 {large_arc} 1 {x1_out:.2f} {y1_out:.2f} "
                f"L {x1_in:.2f} {y1_in:.2f} "
                f"A {r_inner:.2f} {r_inner:.2f} 0 {large_arc} 0 {x0_in:.2f} {y0_in:.2f} Z"
            )
            parts.append(f'<path d="{path_d}" fill="{col}" stroke="#ffffff" stroke-width="1.5"/>')

            mid_ang = (a0 + a1) / 2.0
            cos_m = math.cos(mid_ang)
            sin_m = math.sin(mid_ang)
            ax = cx + (r_outer + 1.5) * cos_m
            ay = cy + (r_outer + 1.5) * sin_m
            ex = cx + (r_outer + 16.0) * cos_m
            ey = cy + (r_outer + 16.0) * sin_m
            entry = {
                "label": lbl,
                "count": cnt,
                "pct": (cnt / total) * 100.0,
                "ax": ax,
                "ay": ay,
                "ex": ex,
                "ey": ey,
                "y": ey,
                "side": "right" if cos_m >= 0 else "left",
            }
            if entry["side"] == "right":
                callouts_right.append(entry)
            else:
                callouts_left.append(entry)

    _relax_callout_positions(callouts_left, 24.0, height - 22.0, min_gap=28.0)
    _relax_callout_positions(callouts_right, 24.0, height - 22.0, min_gap=28.0)

    # Center total label inside donut hole
    parts.append(
        f'<text x="{cx:.1f}" y="{cy - 2:.1f}" text-anchor="middle" '
        f'font-size="13" font-weight="700" fill="#1f2937">{total}</text>'
        f'<text x="{cx:.1f}" y="{cy + 11:.1f}" text-anchor="middle" '
        'font-size="8.5" fill="#6b7280">requests</text>'
    )

    for entry in callouts_left + callouts_right:
        side = entry["side"]
        tx = (cx + r_outer + 24.0) if side == "right" else (cx - r_outer - 24.0)
        text_x = tx + (4.0 if side == "right" else -4.0)
        anchor = "start" if side == "right" else "end"
        parts.append(
            f'<polyline fill="none" stroke="#9ca3af" stroke-width="1" '
            f'points="{entry["ax"]:.1f},{entry["ay"]:.1f} {entry["ex"]:.1f},{entry["y"]:.1f} {tx:.1f},{entry["y"]:.1f}"/>'
        )
        lbl_txt = html.escape(_truncate(entry["label"], 26))
        val_txt = html.escape(f"{entry['pct']:.1f}% ({entry['count']})")
        parts.append(
            f'<text x="{text_x:.1f}" y="{entry["y"] - 2:.1f}" text-anchor="{anchor}" '
            f'font-size="9" font-weight="600" fill="#374151">{lbl_txt}</text>'
            f'<text x="{text_x:.1f}" y="{entry["y"] + 9.5:.1f}" text-anchor="{anchor}" '
            f'font-size="9" fill="#4b5563">{val_txt}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def _svg_horizontal_bars(
    bar_items: List[Tuple[str, int]],
    colors: Dict[str, str],
    width: int = 500,
    height: int = 232,
) -> str:
    pad_l, pad_r, pad_t, pad_b = 148, 56, 12, 26
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    max_val = max([cnt for _, cnt in bar_items] + [0])
    x_max = _nice_ceil(max_val, steps=4)

    parts: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" xmlns="http://www.w3.org/2000/svg">'
    ]

    # Vertical gridlines + X ticks
    for step in range(5):
        x_val = (x_max * step) / 4.0
        x_px = pad_l + (step / 4.0) * plot_w
        stroke = "#9ca3af" if step == 0 else "#e5e7eb"
        parts.append(
            f'<line x1="{x_px:.1f}" y1="{pad_t}" x2="{x_px:.1f}" y2="{pad_t + plot_h}" '
            f'stroke="{stroke}" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x_px:.1f}" y="{pad_t + plot_h + 15}" text-anchor="middle" '
            f'font-size="9.5" fill="#6b7280">{int(round(x_val))}</text>'
        )

    n = len(bar_items)
    if n > 0:
        slot_h = plot_h / n
        bar_h = min(26.0, max(12.0, slot_h * 0.66))
        for idx, (lbl, cnt) in enumerate(bar_items):
            cy = pad_t + idx * slot_h + slot_h / 2.0
            by = cy - bar_h / 2.0
            bw = max(2.0 if cnt > 0 else 0.0, (cnt / x_max) * plot_w)
            col = colors.get(lbl, PALETTE[idx % len(PALETTE)])
            trunc_lbl = html.escape(_truncate(lbl, MAX_LABEL_LEN))
            parts.append(
                f'<text x="{pad_l - 8}" y="{cy + 3.5:.1f}" text-anchor="end" '
                f'font-size="9.5" font-weight="600" fill="#374151">{trunc_lbl}</text>'
            )
            parts.append(
                f'<rect x="{pad_l}" y="{by:.1f}" width="{bw:.1f}" height="{bar_h:.1f}" '
                f'rx="2" fill="{col}"/>'
            )
            parts.append(
                f'<text x="{pad_l + bw + 6:.1f}" y="{cy + 3.5:.1f}" text-anchor="start" '
                f'font-size="9.5" font-weight="600" fill="#1f2937">{cnt}</text>'
            )

    parts.append("</svg>")
    return "".join(parts)


def _legend_html(items: List[Tuple[str, str]], bar_style: bool = True, max_len: int = MAX_LABEL_LEN) -> str:
    chips: List[str] = []
    swatch_cls = "swatch-line" if bar_style else "swatch-box"
    for label, color in items:
        chips.append(
            '<span class="legend-item">'
            f'<span class="{swatch_cls}" style="background:{color};"></span>'
            f'<span>{html.escape(_truncate(label, max_len))}</span>'
            "</span>"
        )
    return '<div class="legend">' + "".join(chips) + "</div>"


def _build_html_report(metrics: Dict[str, Any]) -> str:
    buckets = metrics["buckets"]
    total = metrics["total"]
    thresh = metrics["threshold_label"]

    # Chart 1 series
    tl_series = [
        ("HTTP 403", OUTCOME_COLORS["HTTP 403"], [b["c_403"] for b in buckets]),
        ("HTTP 200", OUTCOME_COLORS["HTTP 200"], [b["c_200"] for b in buckets]),
        ("WAF Flagged", OUTCOME_COLORS["WAF Flagged"], [b["flagged"] for b in buckets]),
    ]
    tl_svg = _svg_line_chart(buckets, tl_series, metrics["axis_caption"])
    tl_legend = _legend_html([(name, col) for name, col, _ in tl_series], bar_style=True)

    # Chart 2 donut
    donut_slices = [
        ("HTTP 403", metrics["c_403"], OUTCOME_COLORS["HTTP 403"]),
        ("HTTP 200 (WAF Flagged)", metrics["http_200_flagged"], OUTCOME_COLORS["HTTP 200 (WAF Flagged)"]),
        (
            "HTTP 200 (WAF Unflagged)",
            metrics["http_200_waf_unflagged"],
            OUTCOME_COLORS["HTTP 200 (WAF Unflagged)"],
        ),
        ("HTTP 200 unknown", metrics["http_200_unknown"], "#64748b"),
        ("HTTP 200 Website", metrics["http_200_website"], "#0e7490"),
        ("HTTP 200 (Direct)", metrics["http_200_direct"], OUTCOME_COLORS["HTTP 200 (Direct)"]),
        ("Other / Error", metrics["c_other"], OUTCOME_COLORS["Other / Error"]),
    ]
    donut_svg = _svg_donut_chart(donut_slices, total)
    donut_legend_items = [(lbl, col) for lbl, cnt, col in donut_slices if cnt > 0]
    donut_legend = _legend_html(donut_legend_items, bar_style=False, max_len=26)

    # Family colors shared across bottom-left and bottom-right charts
    fam_colors: Dict[str, str] = {}
    all_chart_fams = list(
        dict.fromkeys([f for f, _ in metrics["bar_items"]] + list(metrics["line_series_names"]))
    )
    for idx, fam_name in enumerate(all_chart_fams):
        fam_colors[fam_name] = "#64748b" if fam_name == "Other" else PALETTE[idx % len(PALETTE)]

    # Chart 3 series (Attack Family Activity)
    explicit_fams = metrics["line_families_explicit"]
    fam_line_series: List[Tuple[str, str, List[int]]] = []
    for fam_name in metrics["line_series_names"]:
        if fam_name == "Other":
            vals = [
                sum(cnt for k, cnt in b["fam_counts"].items() if k not in explicit_fams)
                for b in buckets
            ]
        else:
            vals = [int(b["fam_counts"].get(fam_name, 0)) for b in buckets]
        fam_line_series.append((fam_name, fam_colors[fam_name], vals))
    fam_line_svg = _svg_line_chart(buckets, fam_line_series, metrics["axis_caption"])
    fam_line_legend = _legend_html(
        [(name, col) for name, col, _ in fam_line_series], bar_style=True
    )

    # Chart 4 bars (Attack Family Totals)
    bar_svg = _svg_horizontal_bars(metrics["bar_items"], fam_colors)
    bar_legend = _legend_html(
        [(name, fam_colors[name]) for name, _ in metrics["bar_items"]], bar_style=False
    )

    # Summary Tables (Page 2)
    kpi_rows = [
        ("Requests In Report", str(total), "Rows in the exported CSV"),
        (
            "HTTP 403",
            f"{metrics['c_403']} ({_fmt_pct(metrics['c_403'], total)})",
            "Client status only",
        ),
        (
            "HTTP 200 (WAF Flagged)",
            f"{metrics['http_200_flagged']} ({_fmt_pct(metrics['http_200_flagged'], total)})",
            "Inbound reached recorded limit",
        ),
        (
            "HTTP 200 (WAF Unflagged)",
            f"{metrics['http_200_waf_unflagged']} ({_fmt_pct(metrics['http_200_waf_unflagged'], total)})",
            "Below recorded limit",
        ),
        (
            "HTTP 200 (Direct)",
            f"{metrics['http_200_direct']} ({_fmt_pct(metrics['http_200_direct'], total)})",
            "Direct-to-App bypass baseline",
        ),
        (
            "Other / Error",
            f"{metrics['c_other']} ({_fmt_pct(metrics['c_other'], total)})",
            "Non-200/403 status or transport error",
        ),
        (
            f"Inbound flagged (limits {thresh})",
            metrics["flagged_ratio"],
            "Only rows with a score and limit",
        ),
        ("Audit coverage", metrics["audit_coverage"], "BR N/A without paired oracle"),
        ("HTTP 200 unknown / web", f"{metrics['http_200_unknown']} / {metrics['http_200_website']}", "No inbound classification"),
        ("Outbound / either", f"{metrics['outbound_ratio']} / {metrics['either_hits']}", "Separate from inbound"),
        ("Score sources", _fmt_score_sources(metrics["score_sources"]), "Legacy scores unverified"),
        ("Limit source", metrics["limit_provenance"], "Historical gaps are excluded"),
        (
            "Latency Min / p50 / Avg / p95 / Max",
            f"{_fmt_ms(metrics['lat_min'])} / {_fmt_ms(metrics['lat_p50'])} / "
            f"{_fmt_ms(metrics['lat_avg'])} / {_fmt_ms(metrics['lat_p95'])} / {_fmt_ms(metrics['lat_max'])}",
            "Client round-trip latency",
        ),
        (
            "Anomaly Score Basis",
            f"Score / Threshold ({thresh})",
            "Rule sum: Crit +5, Err +4, Warn +3, Notice +2, Info +1",
        ),
    ]
    kpi_trs = "".join(
        f"<tr><td class='k'>{html.escape(k)}</td><td class='v'>{html.escape(v)}</td>"
        f"<td class='n'>{html.escape(n)}</td></tr>"
        for k, v, n in kpi_rows
    )

    state_trs = "".join(
        "<tr>"
        f"<td>{html.escape(st)}</td>"
        f"<td class='num'>{info['total']}</td>"
        f"<td class='num'>{info['c_403']}</td>"
        f"<td class='num'>{info['c_200']}</td>"
        f"<td class='num'>{info['c_other']}</td>"
        f"<td class='num'>{info['flagged']}</td>"
        f"<td class='num'>{_fmt_ms(info['avg_lat_ms'])}</td>"
        "</tr>"
        for st, info in metrics["by_state"].items()
    )

    family_trs = "".join(
        "<tr>"
        f"<td>{html.escape(fam)}</td>"
        f"<td class='num'>{info['total']}</td>"
        f"<td class='num'>{_fmt_pct(info['total'], total)}</td>"
        f"<td class='num'>{info['c_403']}</td>"
        f"<td class='num'>{info['c_200']}</td>"
        f"<td class='num'>{info['c_other']}</td>"
        f"<td class='num'>{info['flagged']}</td>"
        f"<td class='num'>{_fmt_ms(info['avg_lat_ms'])}</td>"
        "<td>"
        + html.escape(", ".join(f"{rid} ({cnt})" for rid, cnt in info["top_rules"][:3]) or "-")
        + "</td>"
        "</tr>"
        for fam, info in metrics["by_family"].items()
    )

    if metrics["top_rules"]:
        rule_trs = "".join(
            "<tr>"
            f"<td class='k'>{html.escape(rid)}</td>"
            f"<td class='num'>{cnt}</td>"
            f"<td class='num'>{_fmt_pct(cnt, total)}</td>"
            "</tr>"
            for rid, cnt in metrics["top_rules"][:10]
        )
    else:
        rule_trs = "<tr><td colspan='3' class='n'>No CRS rule matches recorded in CSV.</td></tr>"

    latency = metrics["latency"]
    latency_head = "<th>Group</th>" + "".join(f"<th class='num'>{c}</th>" for c in LATENCY_COLUMNS[1:])
    latency_trs = "".join(
        f"<tr><td>{html.escape(name)}</td>" + "".join(f"<td class='num'>{v}</td>" for v in values) + "</tr>"
        for name, *values in latency_rows(latency)
    )
    latency_note = html.escape(f"{LATENCY_LEGEND} {latency_warning(latency)}".strip())

    meta_line = (
        f"Source: {metrics['csv_name']}  |  Target: {', '.join(metrics['targets'])}  |  "
        f"States: {', '.join(metrics['states'])}  |  Window: {metrics['time_window']}"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>WAFBench Session Report</title>
<style>
  @page {{
    size: A4 landscape;
    margin: 9mm;
  }}
  * {{
    box-sizing: border-box;
  }}
  body {{
    margin: 0;
    padding: 0;
    font-family: "Noto Sans", "DejaVu Sans", "Liberation Sans", Arial, sans-serif;
    background: #f8fafc;
    color: #1f2937;
    font-size: 11px;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .page {{
    width: 100%;
  }}
  .page-break {{
    break-before: page;
    page-break-before: always;
  }}
  .report-header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: #ffffff;
    border: 1px solid #d5dbdb;
    border-radius: 6px;
    padding: 8px 14px;
    margin-bottom: 10px;
  }}
  .report-title {{
    font-size: 15px;
    font-weight: 700;
    color: #111827;
    margin: 0 0 2px 0;
  }}
  .report-meta {{
    font-size: 10px;
    color: #4b5563;
    margin: 0;
  }}
  .kpi-strip {{
    display: flex;
    gap: 10px;
  }}
  .kpi-pill {{
    background: #f1f5f9;
    border: 1px solid #dbe2ea;
    border-radius: 4px;
    padding: 4px 9px;
    text-align: right;
  }}
  .kpi-pill .kl {{
    font-size: 8.5px;
    color: #64748b;
    text-transform: uppercase;
    letter-spacing: 0.3px;
  }}
  .kpi-pill .kv {{
    font-size: 12px;
    font-weight: 700;
    color: #0f172a;
  }}
  .grid-2x2 {{
    display: grid;
    grid-template-columns: 1.32fr 0.92fr;
    gap: 10px;
  }}
  .card {{
    background: #ffffff;
    border: 1px solid #d5dbdb;
    border-radius: 6px;
    padding: 10px 12px 8px 12px;
    break-inside: avoid;
    page-break-inside: avoid;
  }}
  .card-title {{
    font-size: 12.5px;
    font-weight: 700;
    color: #111827;
    margin: 0 0 2px 0;
  }}
  .card-sub {{
    font-size: 9.5px;
    color: #6b7280;
    margin: 0 0 6px 0;
  }}
  .chart-wrap {{
    width: 100%;
  }}
  .legend {{
    display: flex;
    flex-wrap: wrap;
    gap: 6px 14px;
    margin-top: 4px;
    padding-top: 4px;
    border-top: 1px solid #f1f5f9;
    font-size: 9.5px;
    color: #374151;
  }}
  .legend-item {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }}
  .swatch-line {{
    display: inline-block;
    width: 12px;
    height: 3px;
    border-radius: 1.5px;
  }}
  .swatch-box {{
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 2px;
  }}
  .summary-grid {{
    display: grid;
    grid-template-columns: 1.12fr 0.88fr;
    gap: 8px;
    margin-bottom: 8px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 9.2px;
  }}
  th {{
    background: #f1f5f9;
    color: #334155;
    text-align: left;
    font-weight: 700;
    padding: 3.5px 6px;
    border-bottom: 1px solid #cbd5e1;
  }}
  th.num, td.num {{
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }}
  td {{
    padding: 3px 6px;
    border-bottom: 1px solid #e5e7eb;
    color: #1f2937;
  }}
  td.k {{
    font-weight: 600;
  }}
  td.v {{
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }}
  td.n {{
    color: #6b7280;
    overflow-wrap: anywhere;
    word-break: break-word;
  }}
</style>
</head>
<body>
  <div class="page">
    <div class="report-header">
      <div>
        <div class="report-title">WAFBench Analytics Report</div>
        <div class="report-meta">{html.escape(meta_line)}</div>
        <div class="report-meta">{html.escape(metrics['scope'])}</div>
      </div>
      <div class="kpi-strip">
        <div class="kpi-pill"><div class="kl">Requests</div><div class="kv">{total}</div></div>
        <div class="kpi-pill"><div class="kl">HTTP 403</div><div class="kv">{metrics['c_403']} ({_fmt_pct(metrics['c_403'], total)})</div></div>
        <div class="kpi-pill"><div class="kl">WAF Flagged</div><div class="kv">{metrics['flagged_ratio']}</div></div>
        <div class="kpi-pill"><div class="kl">Avg Latency</div><div class="kv">{_fmt_ms(metrics['lat_avg'])}</div></div>
      </div>
    </div>

    <div class="grid-2x2">
      <div class="card">
        <div class="card-title">Traffic Outcomes Timeline</div>
        <div class="card-sub">Counts for HTTP 403, HTTP 200, inbound flagged (limits {thresh})</div>
        <div class="chart-wrap">{tl_svg}</div>
        {tl_legend}
      </div>
      <div class="card">
        <div class="card-title">Outcome Distribution</div>
        <div class="card-sub">Mutually exclusive request outcomes as percentages of total traffic</div>
        <div class="chart-wrap">{donut_svg}</div>
        {donut_legend}
      </div>
      <div class="card">
        <div class="card-title">Attack Family Activity</div>
        <div class="card-sub">Request counts per attack family across timeline windows</div>
        <div class="chart-wrap">{fam_line_svg}</div>
        {fam_line_legend}
      </div>
      <div class="card">
        <div class="card-title">Attack Family Totals</div>
        <div class="card-sub">Total logged request counts sorted descending by attack family</div>
        <div class="chart-wrap">{bar_svg}</div>
        {bar_legend}
      </div>
    </div>
  </div>

  <div class="page page-break">
    <div class="report-header">
      <div>
        <div class="report-title">Verified Session Metrics Summary</div>
        <div class="report-meta">{html.escape(meta_line)}</div>
        <div class="report-meta">{html.escape(metrics['scope'])}</div>
      </div>
      <div class="kpi-strip">
        <div class="kpi-pill"><div class="kl">Inbound Threshold</div><div class="kv">{thresh}</div></div>
        <div class="kpi-pill"><div class="kl">p95 Latency</div><div class="kv">{_fmt_ms(metrics['lat_p95'])}</div></div>
      </div>
    </div>

    <div class="summary-grid">
      <div class="card">
        <div class="card-title">Overall Session KPIs</div>
        <div class="card-sub">Exact counts computed directly from logged CSV records</div>
        <table>
          <thead><tr><th>Metric</th><th>Measured Value</th><th>Definition</th></tr></thead>
          <tbody>{kpi_trs}</tbody>
        </table>
      </div>
      <div class="card">
        <div class="card-title">Top Triggered CRS Rules</div>
        <div class="card-sub">Most frequent rule IDs recorded in matched_rules</div>
        <table>
          <thead><tr><th>Rule ID</th><th class="num">Hits</th><th class="num">Share</th></tr></thead>
          <tbody>{rule_trs}</tbody>
        </table>
      </div>
    </div>

    <div class="summary-grid">
      <div class="card">
        <div class="card-title">State Breakdown</div>
        <div class="card-sub">Measured traffic grouped by target evaluation state</div>
        <table>
          <thead>
            <tr>
              <th>State</th><th class="num">Total</th><th class="num">403</th>
              <th class="num">200</th><th class="num">Other</th>
              <th class="num">Flagged</th><th class="num">Avg Lat</th>
            </tr>
          </thead>
          <tbody>{state_trs}</tbody>
        </table>
        <div class="card-title" style="margin-top: 10px;">Latency (ms)</div>
        <div class="card-sub">{latency_note}</div>
        <table>
          <thead><tr>{latency_head}</tr></thead>
          <tbody>{latency_trs}</tbody>
        </table>
      </div>
      <div class="card">
        <div class="card-title">Attack Family Breakdown</div>
        <div class="card-sub">Distribution, flagging rate, top rules per family</div>
        <table>
          <thead>
            <tr>
              <th>Family</th><th class="num">Total</th><th class="num">Share</th>
              <th class="num">403</th><th class="num">200</th><th class="num">Other</th>
              <th class="num">Flagged</th><th class="num">Avg Lat</th>
              <th>Top Rules</th>
            </tr>
          </thead>
          <tbody>{family_trs}</tbody>
        </table>
      </div>
    </div>
  </div>
</body>
</html>
"""


def _find_browser_binary() -> Optional[str]:
    for name in ("chromium", "google-chrome", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _is_valid_pdf(pdf_path: Path) -> bool:
    if not pdf_path.exists():
        return False
    try:
        if pdf_path.stat().st_size < 64:
            return False
        with open(pdf_path, "rb") as fp:
            return fp.read(5) == b"%PDF-"
    except OSError:
        return False


def _render_pdf_chromium(html_content: str, pdf_path: Path) -> bool:
    browser = _find_browser_binary()
    if not browser:
        return False

    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wafbench_pdf_") as tmpdir:
        tmp_path = Path(tmpdir)
        html_file = tmp_path / "report.html"
        profile_dir = tmp_path / "chrome_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        html_file.write_text(html_content, encoding="utf-8")

        cmd = [
            browser,
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-pdf-header-footer",
            f"--user-data-dir={profile_dir}",
            f"--print-to-pdf={pdf_path}",
            html_file.as_uri(),
        ]
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                timeout=45,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False

        return proc.returncode == 0 and _is_valid_pdf(pdf_path)


def _load_pil_font(size: int, bold: bool = False) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    candidates = (
        [
            "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ]
    )
    for font_path in candidates:
        if os.path.exists(font_path):
            try:
                return ImageFont.truetype(font_path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _pil_draw_line_chart(
    draw: ImageDraw.ImageDraw,
    box: Tuple[int, int, int, int],
    title: str,
    subtitle: str,
    buckets: List[Dict[str, Any]],
    series: List[Tuple[str, str, List[int]]],
    x_caption: str,
    fonts: Dict[str, Any],
) -> None:
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=8, fill="#ffffff", outline="#d5dbdb", width=2)
    draw.text((x0 + 18, y0 + 14), title, fill="#111827", font=fonts["h2"])
    draw.text((x0 + 18, y0 + 36), subtitle, fill="#6b7280", font=fonts["small"])

    px0, py0, px1, py1 = x0 + 64, y0 + 64, x1 - 24, y1 - 80
    pw = px1 - px0
    ph = py1 - py0
    n = len(buckets)
    max_val = max([v for _, _, vals in series for v in vals] + [0])
    y_max = _nice_ceil(max_val, steps=4)

    for step in range(5):
        gy = int(py1 - (step / 4.0) * ph)
        draw.line([(px0, gy), (px1, gy)], fill="#e5e7eb", width=1)
        val_lbl = str(int(round((y_max * step) / 4.0)))
        draw.text((px0 - 10, gy - 6), val_lbl, fill="#6b7280", font=fonts["small"], anchor="ra")

    xs = [px0 + pw / 2.0] if n == 1 else [px0 + (i / (n - 1)) * pw for i in range(n)]
    min_lbl_px = 100.0
    label_indices = {0}
    if n > 1:
        label_indices.add(n - 1)
        last_x = xs[0]
        for i in range(1, n - 1):
            if xs[i] - last_x >= min_lbl_px and xs[-1] - xs[i] >= min_lbl_px:
                label_indices.add(i)
                last_x = xs[i]
    for i, x_px in enumerate(xs):
        draw.line([(x_px, py1), (x_px, py1 + 5)], fill="#d1d5db", width=1)
        if i in label_indices:
            draw.text(
                (x_px, py1 + 10),
                _truncate(buckets[i]["label"], 14),
                fill="#4b5563",
                font=fonts["small"],
                anchor="ma",
            )

    draw.text(
        ((px0 + px1) / 2.0, py1 + 28),
        _truncate(x_caption, 60),
        fill="#374151",
        font=fonts["small_bold"],
        anchor="ma",
    )

    for _, color, vals in series:
        pts = [(xs[i], py1 - (vals[i] / y_max) * ph) for i in range(n)]
        if n >= 2:
            draw.line(pts, fill=color, width=3)
            for px, py in pts:
                draw.ellipse([px - 3, py - 3, px + 3, py + 3], fill=color)
        else:
            px, py = pts[0]
            draw.ellipse([px - 6, py - 6, px + 6, py + 6], fill=color, outline="#ffffff", width=2)

    lx = x0 + 18
    ly = y1 - 34
    for name, color, _ in series:
        lbl = _truncate(name, MAX_LABEL_LEN)
        lbl_w = int(draw.textlength(lbl, font=fonts["small"]))
        item_w = 22 + lbl_w + 18
        if lx + item_w > x1 - 16 and lx > x0 + 18:
            lx = x0 + 18
            ly += 16
        draw.rectangle([lx, ly + 5, lx + 16, ly + 9], fill=color)
        draw.text((lx + 22, ly), lbl, fill="#374151", font=fonts["small"])
        lx += item_w


def _pil_draw_donut_chart(
    draw: ImageDraw.ImageDraw,
    box: Tuple[int, int, int, int],
    title: str,
    subtitle: str,
    slices: List[Tuple[str, int, str]],
    total: int,
    fonts: Dict[str, Any],
) -> None:
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=8, fill="#ffffff", outline="#d5dbdb", width=2)
    draw.text((x0 + 18, y0 + 14), title, fill="#111827", font=fonts["h2"])
    draw.text((x0 + 18, y0 + 36), subtitle, fill="#6b7280", font=fonts["small"])

    cx = (x0 + x1) / 2.0
    cy = (y0 + y1) / 2.0 + 4
    r_out, r_in = 84.0, 45.0
    non_zero = [(lbl, cnt, col) for lbl, cnt, col in slices if cnt > 0]

    if non_zero and total > 0:
        if len(non_zero) == 1:
            draw.ellipse([cx - r_out, cy - r_out, cx + r_out, cy + r_out], fill=non_zero[0][2])
            draw.ellipse([cx - r_in, cy - r_in, cx + r_in, cy + r_in], fill="#ffffff")
            lbl, cnt, _ = non_zero[0]
            draw.text(
                (cx + r_out + 24, cy - 10),
                f"{_truncate(lbl, MAX_LABEL_LEN)} 100.0% ({cnt})",
                fill="#374151",
                font=fonts["small_bold"],
            )
        else:
            start_deg = -90.0
            left_c: List[Dict[str, Any]] = []
            right_c: List[Dict[str, Any]] = []
            for lbl, cnt, col in non_zero:
                sweep = (cnt / total) * 360.0
                end_deg = start_deg + sweep
                draw.pieslice(
                    [cx - r_out, cy - r_out, cx + r_out, cy + r_out],
                    start=start_deg,
                    end=end_deg,
                    fill=col,
                    outline="#ffffff",
                    width=2,
                )
                mid_rad = math.radians((start_deg + end_deg) / 2.0)
                cos_m, sin_m = math.cos(mid_rad), math.sin(mid_rad)
                entry = {
                    "lbl": lbl,
                    "cnt": cnt,
                    "pct": (cnt / total) * 100.0,
                    "ax": cx + r_out * cos_m,
                    "ay": cy + r_out * sin_m,
                    "ex": cx + (r_out + 20) * cos_m,
                    "ey": cy + (r_out + 20) * sin_m,
                    "y": cy + (r_out + 20) * sin_m,
                    "side": "right" if cos_m >= 0 else "left",
                }
                (right_c if entry["side"] == "right" else left_c).append(entry)
                start_deg = end_deg
            draw.ellipse([cx - r_in, cy - r_in, cx + r_in, cy + r_in], fill="#ffffff")
            _relax_callout_positions(left_c, y0 + 72, y1 - 66, min_gap=34.0)
            _relax_callout_positions(right_c, y0 + 72, y1 - 66, min_gap=34.0)
            for entry in left_c + right_c:
                tx = (cx + r_out + 34) if entry["side"] == "right" else (cx - r_out - 34)
                draw.line(
                    [(entry["ax"], entry["ay"]), (entry["ex"], entry["y"]), (tx, entry["y"])],
                    fill="#9ca3af",
                    width=1,
                )
                anchor = "la" if entry["side"] == "right" else "ra"
                text_x = tx + (6 if entry["side"] == "right" else -6)
                draw.text(
                    (text_x, entry["y"] - 10),
                    _truncate(entry["lbl"], MAX_LABEL_LEN),
                    fill="#374151",
                    font=fonts["small_bold"],
                    anchor=anchor,
                )
                draw.text(
                    (text_x, entry["y"] + 4),
                    f"{entry['pct']:.1f}% ({entry['cnt']})",
                    fill="#4b5563",
                    font=fonts["small"],
                    anchor=anchor,
                )

    draw.text((cx, cy - 8), str(total), fill="#1f2937", font=fonts["h2"], anchor="mm")
    draw.text((cx, cy + 10), "requests", fill="#6b7280", font=fonts["small"], anchor="mm")

    lx, ly = x0 + 18, y1 - 30
    for lbl, cnt, col in non_zero:
        t_lbl = _truncate(lbl, 24)
        lbl_w = int(draw.textlength(t_lbl, font=fonts["small"]))
        item_w = 16 + lbl_w + 14
        if lx + item_w > x1 - 16:
            lx = x0 + 18
            ly += 16
        draw.rectangle([lx, ly + 2, lx + 11, ly + 13], fill=col)
        draw.text((lx + 15, ly), t_lbl, fill="#374151", font=fonts["small"])
        lx += item_w


def _pil_draw_hbar_chart(
    draw: ImageDraw.ImageDraw,
    box: Tuple[int, int, int, int],
    title: str,
    subtitle: str,
    bar_items: List[Tuple[str, int]],
    fam_colors: Dict[str, str],
    fonts: Dict[str, Any],
) -> None:
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=8, fill="#ffffff", outline="#d5dbdb", width=2)
    draw.text((x0 + 18, y0 + 14), title, fill="#111827", font=fonts["h2"])
    draw.text((x0 + 18, y0 + 36), subtitle, fill="#6b7280", font=fonts["small"])

    px0, py0, px1, py1 = x0 + 185, y0 + 64, x1 - 64, y1 - 56
    pw, ph = px1 - px0, py1 - py0
    max_val = max([cnt for _, cnt in bar_items] + [0])
    x_max = _nice_ceil(max_val, steps=4)

    for step in range(5):
        gx = int(px0 + (step / 4.0) * pw)
        draw.line([(gx, py0), (gx, py1)], fill="#9ca3af" if step == 0 else "#e5e7eb", width=1)
        draw.text(
            (gx, py1 + 8),
            str(int(round((x_max * step) / 4.0))),
            fill="#6b7280",
            font=fonts["small"],
            anchor="ma",
        )

    n = len(bar_items)
    if n > 0:
        slot_h = ph / n
        bar_h = min(34.0, max(14.0, slot_h * 0.65))
        for idx, (lbl, cnt) in enumerate(bar_items):
            cy = py0 + idx * slot_h + slot_h / 2.0
            by0, by1 = cy - bar_h / 2.0, cy + bar_h / 2.0
            bw = max(3.0 if cnt > 0 else 0.0, (cnt / x_max) * pw)
            col = fam_colors.get(lbl, PALETTE[idx % len(PALETTE)])
            draw.text(
                (px0 - 10, cy),
                _truncate(lbl, MAX_LABEL_LEN),
                fill="#374151",
                font=fonts["small_bold"],
                anchor="rm",
            )
            draw.rectangle([px0, by0, px0 + bw, by1], fill=col)
            draw.text(
                (px0 + bw + 8, cy),
                str(cnt),
                fill="#1f2937",
                font=fonts["small_bold"],
                anchor="lm",
            )


def _pil_fit_single_line(
    draw: "ImageDraw.ImageDraw",
    text: str,
    font: Any,
    max_width: float,
) -> str:
    """Truncates a single line with ellipsis so its rendered pixel width fits max_width."""
    s = (text or "").strip()
    if not s or draw.textlength(s, font=font) <= max_width:
        return s
    ellipsis = "..."
    if draw.textlength(ellipsis, font=font) > max_width:
        return ""
    lo, hi = 0, len(s)
    best = ellipsis
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = s[:mid].rstrip() + ellipsis
        if draw.textlength(candidate, font=font) <= max_width:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _pil_wrap_text(
    draw: "ImageDraw.ImageDraw",
    text: str,
    font: Any,
    max_width: float,
    max_lines: int = 2,
) -> List[str]:
    """Wraps text into up to max_lines lines strictly constrained to max_width pixels."""
    s = (text or "").strip()
    if not s:
        return [""]
    if draw.textlength(s, font=font) <= max_width:
        return [s]

    words = s.split()
    lines: List[str] = []
    cur = ""
    idx = 0
    while idx < len(words):
        word = words[idx]
        candidate = f"{cur} {word}" if cur else word
        if draw.textlength(candidate, font=font) <= max_width:
            cur = candidate
            idx += 1
            continue

        if cur:
            if len(lines) + 1 >= max_lines:
                remaining = " ".join([cur, *words[idx:]])
                lines.append(_pil_fit_single_line(draw, remaining, font, max_width))
                return lines
            lines.append(cur)
            cur = ""
        else:
            if len(lines) + 1 >= max_lines:
                remaining = " ".join(words[idx:])
                lines.append(_pil_fit_single_line(draw, remaining, font, max_width))
                return lines
            lines.append(_pil_fit_single_line(draw, word, font, max_width))
            idx += 1

    if cur:
        lines.append(_pil_fit_single_line(draw, cur, font, max_width))
    return lines or [""]


def _render_pdf_pil(metrics: Dict[str, Any], pdf_path: Path) -> None:
    """Fallback high-DPI PIL 2x2 dashboard + summary tables PDF generator."""
    width, height = 1654, 1169  # A4 landscape @ 150 DPI
    fonts = {
        "h1": _load_pil_font(24, bold=True),
        "h2": _load_pil_font(17, bold=True),
        "small": _load_pil_font(13, bold=False),
        "small_bold": _load_pil_font(13, bold=True),
    }

    # Page 1: Header + 2x2 Analytics Grid
    p1 = Image.new("RGB", (width, height), "#f8fafc")
    d1 = ImageDraw.Draw(p1)
    d1.rounded_rectangle([24, 20, width - 24, 96], radius=8, fill="#ffffff", outline="#d5dbdb", width=2)
    d1.text((42, 32), "WAFBench Analytics Report", fill="#111827", font=fonts["h1"])
    meta = (
        f"Source: {metrics['csv_name']}  |  Requests: {metrics['total']}  |  "
        f"HTTP 403: {metrics['c_403']}  |  WAF Flagged: {metrics['flagged_ratio']}  |  "
        f"Avg Lat: {_fmt_ms(metrics['lat_avg'])}  |  Score sources: {_fmt_score_sources(metrics['score_sources'])}  |  "
        f"Limits: {metrics['limit_provenance']}"
    )
    d1.text((42, 66), meta, fill="#4b5563", font=fonts["small"])
    d1.text((560, 40), metrics["scope"], fill="#4b5563", font=fonts["small"])

    buckets = metrics["buckets"]
    thresh = metrics["threshold_label"]
    tl_series = [
        ("HTTP 403", OUTCOME_COLORS["HTTP 403"], [b["c_403"] for b in buckets]),
        ("HTTP 200", OUTCOME_COLORS["HTTP 200"], [b["c_200"] for b in buckets]),
        ("WAF Flagged", OUTCOME_COLORS["WAF Flagged"], [b["flagged"] for b in buckets]),
    ]
    _pil_draw_line_chart(
        d1,
        (24, 114, 956, 626),
        "Traffic Outcomes Timeline",
        f"Counts for HTTP 403, HTTP 200, inbound flagged (limits {thresh})",
        buckets,
        tl_series,
        metrics["axis_caption"],
        fonts,
    )

    donut_slices = [
        ("HTTP 403", metrics["c_403"], OUTCOME_COLORS["HTTP 403"]),
        ("HTTP 200 (WAF Flagged)", metrics["http_200_flagged"], OUTCOME_COLORS["HTTP 200 (WAF Flagged)"]),
        (
            "HTTP 200 (WAF Unflagged)",
            metrics["http_200_waf_unflagged"],
            OUTCOME_COLORS["HTTP 200 (WAF Unflagged)"],
        ),
        ("HTTP 200 unknown", metrics["http_200_unknown"], "#64748b"),
        ("HTTP 200 Website", metrics["http_200_website"], "#0e7490"),
        ("HTTP 200 (Direct)", metrics["http_200_direct"], OUTCOME_COLORS["HTTP 200 (Direct)"]),
        ("Other / Error", metrics["c_other"], OUTCOME_COLORS["Other / Error"]),
    ]
    _pil_draw_donut_chart(
        d1,
        (974, 114, width - 24, 626),
        "Outcome Distribution",
        "Mutually exclusive request outcomes as percentages",
        donut_slices,
        metrics["total"],
        fonts,
    )

    fam_colors: Dict[str, str] = {}
    all_chart_fams = list(
        dict.fromkeys([f for f, _ in metrics["bar_items"]] + list(metrics["line_series_names"]))
    )
    for idx, fam_name in enumerate(all_chart_fams):
        fam_colors[fam_name] = "#64748b" if fam_name == "Other" else PALETTE[idx % len(PALETTE)]

    explicit_fams = metrics["line_families_explicit"]
    fam_series: List[Tuple[str, str, List[int]]] = []
    for fam_name in metrics["line_series_names"]:
        if fam_name == "Other":
            vals = [
                sum(cnt for k, cnt in b["fam_counts"].items() if k not in explicit_fams)
                for b in buckets
            ]
        else:
            vals = [int(b["fam_counts"].get(fam_name, 0)) for b in buckets]
        fam_series.append((fam_name, fam_colors[fam_name], vals))

    _pil_draw_line_chart(
        d1,
        (24, 644, 956, height - 24),
        "Attack Family Activity",
        "Request counts per attack family across timeline windows",
        buckets,
        fam_series,
        metrics["axis_caption"],
        fonts,
    )
    _pil_draw_hbar_chart(
        d1,
        (974, 644, width - 24, height - 24),
        "Attack Family Totals",
        "Total logged request counts sorted descending",
        metrics["bar_items"],
        fam_colors,
        fonts,
    )

    # Page 2: Verified Summary Tables
    p2 = Image.new("RGB", (width, height), "#f8fafc")
    d2 = ImageDraw.Draw(p2)
    d2.rounded_rectangle([24, 20, width - 24, 86], radius=8, fill="#ffffff", outline="#d5dbdb", width=2)
    d2.text((42, 32), "Verified Session Metrics Summary", fill="#111827", font=fonts["h1"])
    d2.text((560, 40), metrics["scope"], fill="#4b5563", font=fonts["small"])
    d2.text((42, 60), f"CSV: {metrics['csv_name']}  |  Window: {metrics['time_window']}", fill="#4b5563", font=fonts["small"])

    def _draw_table_card(
        box: Tuple[int, int, int, int],
        title: str,
        headers: List[str],
        rows_data: List[List[str]],
        col_x_ratios: List[float],
    ) -> None:
        bx0, by0, bx1, by1 = box
        d2.rounded_rectangle([bx0, by0, bx1, by1], radius=8, fill="#ffffff", outline="#d5dbdb", width=2)
        d2.text((bx0 + 18, by0 + 14), title, fill="#111827", font=fonts["h2"])
        cw = bx1 - bx0 - 48
        col_bounds: List[Tuple[float, float]] = []
        for idx, ratio in enumerate(col_x_ratios):
            col_x = bx0 + 24 + cw * ratio
            col_right = (bx0 + 24 + cw * col_x_ratios[idx + 1] - 10) if (idx + 1 < len(col_x_ratios)) else (bx1 - 24)
            col_bounds.append((col_x, max(24.0, col_right - col_x)))

        hy = by0 + 48
        d2.rectangle([bx0 + 18, hy, bx1 - 18, hy + 28], fill="#f1f5f9")
        for h_txt, (col_x, max_col_w) in zip(headers, col_bounds):
            fitted_h = _pil_fit_single_line(d2, h_txt, fonts["small_bold"], max_col_w)
            d2.text((col_x, hy + 6), fitted_h, fill="#334155", font=fonts["small_bold"])

        ry = hy + 34
        line_h = 17
        for row_vals in rows_data:
            wrapped_cells = [
                _pil_wrap_text(d2, str(val_txt), fonts["small"], max_col_w, max_lines=2)
                for val_txt, (_, max_col_w) in zip(row_vals, col_bounds)
            ]
            num_lines = max((len(lines) for lines in wrapped_cells), default=1)
            row_h = max(28, 10 + line_h * num_lines)
            if ry + row_h > by1 - 10:
                break
            for lines, (col_x, _) in zip(wrapped_cells, col_bounds):
                for li, line_txt in enumerate(lines):
                    d2.text((col_x, ry + 4 + li * line_h), line_txt, fill="#1f2937", font=fonts["small"])
            d2.line([(bx0 + 18, ry + row_h - 2), (bx1 - 18, ry + row_h - 2)], fill="#e5e7eb", width=1)
            ry += row_h

    total = metrics["total"]
    kpi_table = [
        ["Requests In Report", str(total), "Rows in the exported CSV"],
        ["HTTP 403", f"{metrics['c_403']} ({_fmt_pct(metrics['c_403'], total)})", "Client status only"],
        ["HTTP 200 (WAF Flagged)", f"{metrics['http_200_flagged']} ({_fmt_pct(metrics['http_200_flagged'], total)})", f"Score >= {thresh}"],
        ["HTTP 200 (WAF Unflagged)", f"{metrics['http_200_waf_unflagged']} ({_fmt_pct(metrics['http_200_waf_unflagged'], total)})", f"Score < {thresh}"],
        ["200 Direct / unknown / web", f"{metrics['http_200_direct']} / {metrics['http_200_unknown']} / {metrics['http_200_website']}", "No inbound label"],
        ["Other / Error", f"{metrics['c_other']} ({_fmt_pct(metrics['c_other'], total)})", "Non-200/403"],
        ["WAF Flagged", f"{metrics['flagged_ratio']}", "Inbound only"],
        ["Latency p50 / p95", f"{_fmt_ms(metrics['lat_p50'])} / {_fmt_ms(metrics['lat_p95'])}", "Details below"],
        ["Audit coverage", metrics["audit_coverage"], "BR N/A"],
        ["Outbound / either", f"{metrics['outbound_ratio']} / {metrics['either_hits']}", "Recorded limits"],
    ]
    _draw_table_card(
        (24, 104, 920, 480),
        "Overall Session KPIs",
        ["Metric", "Value", "Notes"],
        kpi_table,
        [0.0, 0.30, 0.68],
    )

    rule_table = [
        [rid, str(cnt), _fmt_pct(cnt, total)] for rid, cnt in metrics["top_rules"][:10]
    ] or [["None", "0", "0.0%"]]
    _draw_table_card(
        (938, 104, width - 24, 480),
        "Top Triggered CRS Rules",
        ["Rule ID", "Hits", "Share"],
        rule_table,
        [0.0, 0.52, 0.76],
    )

    state_table = [
        [
            st,
            str(info["total"]),
            str(info["c_403"]),
            str(info["c_200"]),
            str(info["c_other"]),
            str(info["flagged"]),
            _fmt_ms(info["avg_lat_ms"]),
        ]
        for st, info in metrics["by_state"].items()
    ]
    _draw_table_card(
        (24, 500, 760, 716),
        "State Breakdown",
        ["State", "Total", "403", "200", "Other", "Flagged", "Avg Lat"],
        state_table,
        [0.0, 0.28, 0.39, 0.49, 0.59, 0.70, 0.84],
    )

    latency_table = latency_rows(metrics["latency"])
    _draw_table_card(
        (24, 734, 760, height - 24),
        "Latency (ms)",
        LATENCY_COLUMNS,
        latency_table,
        [0.0, 0.26, 0.41, 0.53, 0.65, 0.77, 0.89],
    )
    percentiles, valid = LATENCY_LEGEND.split(" Valid: ")
    note_y = 734 + 86 + 28 * len(latency_table)
    for i, note in enumerate((percentiles, f"Valid: {valid}", latency_warning(metrics["latency"]))):
        d2.text((42, note_y + 15 * i), note, fill="#4b5563", font=fonts["small"])

    family_table = [
        [
            fam,
            str(info["total"]),
            _fmt_pct(info["total"], total),
            str(info["c_403"]),
            str(info["c_200"]),
            str(info["c_other"]),
            str(info["flagged"]),
            _fmt_ms(info["avg_lat_ms"]),
            ", ".join(rid for rid, _ in info["top_rules"][:3]) or "-",
        ]
        for fam, info in metrics["by_family"].items()
    ]
    _draw_table_card(
        (778, 500, width - 24, height - 24),
        "Attack Family Breakdown",
        ["Family", "Total", "Share", "403", "200", "Other", "Flagged", "Avg Lat", "Top Rules"],
        family_table,
        [0.0, 0.21, 0.28, 0.35, 0.42, 0.49, 0.57, 0.66, 0.77],
    )

    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    p1.save(str(pdf_path), "PDF", resolution=150.0, save_all=True, append_images=[p2])


def generate_pdf_report(
    csv_path: str | Path,
    pdf_path: str | Path | None = None,
    inbound_threshold: Optional[int] = None,
) -> Path:
    """Generates a 2x2 visual analytics + verified summary PDF from a WAFBench session CSV."""
    src = Path(csv_path)
    out = Path(pdf_path) if pdf_path is not None else src.with_suffix(".pdf")
    if out.exists():
        raise FileExistsError("Choose a new report filename to preserve the existing snapshot")
    metrics = compute_report_metrics(src, inbound_threshold=inbound_threshold)
    html_doc = _build_html_report(metrics)

    if not _render_pdf_chromium(html_doc, out):
        _render_pdf_pil(metrics, out)

    if not _is_valid_pdf(out):
        raise RuntimeError(f"Failed to generate valid PDF report at {out}")

    return out


def open_pdf_safely(
    pdf_path: str | Path,
    allow_open: bool = True,
) -> Tuple[bool, str]:
    """Opens generated PDF with xdg-open only in safe interactive desktop contexts."""
    if not allow_open:
        return False, "Viewer launch disabled by caller"
    if os.environ.get("WAFBENCH_NO_OPEN_PDF") == "1":
        return False, "Viewer launch disabled by WAFBENCH_NO_OPEN_PDF=1"
    if os.environ.get("WAFBENCH_NO_OPEN") == "1":
        return False, "Viewer launch disabled by WAFBENCH_NO_OPEN=1"
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False, "Viewer launch skipped during pytest execution"
    if "pytest" in sys.modules:
        return False, "Viewer launch skipped when pytest module is loaded"
    if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        return False, "No desktop display environment (DISPLAY and WAYLAND_DISPLAY unset)"

    opener = shutil.which("xdg-open")
    if not opener:
        return False, "xdg-open binary not found"

    target = Path(pdf_path)
    if not target.exists():
        return False, f"PDF file not found: {target}"

    try:
        subprocess.Popen(
            [opener, str(target)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True, f"Opened PDF via xdg-open: {target}"
    except OSError as exc:
        return False, f"Failed to launch xdg-open: {exc}"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a 2x2 WAFBench analytics PDF report from a 16-column session CSV."
    )
    parser.add_argument("csv_path", help="Path to the WAFBench session CSV file.")
    parser.add_argument("-o", "--output", dest="pdf_path", default=None, help="Output PDF path.")
    parser.add_argument("--open", action="store_true", help="Open generated PDF with xdg-open if available.")
    args = parser.parse_args(argv)

    out_path = generate_pdf_report(args.csv_path, args.pdf_path)
    print(f"Generated PDF report: {out_path}")
    if args.open:
        opened, reason = open_pdf_safely(out_path, allow_open=True)
        print(reason if opened else f"Skipped viewer launch: {reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
