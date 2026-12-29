"""Real-PTY startup & navigation latency harness for G5.4 (T0-T5, P1-P5).

Measures monotonic timestamps (`time.monotonic()`) from outside a real POSIX PTY
running the real WAFBench TUI process:
  T0: right before spawning the process in the PTY
  T1: first Studio frame showing primary interactive controls
  T2: after T1, send a local read/navigation key and observe rendered change
  T3: verified target/Docker/mode state (or timeout/unverified status)
  T4: open Logs view and observe first scrollable page
  T5: open Matrix view and observe table or empty-state reason

Outputs:
  - pty-runs.csv (exact 27 columns required by G3-G7 Implementation Guide §5)
  - timings.json (linear-interpolation p50/p95 summary, environment & clock info)
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import shlex
import signal
import struct
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import uuid

try:
    import fcntl
    import pty
    import termios

    POSIX_PTY_AVAILABLE = True
except ImportError:
    POSIX_PTY_AVAILABLE = False

CSV_COLUMNS = [
    "run_id",
    "task",
    "phase",
    "env",
    "terminal",
    "launcher",
    "image_digest",
    "warmup",
    "temperature",
    "data_sha256",
    "rows",
    "delay_source",
    "delay_ms",
    "pair_id",
    "t0",
    "t1",
    "t2",
    "key2",
    "t3",
    "key4",
    "t4",
    "key5",
    "t5",
    "mode_expected",
    "mode_seen",
    "exit_code",
    "error",
]

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[@-Z\\-_]")

# Rendered-frame markers (post-ANSI strip) indicating real UI frames, not import/mount logs.
STUDIO_MARKERS = ("3-TIER EVIDENCE", "CASES", "Burst")
MODE_MARKERS = ("verified", "unverified", "Blocking", "DetectionOnly")
LOGS_MARKERS = ("SUMMARY", "SESSION LOGS", "REQUEST LOGS", "rows (showing")
MATRIX_MARKERS = ("3-STATE EXECUTION MATRIX", "Run Filter:")


def strip_ansi(raw: str) -> str:
    return ANSI_ESCAPE_RE.sub("", raw)


def linear_percentile(values: Sequence[float], q: float) -> Optional[float]:
    """Linear interpolation percentile matching §4 of the G3-G7 guide."""
    clean = sorted(v for v in values if v is not None)
    n = len(clean)
    if n == 0:
        return None
    h = (n - 1) * q
    i = int(h)
    f = h - i
    return clean[i] + f * (clean[min(i + 1, n - 1)] - clean[i])


def _set_pty_winsize(fd: int, cols: int, rows: int) -> None:
    if not POSIX_PTY_AVAILABLE:
        return
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)


def _read_until_markers(
    master_fd: int,
    markers: Sequence[str],
    deadline: float,
    buf: List[str],
    require_all: bool = False,
) -> Optional[float]:
    """Reads PTY chunks until marker(s) appear in stripped output or deadline expires."""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        rlist, _, _ = select.select([master_fd], [], [], min(0.05, remaining))
        if not rlist:
            continue
        try:
            chunk = os.read(master_fd, 8192)
        except OSError:
            return None
        if not chunk:
            return None
        buf.append(chunk.decode("utf-8", errors="replace"))
        joined = strip_ansi("".join(buf))
        if require_all:
            if all(m in joined for m in markers):
                return time.monotonic()
        else:
            if any(m in joined for m in markers):
                return time.monotonic()


def _detect_seen_mode(text: str) -> str:
    for mode in ("Blocking", "DetectionOnly", "Direct-to-App", "Unverified", "Offline"):
        if mode in text:
            return mode
    return "unknown"


def run_single_pty_trial(
    cmd: Sequence[str],
    *,
    cols: int,
    rows: int,
    timeout_s: float,
    env_overrides: Optional[Dict[str, str]] = None,
    task: str = "G5.4",
    phase: str = "before",
    env_label: str = "E3",
    launcher: str = "local",
    image_digest: str = "",
    warmup: bool = False,
    temperature: str = "warm",
    data_sha256: str = "",
    data_rows: int = 0,
    delay_source: str = "none",
    delay_ms: int = 0,
    pair_id: str = "",
    mode_expected: str = "",
) -> Tuple[Dict[str, Any], str]:
    """Spawns `cmd` inside a real POSIX PTY and captures T0..T5 monotonic timestamps."""
    if not POSIX_PTY_AVAILABLE:
        raise RuntimeError(
            "POSIX PTY (`pty`, `termios`, `fcntl`) is required. Run this harness inside Linux / WSL2."
        )

    run_id = str(uuid.uuid4())
    proc_env = os.environ.copy()
    proc_env["TERM"] = "xterm-256color"
    proc_env["COLUMNS"] = str(cols)
    proc_env["LINES"] = str(rows)
    if env_overrides:
        proc_env.update(env_overrides)

    master_fd, slave_fd = pty.openpty()
    _set_pty_winsize(slave_fd, cols, rows)

    buf: List[str] = []
    t0 = time.monotonic()
    t1 = t2 = key2 = t3 = key4 = t4 = key5 = t5 = None
    exit_code: Optional[int] = None
    error_msg = ""

    proc = subprocess.Popen(
        list(cmd),
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=proc_env,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave_fd)

    try:
        # T1: First Studio frame with interactive controls
        t1 = _read_until_markers(master_fd, STUDIO_MARKERS, t0 + timeout_s, buf, require_all=False)
        if t1 is None:
            error_msg = "timeout_waiting_t1_studio_frame"
        else:
            # T2: Local read/navigation key after T1 (Tab to move focus inside Studio)
            key2 = time.monotonic()
            os.write(master_fd, b"\t")
            before_len = sum(len(x) for x in buf)
            deadline_t2 = key2 + min(5.0, timeout_s)
            while time.monotonic() < deadline_t2:
                rlist, _, _ = select.select([master_fd], [], [], 0.05)
                if rlist:
                    try:
                        chunk = os.read(master_fd, 8192)
                    except OSError:
                        break
                    if chunk:
                        buf.append(chunk.decode("utf-8", errors="replace"))
                        if sum(len(x) for x in buf) > before_len:
                            t2 = time.monotonic()
                            break

            # T3: Mode/readiness verification visible in stream
            joined_now = strip_ansi("".join(buf))
            if any(m in joined_now for m in MODE_MARKERS):
                t3 = time.monotonic()
            else:
                t3 = _read_until_markers(master_fd, MODE_MARKERS, t0 + timeout_s, buf, require_all=False)

            # T4: Open Logs tab ('l' binding on WAFBenchTUI) and measure rendered first page
            key4 = time.monotonic()
            os.write(master_fd, b"\x1bl")
            buf_t4: List[str] = []
            t4 = _read_until_markers(master_fd, LOGS_MARKERS, key4 + min(5.0, timeout_s), buf_t4, require_all=False)
            buf.extend(buf_t4)

            # T5: Open Matrix view ('2' binding) and measure rendered table or empty-state reason
            key5 = time.monotonic()
            os.write(master_fd, b"\x1b2")
            buf_t5: List[str] = []
            t5 = _read_until_markers(master_fd, MATRIX_MARKERS, key5 + min(5.0, timeout_s), buf_t5, require_all=False)
            buf.extend(buf_t5)

            # Return to Studio ('1') and quit cleanly with Esc + 'q' (WAFBenchTUI binding)
            os.write(master_fd, b"\x1b1")
            time.sleep(0.05)
            os.write(master_fd, b"\x1bq")
            try:
                exit_code = proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                os.write(master_fd, b"\x03")
                try:
                    exit_code = proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                    exit_code = proc.wait(timeout=2.0)
                    error_msg = (error_msg + ";forced_sigterm_on_exit").lstrip(";")
    except Exception as exc:
        error_msg = f"harness_exception:{type(exc).__name__}:{exc}"
    finally:
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
            exit_code = proc.wait()
        try:
            os.close(master_fd)
        except OSError:
            pass

    stripped = strip_ansi("".join(buf))
    mode_seen = _detect_seen_mode(stripped)

    def _rel(ts: Optional[float]) -> str:
        return "" if ts is None else f"{ts - t0:.6f}"

    row = {
        "run_id": run_id,
        "task": task,
        "phase": phase,
        "env": env_label,
        "terminal": f"{cols}x{rows}",
        "launcher": launcher,
        "image_digest": image_digest,
        "warmup": str(warmup).lower(),
        "temperature": temperature,
        "data_sha256": data_sha256,
        "rows": data_rows,
        "delay_source": delay_source,
        "delay_ms": delay_ms,
        "pair_id": pair_id,
        "t0": f"{t0:.6f}",
        "t1": _rel(t1),
        "t2": _rel(t2),
        "key2": _rel(key2),
        "t3": _rel(t3),
        "key4": _rel(key4),
        "t4": _rel(t4),
        "key5": _rel(key5),
        "t5": _rel(t5),
        "mode_expected": mode_expected,
        "mode_seen": mode_seen,
        "exit_code": "" if exit_code is None else exit_code,
        "error": error_msg,
    }
    return row, stripped


def summarize_runs(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Computes p50/p95 summaries on valid non-warmup runs."""
    valid = [r for r in rows if r.get("warmup") != "true" and not r.get("error")]

    def _vals(col: str, base_col: Optional[str] = None) -> List[float]:
        out: List[float] = []
        for r in valid:
            v = r.get(col, "")
            if v == "":
                continue
            if base_col:
                b = r.get(base_col, "")
                if b == "":
                    continue
                out.append(float(v) - float(b))
            else:
                out.append(float(v))
        return out

    t1 = _vals("t1")
    t2 = _vals("t2")
    t2_delta = _vals("t2", "key2")
    t4_delta = _vals("t4", "key4")
    t5_delta = _vals("t5", "key5")

    def _stats(vals: List[float]) -> Dict[str, Optional[float]]:
        if not vals:
            return {"count": 0, "min": None, "p50": None, "p95": None, "max": None}
        return {
            "count": len(vals),
            "min": round(min(vals), 6),
            "p50": round(linear_percentile(vals, 0.50) or 0.0, 6),
            "p95": round(linear_percentile(vals, 0.95) or 0.0, 6),
            "max": round(max(vals), 6),
        }

    return {
        "clock": "time.monotonic",
        "unit": "seconds",
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "total_runs": len(rows),
        "valid_measured_runs": len(valid),
        "failed_runs": sum(1 for r in rows if r.get("error")),
        "metrics": {
            "t1_from_t0": _stats(t1),
            "t2_from_t0": _stats(t2),
            "t2_from_key2": _stats(t2_delta),
            "t4_from_key4": _stats(t4_delta),
            "t5_from_key5": _stats(t5_delta),
        },
    }


def write_outputs(out_dir: Path, rows: Sequence[Dict[str, Any]], sample_trace: str = "") -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "pty-runs.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    summary = summarize_runs(rows)
    (out_dir / "timings.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if sample_trace:
        (out_dir / "sample-trace.txt").write_text(sample_trace[:16000], encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="G5.4 real-PTY TUI latency benchmark harness.")
    parser.add_argument("--cmd", required=True, help="Command to run inside PTY (e.g. 'python3 -m tui.app').")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory for pty-runs.csv & timings.json.")
    parser.add_argument("--runs", type=int, default=30, help="Number of measured runs (default: 30).")
    parser.add_argument("--warmup", type=int, default=1, help="Number of warmup runs before measured runs.")
    parser.add_argument("--cols", type=int, default=150, help="Terminal columns (150 or 120).")
    parser.add_argument("--rows-term", type=int, default=42, help="Terminal rows (42 or 36).")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-trial timeout in seconds.")
    parser.add_argument("--task", default="G5.4")
    parser.add_argument("--phase", default="before", choices=("before", "after"))
    parser.add_argument("--env-label", default="E3")
    parser.add_argument("--launcher", default="local")
    parser.add_argument("--temperature", default="warm", choices=("warm", "cold"))
    parser.add_argument("--data-file", type=Path, default=None, help="Optional session dataset path for SHA256 logging.")
    parser.add_argument("--session-run-id", default="", help="Optional WAFBENCH_SESSION_RUN_ID override for P4 load testing.")
    parser.add_argument("--delay-source", default="none")
    parser.add_argument("--delay-ms", type=int, default=0)
    parser.add_argument("--mode-expected", default="")
    args = parser.parse_args()

    data_sha = ""
    data_rows = 0
    if args.data_file and args.data_file.is_file():
        raw = args.data_file.read_bytes()
        data_sha = hashlib.sha256(raw).hexdigest()
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, list):
                data_rows = len(parsed)
        except ValueError:
            pass

    cmd = shlex.split(args.cmd)
    all_rows: List[Dict[str, Any]] = []
    first_trace = ""

    env_overrides: Dict[str, str] = {}
    if args.data_file and args.data_file.is_file():
        env_overrides["WAFBENCH_SESSION_FILE"] = str(args.data_file.resolve())
        if args.session_run_id:
            env_overrides["WAFBENCH_SESSION_RUN_ID"] = args.session_run_id

    for idx in range(args.warmup + args.runs):
        is_warmup = idx < args.warmup
        row, trace = run_single_pty_trial(
            cmd,
            cols=args.cols,
            rows=args.rows_term,
            timeout_s=args.timeout,
            env_overrides=env_overrides or None,
            task=args.task,
            phase=args.phase,
            env_label=args.env_label,
            launcher=args.launcher,
            warmup=is_warmup,
            temperature=args.temperature,
            data_sha256=data_sha,
            data_rows=data_rows,
            delay_source=args.delay_source,
            delay_ms=args.delay_ms,
            mode_expected=args.mode_expected,
        )
        all_rows.append(row)
        if not first_trace and not is_warmup:
            first_trace = trace

    write_outputs(args.out_dir, all_rows, sample_trace=first_trace)
    print(json.dumps(summarize_runs(all_rows), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
