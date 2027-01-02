"""Unit tests for G5.4 QA harness utilities (5,000-ID generator & PTY summary math)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from qa.generate_load_5k import generate_dataset
from qa.pty_bench import CSV_COLUMNS, linear_percentile, summarize_runs, write_outputs


def test_generate_load_5k_unique_and_deterministic(tmp_path: Path):
    m1 = generate_dataset(tmp_path / "run1", count=5000)
    m2 = generate_dataset(tmp_path / "run2", count=5000)

    assert m1["rows"] == 5000
    assert m1["unique_ids"] == 5000
    assert m1["sha256"] == m2["sha256"]

    data_file = tmp_path / "run1" / m1["file"]
    assert hashlib.sha256(data_file.read_bytes()).hexdigest() == m1["sha256"]
    rows = json.loads(data_file.read_text(encoding="utf-8"))
    ids = [r["correlation_id"] for r in rows]
    assert len(ids) == 5000
    assert len(set(ids)) == 5000
    assert all(r["synthetic_load_only"] is True for r in rows)


def test_pty_bench_linear_percentile_matches_g4_spec():
    # §4 spec: 50 numbers 1..50 => p50 = 25.5, p95 = 47.55
    seq = [float(x) for x in range(1, 51)]
    assert round(linear_percentile(seq, 0.50), 6) == 25.5
    assert round(linear_percentile(seq, 0.95), 6) == 47.55
    assert linear_percentile([], 0.50) is None


def test_pty_bench_csv_columns_and_summary(tmp_path: Path):
    assert len(CSV_COLUMNS) == 27
    sample_rows = [
        {col: "" for col in CSV_COLUMNS}
        | {
            "run_id": "r-warm",
            "task": "G5.4",
            "phase": "before",
            "warmup": "true",
            "t0": "100.0",
            "t1": "2.5",
        },
        {col: "" for col in CSV_COLUMNS}
        | {
            "run_id": "r-1",
            "task": "G5.4",
            "phase": "before",
            "warmup": "false",
            "t0": "110.0",
            "t1": "0.4",
            "key2": "0.5",
            "t2": "0.6",
            "key4": "0.7",
            "t4": "0.9",
            "key5": "1.0",
            "t5": "1.3",
            "exit_code": 0,
            "error": "",
        },
        {col: "" for col in CSV_COLUMNS}
        | {
            "run_id": "r-2",
            "task": "G5.4",
            "phase": "before",
            "warmup": "false",
            "t0": "120.0",
            "t1": "0.6",
            "key2": "0.7",
            "t2": "0.9",
            "key4": "1.0",
            "t4": "1.4",
            "key5": "1.5",
            "t5": "2.0",
            "exit_code": 0,
            "error": "",
        },
    ]
    write_outputs(tmp_path, sample_rows, sample_trace="Studio Send Probe")
    summary = summarize_runs(sample_rows)
    assert summary["total_runs"] == 3
    assert summary["valid_measured_runs"] == 2  # warmup excluded
    assert summary["metrics"]["t1_from_t0"]["p50"] == 0.5
    assert (tmp_path / "pty-runs.csv").is_file()
    assert (tmp_path / "timings.json").is_file()
