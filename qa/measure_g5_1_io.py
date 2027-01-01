"""Measure G5.1 target loading & corpus sync I/O counts (before/after).

Simulates session startup + 3 rounds of tab switching (`Studio <-> Local QA <-> Matrix`)
by invoking the same target-registry entry points (`builtin_targets`, `load_target_profile`)
used by the TUI views, while counting:
  - sync_calls: invocations of `sync_exploitable_malicious`
  - file_reads: `Path.read_text` calls under `corpus/`
  - file_writes: `Path.write_text` calls under `corpus/`
  - elapsed_ms: monotonic wall-clock duration

Outputs `io-counts.csv` and `invalidation.json` to `--out-dir`.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any, Dict, List
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import runner.targets.schema as target_schema
import runner.targets.sync as target_sync


def measure_session_and_tab_switches(phase: str, rounds: int = 3) -> List[Dict[str, Any]]:
    """Records I/O and sync counts for startup and `rounds` tab-switch cycles."""
    rows: List[Dict[str, Any]] = []
    corpus_root = (REPO_ROOT / "corpus").resolve()

    orig_read_text = Path.read_text
    orig_write_text = Path.write_text
    orig_sync_fn = target_sync.sync_exploitable_malicious
    orig_schema_sync = getattr(target_schema, "sync_exploitable_malicious", None)

    counters = {"sync_calls": 0, "file_reads": 0, "file_writes": 0}

    def counted_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        try:
            if self.resolve().is_relative_to(corpus_root):
                counters["file_reads"] += 1
        except OSError:
            pass
        return orig_read_text(self, *args, **kwargs)

    def counted_write_text(self: Path, *args: Any, **kwargs: Any) -> int:
        try:
            if self.resolve().is_relative_to(corpus_root):
                counters["file_writes"] += 1
        except OSError:
            pass
        return orig_write_text(self, *args, **kwargs)

    def counted_sync(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        counters["sync_calls"] += 1
        return orig_sync_fn(*args, **kwargs)

    def _run_step(step_name: str, fn: Any) -> None:
        counters["sync_calls"] = 0
        counters["file_reads"] = 0
        counters["file_writes"] = 0
        t0 = time.monotonic()
        fn()
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)
        rows.append(
            {
                "phase": phase,
                "step": step_name,
                "sync_calls": counters["sync_calls"],
                "file_reads": counters["file_reads"],
                "file_writes": counters["file_writes"],
                "elapsed_ms": elapsed_ms,
                "measured_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
        )

    # Reset any in-process target cache if present so startup measurement is clean.
    if hasattr(target_schema, "invalidate_target_cache"):
        target_schema.invalidate_target_cache()

    patches = [
        patch.object(Path, "read_text", counted_read_text),
        patch.object(Path, "write_text", counted_write_text),
        patch.object(target_sync, "sync_exploitable_malicious", counted_sync),
    ]
    if orig_schema_sync is not None:
        patches.append(patch.object(target_schema, "sync_exploitable_malicious", counted_sync))

    with patches[0], patches[1], patches[2]:
        if len(patches) == 4:
            cm = patches[3]
            cm.__enter__()
        else:
            cm = None
        try:
            # Startup: Studio compose + LocalQA compose + initial target profile load
            def _startup() -> None:
                target_schema.builtin_targets()
                target_schema.load_target_profile("lab_express")
                target_schema.builtin_targets()

            _run_step("startup", _startup)

            # 3 rounds of switching across Studio -> LocalQA -> Matrix -> Studio
            for idx in range(1, rounds + 1):
                def _tab_round() -> None:
                    target_schema.builtin_targets()
                    target_schema.load_target_profile("juiceshop")
                    target_schema.load_target_profile("wordpress")
                    target_schema.load_target_profile("lab_express")

                _run_step(f"tab_switch_round_{idx}", _tab_round)
        finally:
            if cm is not None:
                cm.__exit__(None, None, None)

    return rows


def measure_invalidation_scenario(phase: str) -> Dict[str, Any]:
    """Tests G5.1-AC2 on an isolated temp copy of a target JSON profile."""
    with tempfile.TemporaryDirectory(prefix="g5_1_inv_") as tmp:
        profile_path = Path(tmp) / "custom_target.json"
        profile_v1 = {
            "target_id": "temp_qa",
            "display_name": "Temp QA Target v1",
            "evidence_mode": "M2_GRAYBOX",
            "gateway_url": "http://127.0.0.1:8080",
            "direct_url": "http://127.0.0.1:8009",
            "host_header": "localhost",
            "corpus_dir": "corpus/targets/portable_qa",
            "oracle_type": "http_contract",
            "backend_host": "127.0.0.1",
            "backend_port": 8009,
        }
        profile_path.write_text(json.dumps(profile_v1), encoding="utf-8")

        p1 = target_schema.load_target_profile(str(profile_path))

        # Mutate source file and call load_target_profile twice
        profile_v2 = dict(profile_v1, display_name="Temp QA Target v2")
        time.sleep(0.02)
        profile_path.write_text(json.dumps(profile_v2), encoding="utf-8")

        orig_read_text = Path.read_text
        reads_after_change = 0

        def counted_read(self: Path, *args: Any, **kwargs: Any) -> str:
            nonlocal reads_after_change
            if self.resolve() == profile_path.resolve():
                reads_after_change += 1
            return orig_read_text(self, *args, **kwargs)

        with patch.object(Path, "read_text", counted_read):
            p2 = target_schema.load_target_profile(str(profile_path))
            p3 = target_schema.load_target_profile(str(profile_path))

        return {
            "phase": phase,
            "measured_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "initial_display_name": p1.display_name,
            "after_change_display_name": p2.display_name,
            "second_read_display_name": p3.display_name,
            "reads_for_two_refreshes_after_single_change": reads_after_change,
            "matches_direct_read": p2.display_name == "Temp QA Target v2" and p3.display_name == "Temp QA Target v2",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure G5.1 target loading & sync I/O counts.")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--phase", default="before", choices=("before", "after"))
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    rows = measure_session_and_tab_switches(phase=args.phase, rounds=args.rounds)
    csv_path = args.out_dir / "io-counts.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["phase", "step", "sync_calls", "file_reads", "file_writes", "elapsed_ms", "measured_utc"],
        )
        writer.writeheader()
        writer.writerows(rows)

    inv = measure_invalidation_scenario(phase=args.phase)
    (args.out_dir / "invalidation.json").write_text(json.dumps(inv, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({"io_counts": rows, "invalidation": inv}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
