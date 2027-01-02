"""Deterministic 5,000-ID synthetic session log generator for G5.3 / G5.4 (P4).

This data is strictly for UI/pagination performance testing (P4) and must NEVER
be mixed into WAF KPI calculations.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List
import uuid

GENERATOR_VERSION = "1.0.0"
DEFAULT_ROWS = 5000
DEFAULT_SEED_NAMESPACE = uuid.UUID("7f3c9d10-4b2a-4e8f-9c11-5a2d8e4b6f01")


def build_synthetic_rows(
    count: int = DEFAULT_ROWS,
    target: str = "juiceshop",
    fixed_mode: str | None = None,
) -> List[Dict[str, Any]]:
    """Builds `count` deterministic session rows with unique UUIDv4-formatted IDs."""
    base_time = datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc)
    families = ("SQLI", "XSS", "PATH", "SSRF")
    modes = ("Blocking", "DetectionOnly", "Direct-to-App")
    rows: List[Dict[str, Any]] = []

    for idx in range(count):
        # Deterministic unique UUID per index so runs are reproducible across machines.
        cid = str(uuid.uuid5(DEFAULT_SEED_NAMESPACE, f"g5-p4-row-{idx:06d}"))
        ts = (base_time + timedelta(milliseconds=idx * 250)).isoformat().replace("+00:00", "Z")
        family = families[idx % len(families)]
        mode = fixed_mode if fixed_mode else modes[idx % len(modes)]
        is_malicious = (idx % 2) == 0
        http_status = 403 if (mode == "Blocking" and is_malicious) else 200
        latency_ms = round(3.0 + ((idx * 17) % 450) / 10.0, 2)
        inbound_score = 10 if (mode != "Direct-to-App" and is_malicious) else 0
        rows.append(
            {
                "timestamp": ts,
                "correlation_id": cid,
                "run_id": "g5_p4_synthetic_run_01",
                "target": target,
                "state": mode,
                "case_id": f"{family}-{(idx % 50) + 1:03d}",
                "family": family,
                "label": "malicious" if is_malicious else "benign",
                "http_status": http_status,
                "latency_ms": latency_ms,
                "inbound_score": inbound_score if mode != "Direct-to-App" else None,
                "outbound_score": 0 if mode != "Direct-to-App" else None,
                "inbound_threshold": 5 if mode != "Direct-to-App" else None,
                "outbound_threshold": 4 if mode != "Direct-to-App" else None,
                "score_source": "synthetic_g5_p4",
                "audit_status": "matched" if mode != "Direct-to-App" else "not_applicable",
                "waf_action": "blocked" if http_status == 403 else "logged",
                "verdict": "PASS" if is_malicious and http_status == 403 else "OBSERVED",
                "synthetic_load_only": True,
            }
        )
    return rows


def generate_dataset(
    out_dir: Path,
    count: int = DEFAULT_ROWS,
    target: str = "juiceshop",
    fixed_mode: str | None = None,
) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = build_synthetic_rows(count=count, target=target, fixed_mode=fixed_mode)
    ids = [r["correlation_id"] for r in rows]
    if len(ids) != count or len(set(ids)) != count:
        raise AssertionError("Generated dataset must have unique correlation_id per row")

    data_path = out_dir / f"session_{count}.json"
    payload = json.dumps(rows, ensure_ascii=False, indent=2) + "\n"
    data_path.write_text(payload, encoding="utf-8")
    sha256 = hashlib.sha256(data_path.read_bytes()).hexdigest()

    manifest = {
        "purpose": "G5.3/G5.4 P4 UI pagination & export performance load test only (non-KPI)",
        "generator": "qa/generate_load_5k.py",
        "generator_version": GENERATOR_VERSION,
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "seed_namespace": str(DEFAULT_SEED_NAMESPACE),
        "target": target,
        "rows": count,
        "unique_ids": len(set(ids)),
        "file": data_path.name,
        "sha256": sha256,
    }
    manifest_path = out_dir / f"session_{count}_manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic 5,000-ID synthetic session log for G5 P4.")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory to write dataset and manifest.")
    parser.add_argument("--rows", type=int, default=DEFAULT_ROWS, help="Number of rows to generate (default: 5000).")
    parser.add_argument("--target", default="juiceshop", help="Synthetic target name.")
    parser.add_argument("--mode", default="", help="Optional fixed state (e.g. DetectionOnly) so all rows match default view.")
    args = parser.parse_args()

    manifest = generate_dataset(
        args.out_dir,
        count=args.rows,
        target=args.target,
        fixed_mode=(args.mode or None),
    )
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
