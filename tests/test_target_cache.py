"""Tests for G5.1: load target list once, separate sync, cache with invalidation & locking."""

from __future__ import annotations

import json
from pathlib import Path
import threading
import time
from unittest.mock import patch

import pytest

import runner.targets.schema as target_schema
import runner.targets.sync as target_sync


def _make_profile_dict(name: str = "Temp QA v1") -> dict:
    return {
        "target_id": "temp_qa",
        "display_name": name,
        "evidence_mode": "M2_GRAYBOX",
        "gateway_url": "http://127.0.0.1:8080",
        "direct_url": "http://127.0.0.1:8009",
        "host_header": "localhost",
        "corpus_dir": "corpus/targets/portable_qa",
        "oracle_type": "http_contract",
        "backend_host": "127.0.0.1",
        "backend_port": 8009,
    }


def test_builtin_targets_does_not_trigger_corpus_sync_or_writes():
    """G5.1-AC1: loading targets and switching tabs 3 rounds must do 0 syncs and 0 writes."""
    if hasattr(target_schema, "invalidate_target_cache"):
        target_schema.invalidate_target_cache()

    sync_calls = 0

    def fail_if_called(*args, **kwargs):
        nonlocal sync_calls
        sync_calls += 1
        return {}

    with patch.object(target_sync, "sync_exploitable_malicious", side_effect=fail_if_called):
        if hasattr(target_schema, "sync_exploitable_malicious"):
            cm = patch.object(target_schema, "sync_exploitable_malicious", side_effect=fail_if_called)
            cm.__enter__()
        else:
            cm = None
        try:
            # Startup + 3 tab-switch rounds
            first = target_schema.builtin_targets()
            for _ in range(3):
                reg = target_schema.builtin_targets()
                assert set(reg.keys()) == set(first.keys())
                assert target_schema.load_target_profile("lab_express").target_id == "lab_express"
                assert target_schema.load_target_profile("juiceshop").target_id == "juiceshop"
                assert target_schema.load_target_profile("wordpress").target_id == "wordpress"
        finally:
            if cm is not None:
                cm.__exit__(None, None, None)

    assert sync_calls == 0


def test_builtin_targets_rebuilds_only_when_env_config_changes(monkeypatch):
    """G5.1-AC2: env config change invalidates cache; repeated calls reuse cached registry."""
    if hasattr(target_schema, "invalidate_target_cache"):
        target_schema.invalidate_target_cache()

    monkeypatch.setenv("GATEWAY_PORT", "8080")
    reg1 = target_schema.builtin_targets()
    reg2 = target_schema.builtin_targets()
    assert reg1["lab_express"].gateway_url == "http://127.0.0.1:8080"
    assert reg1 is not reg2  # returns defensive shallow copy
    assert reg1["lab_express"] is reg2["lab_express"]  # reuses cached immutable TargetProfile

    monkeypatch.setenv("GATEWAY_PORT", "9090")
    reg3 = target_schema.builtin_targets()
    reg4 = target_schema.builtin_targets()
    assert reg3["lab_express"].gateway_url == "http://127.0.0.1:9090"
    assert reg3["lab_express"] is reg4["lab_express"]


def test_file_profile_cache_invalidates_once_on_change(tmp_path: Path):
    """G5.1-AC2: mutating a file source then refreshing twice reads disk only once."""
    if hasattr(target_schema, "invalidate_target_cache"):
        target_schema.invalidate_target_cache()

    profile_file = tmp_path / "custom.json"
    profile_file.write_text(json.dumps(_make_profile_dict("Temp QA v1")), encoding="utf-8")

    p1 = target_schema.load_target_profile(str(profile_file))
    assert p1.display_name == "Temp QA v1"

    time.sleep(0.02)
    profile_file.write_text(json.dumps(_make_profile_dict("Temp QA v2")), encoding="utf-8")

    orig_read = Path.read_text
    reads = 0

    def counted_read(self: Path, *args, **kwargs):
        nonlocal reads
        if self.resolve() == profile_file.resolve():
            reads += 1
        return orig_read(self, *args, **kwargs)

    with patch.object(Path, "read_text", counted_read):
        p2 = target_schema.load_target_profile(str(profile_file))
        p3 = target_schema.load_target_profile(str(profile_file))

    assert reads == 1
    assert p2.display_name == "Temp QA v2"
    assert p3.display_name == "Temp QA v2"


def test_file_profile_error_does_not_serve_stale_cache(tmp_path: Path):
    """G5.1-S3: corrupted source after caching must raise error, never serve stale target."""
    if hasattr(target_schema, "invalidate_target_cache"):
        target_schema.invalidate_target_cache()

    profile_file = tmp_path / "custom.json"
    profile_file.write_text(json.dumps(_make_profile_dict("Valid v1")), encoding="utf-8")

    p1 = target_schema.load_target_profile(str(profile_file))
    assert p1.display_name == "Valid v1"

    time.sleep(0.02)
    profile_file.write_text("{corrupt-json", encoding="utf-8")

    with pytest.raises((ValueError, json.JSONDecodeError)):
        target_schema.load_target_profile(str(profile_file))


def test_concurrent_builtin_targets_locked_single_build(monkeypatch):
    """G5.1-S2: concurrent callers share lock and do not race or return inconsistent data."""
    if hasattr(target_schema, "invalidate_target_cache"):
        target_schema.invalidate_target_cache()

    monkeypatch.setenv("GATEWAY_PORT", "8080")
    results = []
    errors = []
    barrier = threading.Barrier(6)

    def worker():
        try:
            barrier.wait(timeout=5)
            results.append(target_schema.builtin_targets())
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert not errors
    assert len(results) == 6
    first_express = results[0]["lab_express"]
    assert all(r["lab_express"] is first_express for r in results)


def test_ensure_synchronized_corpus_runs_once_when_unchanged(tmp_path: Path):
    """G5.1-AC1: session-level sync runs at most once when sources do not change."""
    if hasattr(target_sync, "invalidate_sync_cache"):
        target_sync.invalidate_sync_cache()

    src_dir = tmp_path / "src_malicious"
    src_dir.mkdir()
    sample = {"case_id": "SQLI-TEST-1", "label": "malicious", "payload": "' OR 1=1--"}
    (src_dir / "sqli_1.json").write_text(json.dumps(sample), encoding="utf-8")
    out_dir = tmp_path / "synced"

    with patch.object(target_sync, "_source_roots", return_value=[src_dir]):
        m1 = target_sync.sync_exploitable_malicious(output_dir=out_dir)
        assert m1["case_count"] == 1

        # Second call with unchanged sources should hit cache and perform 0 writes
        writes = 0
        orig_write = Path.write_text

        def counted_write(self: Path, *args, **kwargs):
            nonlocal writes
            writes += 1
            return orig_write(self, *args, **kwargs)

        with patch.object(Path, "write_text", counted_write):
            m2 = target_sync.sync_exploitable_malicious(output_dir=out_dir)
            m3 = target_sync.sync_exploitable_malicious(output_dir=out_dir)

        assert writes == 0
        assert m2["case_count"] == 1
        assert m3["case_count"] == 1

        # Modify source -> next call must detect change and update manifest
        time.sleep(0.02)
        sample2 = {"case_id": "XSS-TEST-2", "label": "malicious", "payload": "<svg onload=1>"}
        (src_dir / "xss_2.json").write_text(json.dumps(sample2), encoding="utf-8")
        m4 = target_sync.sync_exploitable_malicious(output_dir=out_dir)
        assert m4["case_count"] == 2
