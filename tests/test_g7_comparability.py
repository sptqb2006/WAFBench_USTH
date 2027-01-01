"""G7.2 Fair C0/C1 Comparability & GoTestWAF Non-Ranking Guard Unit Tests (offline)."""

from pathlib import Path
import sys

_RUNNER_DIR = str(Path(__file__).resolve().parents[1] / "runner")
if _RUNNER_DIR not in sys.path:
    sys.path.insert(0, _RUNNER_DIR)

from runner.ablation import evaluate_c0_c1_comparability, evaluate_gotestwaf_ranking_guard


def _base_manifest(policy="c0_baseline", **overrides):
    m = {
        "pair_id": "pair-g72-express-01",
        "target_id": "lab_express",
        "commit": "a8d2978",
        "data_version": "F1",
        "corpus_sha256": "abc123corpus",
        "repetitions": 1,
        "load_profile": "sequential_1",
        "crs_version": "4.0.0",
        "policy_profile": policy,
    }
    m.update(overrides)
    return m


def _sample_rows(fp_b_count=1):
    rows = [
        {"case_id": "SQLI-01", "state": "Direct-to-App", "label": "malicious", "validity": "VALID", "backend_effect": True, "repetition": 1, "request_sha256": "h1", "metric_cell": "BASELINE"},
        {"case_id": "BEN-01", "state": "Direct-to-App", "label": "benign", "validity": "VALID", "backend_effect": False, "repetition": 1, "request_sha256": "h2", "metric_cell": "BASELINE"},
        {"case_id": "SQLI-01", "state": "Blocking", "label": "malicious", "validity": "VALID", "backend_effect": False, "repetition": 1, "request_sha256": "h1", "metric_cell": "TP_B"},
        {"case_id": "BEN-01", "state": "Blocking", "label": "benign", "validity": "VALID", "backend_effect": False, "repetition": 1, "request_sha256": "h2", "metric_cell": "FP_B" if fp_b_count else "TN_B"},
    ]
    return rows


def test_policy_only_difference_is_comparable():
    res = evaluate_c0_c1_comparability(
        _base_manifest("c0_baseline"), _sample_rows(fp_b_count=1),
        _base_manifest("c1_tuned"), _sample_rows(fp_b_count=0),
    )
    assert res["comparable"] is True
    assert res["verdict"] == "COMPARABLE"
    assert res["pair_counts"]["valid_matched_pairs"] == 2
    assert res["deltas"]["fpr_b_delta_pct"] == -100.0
    assert res["deltas"]["br_delta_pct"] == 0.0


def test_changed_commit_blocks_comparison():
    res = evaluate_c0_c1_comparability(
        _base_manifest("c0_baseline", commit="a8d2978"), _sample_rows(1),
        _base_manifest("c1_tuned", commit="deadbeef"), _sample_rows(0),
    )
    assert res["comparable"] is False
    assert "software_commit_mismatch" in res["reasons"]
    assert res["deltas"]["br_delta_pct"] is None


def test_changed_app_or_data_or_load_blocks_comparison():
    for field, val, expected_reason in (
        ("target_id", "juiceshop", "target_app_mismatch"),
        ("data_version", "F2", "data_version_mismatch"),
        ("repetitions", 3, "load_repetitions_mismatch"),
        ("load_profile", "burst_10", "load_profile_mismatch"),
        ("crs_version", "4.1.0", "ruleset_base_version_mismatch"),
    ):
        res = evaluate_c0_c1_comparability(
            _base_manifest("c0_baseline"), _sample_rows(1),
            _base_manifest("c1_tuned", **{field: val}), _sample_rows(0),
        )
        assert res["comparable"] is False
        assert expected_reason in res["reasons"]
        assert res["verdict"] == "N/A"


def test_missing_direct_blocks_comparison():
    no_direct = [r for r in _sample_rows(0) if r["state"] != "Direct-to-App"]
    res = evaluate_c0_c1_comparability(
        _base_manifest("c0_baseline"), _sample_rows(1),
        _base_manifest("c1_tuned"), no_direct,
    )
    assert res["comparable"] is False
    assert "missing_valid_direct_c1" in res["reasons"]
    assert res["deltas"]["fpr_b_delta_pct"] is None


def test_all_runs_scope_and_missing_pair_id_blocked():
    res = evaluate_c0_c1_comparability(
        _base_manifest("c0_baseline", pair_id="", scope="ALL_RUNS"), _sample_rows(1),
        _base_manifest("c1_tuned", pair_id=""), _sample_rows(0),
    )
    assert res["comparable"] is False
    assert "all_runs_scope_forbidden" in res["reasons"]
    assert "missing_or_mismatched_pair_id" in res["reasons"]


def test_missing_real_c1_run_returns_na():
    res = evaluate_c0_c1_comparability(_base_manifest("c0_baseline"), _sample_rows(1), None, [])
    assert res["comparable"] is False
    assert res["verdict"] == "N/A"
    assert "missing_real_c0_or_c1_run" in res["reasons"]


def test_separates_holdout_flaky_duplicate_and_unpaired():
    c0 = _sample_rows(1) + [
        {"case_id": "HOLD-XSS-01", "state": "Blocking", "label": "malicious", "validity": "VALID", "repetition": 1, "request_sha256": "hh", "metric_cell": "TP_B"},
        {"case_id": "FLAKY-01", "state": "Blocking", "label": "malicious", "validity": "I_UNSTABLE", "flaky": True, "repetition": 1, "request_sha256": "hf", "metric_cell": None},
        {"case_id": "SQLI-01", "state": "Blocking", "label": "malicious", "validity": "VALID", "repetition": 1, "request_sha256": "h1", "metric_cell": "TP_B"},  # duplicate fingerprint
        {"case_id": "ONLY-C0", "state": "Blocking", "label": "malicious", "validity": "VALID", "repetition": 1, "request_sha256": "h9", "metric_cell": "TP_B"},
    ]
    c1 = _sample_rows(0)
    res = evaluate_c0_c1_comparability(_base_manifest("c0_baseline"), c0, _base_manifest("c1_tuned"), c1)
    assert res["comparable"] is True
    pc = res["pair_counts"]
    assert pc["valid_matched_pairs"] == 2
    assert pc["holdout_separated"] == 1
    assert pc["flaky_excluded"] == 1
    assert pc["duplicate_fingerprint_excluded"] == 1
    assert pc["unpaired_c0"] == 1
    assert pc["unpaired_c1"] == 0


def test_gotestwaf_cannot_be_ranked_with_wafbench():
    guard = evaluate_gotestwaf_ranking_guard(
        {"corpus_sha256": "wafbench-232", "success_definition": "3tier_verified_br", "encoding_profile": "http_exact"},
        {"corpus_sha256": "gotestwaf-default", "success_definition": "http_403_obr", "encoding_profile": "multi_placeholder"},
    )
    assert guard["ranking_allowed"] is False
    assert guard["verdict"] == "SEPARATE_REFERENCE_ONLY"
    assert "different_corpus" in guard["reasons"]
    assert "different_success_definition_obr_vs_3tier_br" in guard["reasons"]
