# G0 offline regression suite

Run from the repository root with the CLI and dev extras installed.
Use a clean clone and no local service credentials.

~~~sh
python -m pytest --collect-only -q tests
python -m pytest -v -ra --strict-markers tests
~~~

The explicit test directory is intentional. A missing path, no collected
tests, an unexpected failure or a strict XPASS must fail the job. Do not
replace the command with a conditional skip. Tests use synthetic fixtures,
temporary exports and in-memory decisions. They never need a live target.
The application environment loader is pointed at the fixture directory
before test collection.

## Known defects at the original baseline 6902538

These are local tracking IDs and proposed remediation PRs. No remote issue
numbers have been assigned. Deadlines below are proposed removal dates.
Remove the marker in the named fix PR or by its deadline, whichever is
earlier. Keep the assertion. Do not extend the date silently.

| ID | Regression | Fix PR | Remove by |
|---|---|---|---|
| G0-01 | Missing audit UUID can qualify as a match | G3.1 | 2027-01-15 |
| G0-02 | Telemetry retains a result without a Direct baseline | G3.2 | 2027-01-15 |
| G0-03 | Missing audit score counted as unflagged | G2.2 | 2027-01-08 |
| G0-04 | Current threshold overrides the captured threshold | G2.3 | 2027-01-08 |
| G0-05 | Studio combines modes by default | G4.1 | 2027-01-22 |
| G0-06 | Matrix merges separate runs of one case | G4.2 | 2027-01-22 |
| G0-07 | CLI marks HTTP 403 as blocked without audit | G2.1 | 2027-01-08 |

Every known defect uses strict xfail limited to AssertionError. To inspect
the failures directly, run the following diagnostic separately from CI.
At the G0 baseline the seven listed assertions failed. G2 removed the
markers for G0-03, G0-04 and G0-07 while retaining all original assertions.
G4.1 and G4.2 removed the markers for G0-05 and G0-06, and G3 removed
G0-01 and G0-02 on `qbao_beta`. All seven G0 regression assertions now
pass (`0 xfailed`).
The G2 contract tests in test_observation.py use synthetic input to test
edge cases and are separate from observed session and registry evidence.

~~~sh
python -m pytest --runxfail -q tests
~~~

Synthetic session data lives in qa/fixtures. Keep original measurements
and any local replay or demo data outside the test fixture directory.

## P0 integration policy (`qbao_beta`, 2027-01-01)

- Integration target for closing `G0-01`, `G0-02`, `G0-05` and `G0-06` is
  `qbao_beta` (merge order: `kdv-g4` -> `kdv-dashboard` ->
  `feature/g5-tui-perf` -> `phandanh` + CSV-vs-staged-audit guard from
  `backup/g3.1-local` -> `Nguyendat`). `feature/g5-on-main` is archived.
- Tests that require optional dashboard extras (`pandas`, `streamlit`)
  must guard those imports with `pytest.importorskip(...)` and use the
  registered `dashboard` marker so `.[cli,dev]` and `wafbench-cli` stay
  runnable while CI (`pip install -e ".[all,dev]"`) runs 100% of tests.
