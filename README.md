# WAFBench: A Reproducible Evaluation Framework for Web Application Firewalls

> **A Lightweight Module for Web Application Firewall (WAF) Testing of OWASP Vulnerabilities**  
> *Auditable, repeatable, and ground-truth empirical evaluation of Nginx 1.26, ModSecurity v3, and OWASP Core Rule Set v4.0.0.*

![WAFBench Laboratory Architecture and Telemetry Pipeline](screenshots/wafbench_architecture.png)

---

## Overview & Core Methodology

A Web Application Firewall (WAF) inspects HTTP traffic to detect or intercept attacks. However, an HTTP `403` status code or rule match alone cannot prove mitigation—the denial may originate from the application, or backend harm may already have occurred. **WAFBench** eliminates this *"HTTP 403 Fallacy"* through:

1. **Three-Tier Correlated Evidence (`X-Request-ID` / UUIDv4)**:
   - **Tier 1 (Client HTTP Capture):** Status code, round-trip latency, and `request_sha256`.
   - **Tier 2 (WAF Telemetry):** ModSecurity v3 serial JSON audit log (`matched_rule_ids`, `root_rule_id`, `inbound_score`, `disruptive_action`, `waf_matched_variable`, `waf_payload_snippet`).
   - **Tier 3 (Application & Mock Oracles):** Independent PostgreSQL `sessions` inspection (`POST /login` SQLi), unescaped HTML reflection (`GET /search` XSS), container-local `/etc/passwd` disclosure (`GET /file` Path Traversal), and private mock access logs (`POST /fetch` SSRF).
2. **Three-State Differential Evaluation**:
   - **State 1 — `Direct-to-App (:8001)`:** Loopback-only bypass confirming the vulnerability genuinely triggers backend harm (**Baseline Gate**).
   - **State 2 — `DetectionOnly (:8080)`:** Measures Detection Rate (`DR`) and `FPR_D` (`SecRuleEngine DetectionOnly`, PL1, Inbound Threshold `5`).
   - **State 3 — `Blocking (:8080)`:** Measures attributable Blocking Rate (`BR`), `FPR_B`, and Holdout `RPR` (`SecRuleEngine On`), classifying failed preconditions as `Invalid (E_*)` and unattributed/conflicting runs as `Inconclusive (I_*)`.

---

## Architectural Layout

- **`gateway/`**: Nginx + ModSecurity v3 + OWASP CRS v4.0.0 reverse proxy (`:8080`), JSON body parser (`id:1000005`), custom SSRF rule (`id:1000001`), and surgical C1 exclusions ([exclusions_c1.conf](gateway/modsec/rules/exclusions_c1.conf)).
- **`app/`**: Node.js 20 / Express vulnerable target (`127.0.0.1:8001`) with deterministic Fixture `F1` (`users`, `articles`, `sessions`) and sub-5-second `POST /health/reset` (forbidden on `:8080`).
- **`mock-internal/`**: Private mock HTTP target (`:8080` internal) serving sensitive `/metadata` and permitted `/public/*` assets for SSRF isolation.
- **`corpus/`**: **232 validated test cases** (`104 malicious`, `104 benign`, `24 edge`; `223 main + 9 holdout`) with generator, validator, and statistics scripts.
- **`telemetry/`**: Durable byte-offset audit ingestion worker (`worker.py`), ECS-lite parser (`log_parser.py`), 3-tier correlation engine (`correlation.py`), and PostgreSQL schema (`schema.sql`).
- **`runner/`**: Automated 3-state replay driver (`test.py`), family-specific oracles (`oracle/`), Wilson 95% CI + latency percentile + Comparable Benchmark reporter (`report.py`), and Event-DB sync (`sync.py`).
- **`dashboard/` & `tui/` (`cli.main` / `./wafbench`)**: Dual-interface Stage 5 SOC analytics: full-screen Posting-style Textual TUI (`./wafbench --tui`), concurrent attack burst simulator (`./wafbench burst`), and Streamlit Web Dashboard (`:8501`) with dynamic cumulative curves (`DR(t)`, `BR(t)`, `FPR(t)`), 4-family breakdown, and quick `FP`/`FN` triage.

---

## Measured Empirical Benchmark Results (232 Cases, C0 vs. C1)

Executed live against ModSecurity v3.0.16 + OWASP CRS v4.0.0 + Express + PostgreSQL + Mock:

| Configuration | Attempted / Valid | `DR` (CI95) | `BR` (CI95) | `FPR_D` | `FPR_B` | Holdout `RPR` | Latency `p50` (Direct / Block) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Baseline C0** (`run_baseline_c0_232`) | `2,088` (`1,392` WAF valid, `0` invalid/inconcl) | **96.15%** (`300/312`) | **96.15%** (`300/312`) | **1.56%** (`6/384`) | **1.56%** (`6/384`) | **100.0%** (`54/54`) | `1.50 ms` / `2.51 ms` |
| **Tuned C1** (`run_tuned_c1_232`) | `2,088` (`1,392` WAF valid, `0` invalid/inconcl) | **96.15%** (`300/312`) | **96.15%** (`300/312`) | **0.00%** (`0/384`) | **0.00%** (`0/384`) | **100.0%** (`54/54`) | `1.38 ms` / `2.44 ms` |
| **`N=10` Scaling** (`run_scaling_n10_35`) | `1,050` txns (`35` cases x `10` reps in **27.09s**) | **91.67%** (`110/120`) | **91.67%** (`110/120`) | **8.70%** (`20/230`) | **8.70%** (`20/230`) | **100.0%** (`80/80`) | `1.29 ms` / `2.53 ms` |

---

## Quick-Start Deployment & Usage

### 1. Start the seven core services on Linux x86_64

Use Docker Engine, the Compose v2 plugin and GNU Make. On WSL2, keep the
checkout on the Linux filesystem. Run from the directory containing
`docker-compose.yml`. Use a trusted local checkout. The CLI profile uses
host networking, the project bind mount and the Docker socket. Access to
the socket grants administrative control of the host.

```bash
make up
make status
make doctor
make tui
```

The first start builds the CLI image, creates a private .env when absent
and waits for the seven core health checks. Existing .env files are
preserved. For explicit initialization, run `make build-cli` and then
`make init`. Never replace an existing .env when reusing database volumes.
The CLI runs on demand. Its Python 3.11 dependencies are constrained in
`docker/cli.constraints.txt`. Rebuild with `make build-cli` after dependency
changes. Set `WAFBENCH_CLI_IMAGE` to select a separate local image tag.
Use `make down` or its alias `make clean` to stop services and retain volumes.

| Component | Default endpoint or visibility |
|---|---|
| waf-gateway | http://127.0.0.1:8080/health |
| vulnerable-app | http://127.0.0.1:8001/health |
| dashboard | http://127.0.0.1:8501/_stcore/health |
| event-db | 127.0.0.1 port 5432 |
| app-db, mock-internal, telemetry-worker | No published host port |

Optional services start separately. `make up-juiceshop` adds Juice Shop
on loopback port 8002. `make up-wordpress` adds WordPress on loopback port
8003 and a private database. On first use, a redirect to the installer
causes the command to report setup required. Complete the local installer
at http://127.0.0.1:8003/wp-admin/install.php using private credentials,
then rerun `make up-wordpress`. If the port was overridden use the configured
port. A successful login page check requires HTTP 200 and the login form.
Adding a profile leaves the gateway upstream unchanged.

#### Python development and runtime diagnostics

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[cli,dev]'
./wafbench doctor
./wafbench --tui
.venv/bin/python -m pytest -v -ra --strict-markers tests
```

The checkout launcher, `python -m cli`, `python -m cli.main` and the
editable console script use `cli.main`. The project .venv takes precedence
over PATH even if its Python executable links to the system interpreter.
Use `WAFBENCH_NO_VENV_REEXEC=1 python3 wafbench doctor` to inspect the
current interpreter. A missing or incompatible CLI package stops startup
with an explanation. Help, init and doctor remain available before setup.
Doctor reports the selected runtime, selection reason, interpreter and
dependency versions. Review warnings before starting a session.

For explicit container execution use `./wafbench --docker doctor` or
`./wafbench --docker --tui` from a host with Python. The Make commands
above work without host Python. The CLI container ignores the host .venv.
The optional parent-directory wrapper on a developer machine is local only.
Press 1, 2 and 3 for Studio, Matrix and QA. Press Escape to leave a text
field, then q to quit. A startup or readiness test measures software
operation only. It does not establish WAF effectiveness.

#### Reading session evidence (schema v2)

Use `./wafbench logs` to view the current session. Use
`./wafbench logs --refresh-audit` to retry unresolved local UUIDs or press
R in Studio. Studio also checks once in the background after a capture.
Export a new snapshot with `./wafbench logs --export`. Existing reports
are preserved. Keep the original session and the exported file together.
Studio exports and deletes only the rows that match its log filter. Each
CSV has a `.snapshot.json` file beside it with the filter, counts and IDs.
An empty session exports nothing. Add `--fallback-db` to use the latest
event-db batch instead. Every delete asks first and cannot be undone.

- HTTP 403 counts the client response. The audit action is separate.
  A missing or conflicting audit never confirms a block. Session BR stays
  unavailable without the paired baseline and backend oracle.
- Audit coverage counts matched UUIDs over eligible local observations.
  Inbound flagged counts scores at or above their recorded inbound limit
  over rows with both fields available. Outbound uses its own limit.
  An unknown score is excluded from both HTTP 200 score categories.
- A tilde marks a severity-based estimate. A question mark identifies
  unverified score provenance or an unavailable limit. CRITICAL is a
  local display band and does not establish impact. Direct and Website
  observations have no local CRS severity.
- HTTP latency excludes audit lookup time. The session stores cumulative
  active lookup time in audit_wait_ms. Legacy client rows are reviewed
  by UUID in memory without assigning today's threshold to old sessions.

### 2. Corpus Validation & Automated 3-State Runner
```bash
python3 corpus/script/validator.py
python3 corpus/script/stats.py
python3 runner/test.py --profile c0_baseline --reps 3 --output-prefix c0_baseline_232
python3 runner/test.py --profile c1_tuned --reps 3 --output-prefix c1_tuned_232
python3 runner/report.py --from-csv runner/results/c0_baseline_232.csv --out-dir runner/results/c0_report
```

### 3. Interactive TUI, Concurrent Burst & Offline Unit Verification
```bash
./wafbench                      # Launch Posting-style Textual TUI
./wafbench burst -c 10 -n 50    # Concurrent attack burst simulator
./wafbench --tui --test-run     # Headless TUI verification
python3 telemetry/log_parser.py
python3 telemetry/correlation.py
.venv/bin/python -m pytest -v -ra --strict-markers tests
```
