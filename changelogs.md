# WAFBench Changelogs (`v1.2.0`)

> **Language / Ngôn ngữ:** [English](#english) | [Tiếng Việt](#tieng-viet)  
> **Release Branch:** `main` (promoted from `qbao_beta`; `qbao_beta` and `backup/g3.1-local` kept as backups)  
> **Last Updated:** `2027-01-02` | **Version:** `v1.2.0`

---

<a id="english"></a>

## English

### Overview

`v1.2.0` merges the completed **G3, G4, G5, G6, and G7** deliverables onto `main` (starting from `a8d2978`), along with live TUI, multi-target, WAF gateway state-persistence, and evidence-integrity upgrades verified across all **10 Docker containers** (7 core services + Juice Shop + WordPress + MariaDB).

### 1. Merged Team Branches (in order)

| Order | Branch | Key Scope |
| :---: | :--- | :--- |
| 1 | `kdv-g4` (`3e7c1c0`) | G4.1–G4.4 target/session/mode log filtering, Matrix run separation, filtered CSV/PDF export & clear confirmation, per-mode latency breakdown, status badge fix (`G0-05`, `G0-06` closed) |
| 2 | `kdv-dashboard` (`12350cd`) | Simplified Streamlit dashboard pages prioritizing stored audit evidence |
| 3 | `feature/g5-tui-perf` (`01d47ec`) | G5.1–G5.4 cached target profiles, async readiness & mode locking, lazy Matrix/QA loading, paginated Studio logs, real PTY benchmark harness (`feature/g5-on-main` deprecated) |
| 4 | `phandanh` (`fe3428b`) | G3.1–G3.3 unified Stage 4 decision engine (`telemetry/stage4.py`), PIL PDF table wrapping (`G0-01`, `G0-02` closed) |
| 5 | `Nguyendat` (`6c1d7e1`) | G6.1–G6.3 Express/Juice Shop/WordPress verification guards and G7.2 C0/C1 comparability rules |

*(Uncommitted local G3.1 edits remain safely preserved on `backup/g3.1-local` `3bc5b65`.)*

### 2. Core Upgrades & Live TUI Fixes (`v1.2.0`)

- **Default WAF Profile = `c1_tuned` (`f0a259d`):** Unified `c1_tuned` as default across `.env.example`, `docker-compose.yml`, `gateway/entrypoint-wafbench.sh`, CLI, and TUI (`Replay HAR` false-positive rate drops from `10.0%` on C0 to `0.0%` on C1). `c0_baseline` remains available for C0-vs-C1 comparison.
- **Zero-Drift Gateway State (`aaf364a`):**
  - `runner/manager.py` reads the live `wb-gateway` container config before recreate and persists `WAF_RULE_ENGINE` + `WAF_PROFILE` to `.env`, stopping `Blocking` or `C1` from silently reverting to `DetectionOnly` or `C0`.
  - Target switching (`lab_express` / `juiceshop` / `wordpress`) preserves live `Blocking`/`DetectionOnly` mode and applies each target's matching C1 profile (`c1_tuned`, `juiceshop_c1`, `wordpress_c1`).
  - Pressing `r` in TUI refreshes both live `Mode` and live `Profile/Revision`.
- **View 3 QA Transparency (`aaf364a`):** Target profile card and `Benign HAR Replay` table display live `WAF Mode` + `Profile` and explicitly explain when `FPR_B` is `N/A` in `DetectionOnly`.
- **G6.4 Website Evidence Integrity (`44bfe6a`):**
  - Added deterministic `source_event_id` deduplication and `reconcile_source_and_replay()` so a 20-request HAR + 20-request replay resolves to `20` unique source events (never double-counted as `40`).
  - Enforced SHA-256 provenance checks (`validate_evidence_provenance`), explicit `is_sample=True` / `verified_br=None` separation for M1 client-only probes, and sensitive content scrubbing (`Authorization`, `Cookie`, `JWT`, password/secret fields).
- **Live Multi-Target & TUI Polish (`7fca0f8`, `7f17b65`):**
  - **WordPress reset:** Added `/?rest_route=/wafbench/v1/reset` fallback for fresh plain-permalink installs (`Reset OK ~0.012s`).
  - **Juice Shop live TUI probes:** Interactive Studio probes validate Juice Shop via `verify_fixture()` while keeping `reset_and_verify()` G6.2-strict.
  - **Studio UX & PDF:** Auto-highlight first case after `#sidebar-filter` (`Esc` → `Enter`), status bar feedback on `Reset DB`, removed meta-rule `949110` from `Probe` rule display, dynamic footer version (`v1.2.0`), human-readable `Score sources` in PDF, and `0644` permissions on `cli_session_logs.json` inside Docker.
- **Data Integrity & Test Portability (`7fca0f8`):**
  - Ported Stage 4 staged-audit conflict refusal (`_validate_staged_rows`) into `runner/sync.py`.
  - Guarded optional `pandas`/`streamlit` tests with `pytest.importorskip` and registered the `dashboard` pytest marker in `pyproject.toml`.

### 3. Measured Verification Summary (`v1.2.0`)

- **Offline CI Suite:** `209 passed, 0 failed, 0 xfailed` (full CI with `pandas` + `streamlit`); `200 passed, 2 skipped, 0 failed, 0 xfailed` (CLI-only); `ruff check .` PASS; `232/232` corpus cases PASS; `8/8` Node syntax checks PASS.
- **G5.4 Real PTY Performance:**
  - `P2 (150×42, 30 warm runs, 0 failed)`: `T1 p50=0.603s / p95=0.612s` (budget `<=1.20/1.80s`), `T4 p50=0.218s / p95=0.229s` (budget `<=0.50s`).
  - `P5 (120×36, 10 warm runs, 0 failed)`: `T1 p95=0.590s`, `T4 p95=0.215s`.
  - `P4 (5,000 rows, 10 warm runs, 0 failed)`: `T1 p95=0.627s`, `T4 p95=0.235s`, export parity `5,000/5,000` (`0` missing, `0` duplicates).
- **G6.1–G6.3 Live Targets:** All `10/10` containers `Up (healthy)`; Express `F1` reset & correlated probe PASS; Juice Shop live benign `200` + SQLi `403 block` PASS (historical 59 HTTP 500s documented as `UNKNOWN_MISSING_APP_UUID`); WordPress `/wp-login.php` `200` + reset `OK` PASS.
- **G7.2 Live Paired 232-Case Benchmark (3 reps × 3 states = `2,088` rows each, synced to `wb-event-db`):**
  - Comparability: `COMPARABLE` (`1,338` valid matched pairs, `108` holdout separated, `0` unpaired/invalid/inconclusive/flaky).
  - **C0 Baseline:** `DR = 96.0%` (`96/100`), `BR = 96.0%` (`96/100`), `FPR_D = 2.44%` (`3/123`), `FPR_B = 2.44%` (`3/123`), `RPR = 100.0%` (`54/54`), `p50 = 3.24ms`.
  - **C1 Tuned:** `DR = 96.0%` (`96/100`), `BR = 96.0%` (`96/100`), `FPR_D = 0.00%` (`0/123`, `-2.44%`), `FPR_B = 0.00%` (`0/123`, `-2.44%`), `RPR = 100.0%` (`54/54`), `p50 = 3.20ms`.
  - Independent pure-stdlib recomputation matched `runner/report.py` **100.0%** across all cells and rates.
- **G7.3 Release Hygiene & Recovery Drill:** Version synced to `v1.2.0`; `down` → `up` recovery of all 10 containers completed in `27s` with 100% DB (`4,176` rows), session log SHA-256, and `Blocking + c1_tuned` state parity; zero tracked `.env`/secrets/JWTs.
- **Known External Scope (`G7.1` E2):** Clean reproduction on a second physical Linux x86_64 host with an independent human reviewer remains `BLOCKED_EXTERNAL_HOST` (outside single-workstation scope; not fabricated).

---

<a id="tieng-viet"></a>

## Tiếng Việt

### Tổng quan

Phiên bản `v1.2.0` hợp nhất đầy đủ các hạng mục **G3, G4, G5, G6 và G7** lên nhánh `main` (từ nền `a8d2978`), cùng các nâng cấp thực tế về TUI, đa mục tiêu, chống trôi trạng thái WAF gateway và toàn vẹn bằng chứng đã kiểm định trực tiếp trên đủ **10 container Docker** (7 dịch vụ lõi + Juice Shop + WordPress + MariaDB). Nhánh `qbao_beta` và `backup/g3.1-local` được giữ nguyên làm bản dự phòng.

### 1. Các nhánh đã gộp (đúng thứ tự)

| Thứ tự | Nhánh | Nội dung chính |
| :---: | :--- | :--- |
| 1 | `kdv-g4` (`3e7c1c0`) | G4.1–G4.4 lọc log theo đích/phiên/mode, tách hàng Matrix theo run, xuất CSV/PDF & xóa log có xác nhận đúng phạm vi lọc, tách độ trễ theo mode, sửa màu badge (`đóng G0-05, G0-06`) |
| 2 | `kdv-dashboard` (`12350cd`) | Rút gọn các trang Streamlit Dashboard và ưu tiên hiển thị bằng chứng audit đã lưu |
| 3 | `feature/g5-tui-perf` (`01d47ec`) | G5.1–G5.4 cache danh sách đích, kiểm tra readiness bất đồng bộ & khóa tác vụ theo mode, tải lười Matrix/QA, phân trang Logs, bộ đo PTY thực tế (`bỏ nhánh trùng feature/g5-on-main`) |
| 4 | `phandanh` (`fe3428b`) | G3.1–G3.3 gom logic quyết định Stage 4 (`telemetry/stage4.py`), sửa wrap bảng PIL PDF (`đóng G0-01, G0-02`) |
| 5 | `Nguyendat` (`6c1d7e1`) | G6.1–G6.3 kiểm định đích Express/Juice Shop/WordPress và bộ quy tắc đối chiếu C0/C1 của G7.2 |

*(8 file G3.1 sửa cục bộ trước đó vẫn được bảo toàn nguyên vẹn trên nhánh `backup/g3.1-local` `3bc5b65`.)*

### 2. Nâng cấp cốt lõi & Bản vá TUI thực tế (`v1.2.0`)

- **Đặt `c1_tuned` (C1) làm profile WAF mặc định (`f0a259d`):** Đồng bộ mặc định `c1_tuned` trên `.env.example`, `docker-compose.yml`, `gateway/entrypoint-wafbench.sh`, CLI và TUI (`Replay HAR` giảm tỷ lệ chặn nhầm từ `10.0%` trên C0 xuống `0.0%` trên C1). Vẫn giữ `c0_baseline` khi cần đối chiếu C0 vs C1.
- **Chấm dứt lỗi trôi Mode / Profile (`aaf364a`):**
  - `runner/manager.py` đọc trực tiếp cấu hình đang chạy của `wb-gateway` trước khi recreate và lưu `WAF_RULE_ENGINE` + `WAF_PROFILE` xuống `.env`, ngăn `Blocking`/`C1` tự tụt về `DetectionOnly`/`C0`.
  - Đổi đích (`lab_express` / `juiceshop` / `wordpress`) giữ nguyên mode đang bật và tự chọn đúng profile C1 của từng đích (`c1_tuned`, `juiceshop_c1`, `wordpress_c1`).
  - Bấm `r` (Refresh) trong TUI cập nhật đồng thời cả `Mode` lẫn `Profile/Revision` thật.
- **Minh bạch trạng thái trên View 3 QA (`aaf364a`):** Thẻ `Target Profile` và bảng `Benign HAR Replay` hiển thị rõ `WAF Mode` + `Profile` thật đang chạy, và giải thích rõ khi `FPR_B = N/A` do gateway đang ở `DetectionOnly`.
- **Toàn vẹn bằng chứng Website G6.4 (`44bfe6a`):**
  - Bổ sung định danh `source_event_id` tất định và `reconcile_source_and_replay()` để 20 request HAR + 20 request replay gom đúng thành `20` sự kiện nguồn duy nhất (không bao giờ đếm đôi thành `40`).
  - Bắt buộc kiểm tra SHA-256 nguồn (`validate_evidence_provenance`), tách rõ `is_sample=True` / `verified_br=None` cho probe M1 chỉ có phía client, và tự lọc dữ liệu nhạy cảm (`Authorization`, `Cookie`, `JWT`, mật khẩu/secret).
- **Hoàn thiện TUI & đa môi trường (`7fca0f8`, `7f17b65`):**
  - **WordPress reset:** Bổ sung fallback `/?rest_route=/wafbench/v1/reset` cho bản cài mới dùng Plain permalinks (`Reset OK ~0.012s`).
  - **Juice Shop probe trên TUI:** Studio kiểm định fixture thật qua `verify_fixture()` để gửi probe mượt mà, đồng thời giữ `reset_and_verify()` nghiêm ngặt theo chuẩn G6.2.
  - **UX Studio & PDF:** Tự highlight dòng đầu sau khi lọc `#sidebar-filter` (`Esc` → `Enter`), hiện phản hồi `Reset OK` trên thanh trạng thái, loại meta-rule `949110` khỏi `Probe`, đồng bộ phiên bản footer (`v1.2.0`), bỏ in thô dict `Score sources` trên PDF, và đặt quyền `0644` cho `cli_session_logs.json` khi chạy qua Docker CLI.
- **Toàn vẹn dữ liệu & Tương thích test (`7fca0f8`):**
  - Bổ sung guard từ chối import CSV mâu thuẫn `staged audit` (`_validate_staged_rows`) vào `runner/sync.py`.
  - Bọc `pytest.importorskip` cho test dùng `pandas`/`streamlit` và đăng ký marker `dashboard` trong `pyproject.toml`.

### 3. Tổng hợp kết quả kiểm định thực tế (`v1.2.0`)

- **Bộ test tự động:** `209 passed, 0 failed, 0 xfailed` (CI đầy đủ có `pandas` + `streamlit`); `200 passed, 2 skipped, 0 failed, 0 xfailed` (chỉ CLI); `ruff check .` PASS; `232/232` corpus hợp lệ; `8/8` file Node JS hợp lệ.
- **Hiệu năng TUI trên PTY thật (G5.4):**
  - `P2 (150×42, 30 lượt đo, 0 lỗi)`: `T1 p50=0.603s / p95=0.612s` (ngưỡng `<=1.20/1.80s`), `T4 p50=0.218s / p95=0.229s` (ngưỡng `<=0.50s`).
  - `P5 (120×36, 10 lượt đo, 0 lỗi)`: `T1 p95=0.590s`, `T4 p95=0.215s`.
  - `P4 (5.000 dòng log, 10 lượt đo, 0 lỗi)`: `T1 p95=0.627s`, `T4 p95=0.235s`, xuất CSV khớp tuyệt đối `5.000/5.000` (`0` thiếu, `0` trùng).
- **Xác minh sống 3 mục tiêu (G6.1–G6.3):** Đủ `10/10` container `Up (healthy)`; Express reset `F1` & probe khớp audit; Juice Shop benign `200` + SQLi `403 block` (59 lỗi HTTP 500 lịch sử được phân loại trung thực `UNKNOWN_MISSING_APP_UUID`); WordPress `/wp-login.php` `200` + reset `OK`.
- **Benchmark sống cặp C0 vs C1 trên đủ 232 case (G7.2, 3 lần lặp × 3 trạng thái = `2.088` dòng/bộ, đã đồng bộ vào `wb-event-db`):**
  - Khả năng đối chiếu: `COMPARABLE` (`1.338` cặp hợp lệ khớp 1-1, `108` dòng holdout tách riêng, `0` lỗi/thiếu cặp/flaky).
  - **C0 Baseline:** `DR = 96.0%` (`96/100`), `BR = 96.0%` (`96/100`), `FPR_D = 2.44%` (`3/123`), `FPR_B = 2.44%` (`3/123`), `RPR = 100.0%` (`54/54`), `p50 = 3.24ms`.
  - **C1 Tuned:** `DR = 96.0%` (`96/100`), `BR = 96.0%` (`96/100`), `FPR_D = 0.00%` (`0/123`, `-2.44%`), `FPR_B = 0.00%` (`0/123`, `-2.44%`), `RPR = 100.0%` (`54/54`), `p50 = 3.20ms`.
  - Tự tính độc lập bằng Python stdlib khớp **100.0%** với `runner/report.py` ở mọi ô chỉ số.
- **Đóng gói & Diễn tập phục hồi (G7.3):** Đồng bộ phiên bản `v1.2.0`; hạ và dựng lại toàn bộ 10 container xong trong `27s`, bảo toàn nguyên vẹn `4.176` dòng DB, SHA-256 file log phiên và trạng thái `Blocking + c1_tuned`; không rò rỉ `.env`/secret/JWT trong repo.
- **Giới hạn ngoài phạm vi máy cục bộ (`G7.1` E2):** Bước tái lập trên máy Linux x86_64 vật lý thứ hai bởi người kiểm duyệt độc lập giữ nguyên trạng thái `BLOCKED_EXTERNAL_HOST` (không giả lập).
