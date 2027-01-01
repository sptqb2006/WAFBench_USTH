# WAFBench Changelogs (`qbao_beta`)

> **Language / Ngôn ngữ:** [English](#english) | [Tiếng Việt](#tieng-viet)  
> **Active Integration Branch:** `qbao_beta` (branched from `main` `a8d2978`)  
> **Last Updated:** `2027-01-02` | **Version:** `v1.1.0`

---

<a id="english"></a>

## English

### Overview

`qbao_beta` is the unified integration branch combining the completed **G3, G4, G5, G6, and G7.2** team branches on top of `main` (`a8d2978`), together with live TUI, multi-target, and WAF gateway stability fixes verified against all **10 Docker containers** (7 core services + Juice Shop + WordPress + MariaDB).

### 1. Merged Team Branches (in order)

| Order | Branch | Key Scope |
| :---: | :--- | :--- |
| 1 | `kdv-g4` (`3e7c1c0`) | G4.1–G4.4 log/run/mode filtering, Matrix run separation, filtered CSV/PDF export & clear confirmation, latency breakdown, status badge fix (`G0-05`, `G0-06` closed) |
| 2 | `kdv-dashboard` (`12350cd`) | Simplified Streamlit dashboard pages and stored audit evidence views |
| 3 | `feature/g5-tui-perf` (`01d47ec`) | G5.1–G5.4 target profile caching, async readiness & mode locking, lazy Matrix/QA loading, paginated Studio logs, PTY benchmark harness (`feature/g5-on-main` deprecated) |
| 4 | `phandanh` (`fe3428b`) | G3.1–G3.3 unified Stage 4 decision engine (`telemetry/stage4.py`), PIL PDF table wrapping (`G0-01`, `G0-02` closed) |
| 5 | `Nguyendat` (`6c1d7e1`) | G6.1–G6.3 Express/Juice Shop/WordPress verification guards and G7.2 C0/C1 comparability rules |

*(Uncommitted local G3.1 work was safely preserved on `backup/g3.1-local` `3bc5b65`.)*

### 2. Post-Merge & Live TUI Fixes (`qbao_beta`)

- **Default WAF Profile = `c1_tuned` (`f0a259d`):** Unified `c1_tuned` as the default profile across `.env.example`, `docker-compose.yml`, `gateway/entrypoint-wafbench.sh`, CLI, and TUI (`Replay HAR` false-positive rate drops from `10.0%` on C0 to `0.0%` on C1). `c0_baseline` remains selectable for C0-vs-C1 comparison.
- **Zero-Drift Gateway State (`aaf364a`):**
  - `runner/manager.py` now reads live `wb-gateway` container config before recreating and persists `WAF_RULE_ENGINE` + `WAF_PROFILE` to `.env`, preventing `Blocking` or `C1` from silently reverting to `DetectionOnly` or `C0`.
  - Switching targets (`lab_express` / `juiceshop` / `wordpress`) preserves live `Blocking`/`DetectionOnly` mode and applies each target's matching C1 profile (`c1_tuned`, `juiceshop_c1`, `wordpress_c1`).
  - Pressing `r` in TUI refreshes both live `Mode` and live `Profile/Revision`.
- **View 3 QA Transparency (`aaf364a`):** Target card and `Benign HAR Replay` table now show the exact live `WAF Mode` and `Profile`, and clearly explain when `FPR_B` is `N/A` due to `DetectionOnly`.
- **Live Multi-Target & TUI Polish (`7fca0f8`, `7f17b65`):**
  - **WordPress reset:** Added `/?rest_route=/wafbench/v1/reset` fallback for fresh WordPress plain-permalink setups (`Reset OK ~0.012s`).
  - **Juice Shop live TUI probes:** Interactive Studio probes validate Juice Shop via `verify_fixture()` while keeping `reset_and_verify()` strictly G6.2-compliant.
  - **Studio UX & PDF:** Auto-highlight first case after `#sidebar-filter` (`Esc` → `Enter`), status bar feedback on `Reset DB`, removed meta-rule `949110` from `Probe` rule display, dynamic footer version (`v1.1.0`), human-readable `Score sources` in PDF, and `0644` file mode on `cli_session_logs.json` when run inside Docker.
- **Data Integrity & Test Portability (`7fca0f8`):**
  - Ported Stage 4 staged-audit conflict refusal (`_validate_staged_rows`) into `runner/sync.py`.
  - Guarded optional `pandas`/`streamlit` tests with `pytest.importorskip` and registered the `dashboard` pytest marker in `pyproject.toml`.

### 3. Verification Status

- **Offline Regression Suite:** `209 passed, 0 failed, 0 xfailed` (full CI with `pandas`/`streamlit`); `200 passed, 2 skipped, 0 failed, 0 xfailed` (CLI-only); `ruff check .` PASS; `232/232` corpus cases PASS.
- **Live Stack & TUI:** `10/10` containers `Up (healthy)` (7 core + Juice Shop `:8002` + WordPress `:8003` + MariaDB); TUI first frame `~0.42s`; live 3-target switching & `Replay HAR (20x)` verified (`FPR_D = FPR_B = 0.0%` in `Blocking + c1_tuned`).

### 4. Remaining Before Merging `qbao_beta` → `main`

- `G6.4`: Website M1/M4 provenance separation, HAR deduplication, privacy scrubbing.
- `G5.4`: Full 30-run real PTY latency benchmarks (P1–P5 across `150x42` and `120x36`).
- `G6.1–G6.3`: Formal live target verification logs (including historical Juice Shop HTTP 500 triage).
- `G7.1–G7.3`: Clean Linux x86_64 reproduction (E2), live paired C0 vs C1 run, release `SHA256SUMS` & recovery drill.

---

<a id="tieng-viet"></a>

## Tiếng Việt

### Tổng quan

`qbao_beta` là nhánh tích hợp hợp nhất các nhánh đã hoàn thiện của nhóm (**G3, G4, G5, G6, G7.2**) trên nền `main` (`a8d2978`), kèm các bản vá TUI, đa mục tiêu và ổn định WAF gateway đã được kiểm chứng trực tiếp trên đủ **10 container Docker** (7 dịch vụ lõi + Juice Shop + WordPress + MariaDB).

### 1. Các nhánh đã gộp (đúng thứ tự)

| Thứ tự | Nhánh | Nội dung chính |
| :---: | :--- | :--- |
| 1 | `kdv-g4` (`3e7c1c0`) | G4.1–G4.4 lọc log theo đích/phiên/mode, tách hàng Matrix theo run, xuất CSV/PDF & xóa log có xác nhận đúng phạm vi lọc, tách độ trễ theo mode, sửa màu badge (`đóng G0-05, G0-06`) |
| 2 | `kdv-dashboard` (`12350cd`) | Rút gọn các trang Streamlit Dashboard và ưu tiên hiển thị bằng chứng audit đã lưu |
| 3 | `feature/g5-tui-perf` (`01d47ec`) | G5.1–G5.4 cache danh sách đích, kiểm tra readiness bất đồng bộ & khóa tác vụ theo mode, tải lười Matrix/QA, phân trang Logs, bộ đo PTY (`bỏ nhánh trùng feature/g5-on-main`) |
| 4 | `phandanh` (`fe3428b`) | G3.1–G3.3 gom logic quyết định Stage 4 (`telemetry/stage4.py`), sửa wrap bảng PIL PDF (`đóng G0-01, G0-02`) |
| 5 | `Nguyendat` (`6c1d7e1`) | G6.1–G6.3 kiểm định đích Express/Juice Shop/WordPress và bộ quy tắc đối chiếu C0/C1 của G7.2 |

*(8 file G3.1 sửa cục bộ trước đó được lưu an toàn tại nhánh `backup/g3.1-local` `3bc5b65`.)*

### 2. Các bản vá hậu tích hợp & vận hành TUI thực tế (`qbao_beta`)

- **Đặt `c1_tuned` (C1) làm profile WAF mặc định (`f0a259d`):** Đồng bộ mặc định `c1_tuned` trên `.env.example`, `docker-compose.yml`, `gateway/entrypoint-wafbench.sh`, CLI và TUI (`Replay HAR` giảm tỷ lệ chặn nhầm từ `10.0%` trên C0 xuống `0.0%` trên C1). Vẫn giữ `c0_baseline` khi cần chạy đối chiếu C0 vs C1.
- **Sửa triệt để lỗi trôi Mode / Profile (`aaf364a`):**
  - `runner/manager.py` đọc trực tiếp cấu hình đang chạy của `wb-gateway` trước khi recreate và tự đồng bộ `WAF_RULE_ENGINE` + `WAF_PROFILE` xuống `.env`, chấm dứt lỗi `Blocking`/`C1` tự tụt về `DetectionOnly`/`C0`.
  - Đổi đích (`lab_express` / `juiceshop` / `wordpress`) giữ nguyên mode đang bật và tự chọn đúng profile C1 của từng đích (`c1_tuned`, `juiceshop_c1`, `wordpress_c1`).
  - Bấm `r` (Refresh) trong TUI cập nhật đồng thời cả `Mode` lẫn `Profile/Revision` thật.
- **Minh bạch trạng thái trên View 3 QA (`aaf364a`):** Thẻ `Target Profile` và bảng `Benign HAR Replay` hiển thị rõ `WAF Mode` + `Profile` thật đang chạy, và giải thích rõ khi `FPR_B = N/A` do gateway đang ở `DetectionOnly`.
- **Hoàn thiện TUI & đa môi trường (`7fca0f8`, `7f17b65`):**
  - **WordPress reset:** Bổ sung fallback `/?rest_route=/wafbench/v1/reset` cho bản cài mới dùng Plain permalinks (`Reset OK ~0.012s`).
  - **Juice Shop probe trên TUI:** Studio kiểm định fixture thật qua `verify_fixture()` để gửi probe tương tác mượt mà, đồng thời giữ `reset_and_verify()` nghiêm ngặt theo chuẩn G6.2.
  - **UX Studio & PDF:** Tự highlight dòng đầu sau khi lọc `#sidebar-filter` (`Esc` → `Enter`), hiện phản hồi `Reset OK` trên thanh trạng thái, loại meta-rule `949110` khỏi `Probe`, đồng bộ phiên bản footer (`v1.1.0`), bỏ in thô dict `Score sources` trên PDF, và đặt quyền `0644` cho `cli_session_logs.json` khi chạy qua Docker CLI.
- **Toàn vẹn dữ liệu & Tương thích test (`7fca0f8`):**
  - Bổ sung guard từ chối import CSV mâu thuẫn `staged audit` (`_validate_staged_rows`) vào `runner/sync.py`.
  - Bọc `pytest.importorskip` cho test dùng `pandas`/`streamlit` và đăng ký marker `dashboard` trong `pyproject.toml`.

### 3. Trạng thái kiểm định hiện tại

- **Bộ test tự động:** `209 passed, 0 failed, 0 xfailed` (CI đầy đủ có `pandas`/`streamlit`); `200 passed, 2 skipped, 0 failed, 0 xfailed` (chỉ CLI); `ruff check .` PASS; `232/232` corpus hợp lệ.
- **Hệ thống sống & TUI:** `10/10` container `Up (healthy)` (7 lõi + Juice Shop `:8002` + WordPress `:8003` + MariaDB); dựng khung đầu TUI `~0.42s`; kiểm chứng thực tế chuyển đích 3 ứng dụng và `Replay HAR (20x)` đạt `FPR_D = FPR_B = 0.0%` ở `Blocking + c1_tuned`.

### 4. Việc còn lại trước khi gộp `qbao_beta` → `main`

- `G6.4`: Tách nguồn Website M1/M4, chống đếm trùng HAR, lọc dữ liệu nhạy cảm.
- `G5.4`: Đo đủ 30 lượt PTY thực tế (P1–P5 trên `150×42` và `120×36`).
- `G6.1–G6.3`: Lưu bộ bằng chứng xác minh sống (gồm phân loại 59 lỗi HTTP 500 lịch sử Juice Shop).
- `G7.1–G7.3`: Tái lập trên Linux x86_64 sạch (E2), chạy cặp C0 vs C1 thực tế, đóng gói `SHA256SUMS` & diễn tập phục hồi.
