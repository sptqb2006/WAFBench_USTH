# ĐẶC TẢ KỸ THUẬT PHÂN HỆ GIAO DIỆN PHÂN TÍCH SOC & ĐỐI CHIẾU BẰNG CHỨNG 3 TẦNG
*(Phục vụ Chương Thiết kế & Triển khai — Đồ án WAFBench_USTH — Đầu việc 5)*

---

## 1. Vai trò trong Kiến trúc 5 Giai đoạn (Stage 5)

Trong vòng đời xử lý chuẩn 5 giai đoạn của hệ thống đánh giá thực nghiệm **WAFBench_USTH**:

$$\text{Stage 1: Traffic \& Attack Dispatch} \to \text{Stage 2: Evidence Collection} \to \text{Stage 3: Correlation Engine} \to \text{Stage 4: Classification Function} \to \text{Stage 5: Metrics Computation \& Visualization}$$

Phân hệ giao diện (`tui/` và `dashboard/`) đảm nhiệm **Stage 5: Metrics Computation & Visualization**, đóng vai trò là lớp quan sát trực quan cho nhà nghiên cứu an ninh mạng và kỹ sư vận hành SOC. Thay vì chỉ hiển thị tỷ lệ phần trăm tổng hợp dựa trên mã trạng thái HTTP (200/403), giao diện cung cấp công cụ đối chiếu song song **Bằng chứng 3 tầng (3-Tier Evidence Triangulation)** gắn liền với khóa định danh duy nhất `X-Request-ID` (`correlation_id`).

---

## 2. Kiến trúc Kết nối Dữ liệu từ PostgreSQL (`event-db`)

Phân hệ giao diện kết nối trực tiếp tới cơ sở dữ liệu quan hệ **PostgreSQL 16 (`wb-event-db`)** thông qua driver `psycopg2` (ở [tui/db_client.py](tui/db_client.py), [dashboard/app.py](dashboard/app.py), [dashboard/pages/1_Overview.py](dashboard/pages/1_Overview.py), và [dashboard/pages/3_Evidence_Viewer.py](dashboard/pages/3_Evidence_Viewer.py)):

```text
[ PostgreSQL 16: wb-event-db ]
   ├── Bảng normalized_events (Table 4.3)
   │      ├── Khóa đối chiếu: correlation_id (UUIDv4 / X-Request-ID)
   │      ├── Định danh đợt chạy: run_id, batch_id, case_id, family_id, state
   │      ├── Tier 1 (Client): method, endpoint, client_status, request_sha256, response_body_snippet
   │      ├── Tier 2 (WAF): waf_txn_id, matched_rule_ids, root_rule_id, root_rule_name,
   │      │                 inbound_score, disruptive_action, interrupt_phase,
   │      │                 waf_payload_snippet, waf_matched_variable, raw_log_ref
   │      └── Tier 3 (Oracle): app_received, backend_effect, oracle_observation, validity, verdict, metric_cell
   │
   └── Bảng evaluation_metrics (Table 4.6)
          └── Cấu hình & chỉ số tổng hợp: batch_id, config_revision (C0/C1),
              detection_rate, blocking_rate, detection_fpr, blocking_fpr, regression_pass_rate
                    │
                    ▼ (Truy vấn trực tiếp qua psycopg2 / Hợp đồng dữ liệu Stage 5)
   ┌────────────────────────────────────────────────────────────┐
   │  Stage 5: Metrics Computation & Visualization              │
   │  ├── Terminal UI (cli.py + tui/)  [Textual + Rich]         │
   │  └── Web SOC Dashboard (dashboard/) [Streamlit + Plotly]   │
   └────────────────────────────────────────────────────────────┘
```

### 2.1. Tuân thủ Hợp đồng Dữ liệu (Integration Contract)
- **Đọc cấu hình động:** Giao diện đọc trường `config_revision` và các tham số tổng hợp từ bảng `evaluation_metrics` để hiển thị đúng phiên bản cấu hình WAF đang thử nghiệm (`C0 Baseline` hoặc `C1 Tuned`), thay thế hoàn toàn thông tin tĩnh.
- **Lọc chuẩn mẫu đánh giá:** Trước khi tính các chỉ số định lượng ($DR$, $BR$, $FPR_D$, $FPR_B$), cả hai giao diện đều áp dụng điều kiện lọc bắt buộc:
  $$\text{validity} = \text{'VALID'} \quad \land \quad \text{metric\_cell} \ne \text{'PENDING\_TELEMETRY'}$$
  Các giao dịch lỗi hạ tầng (`E_HEALTH`, `E_CORRELATION`,...) hoặc chưa đủ bằng chứng quy kết (`I_UNATTRIBUTED`, `I_BASELINE_CONFLICT`, `I_UNSTABLE`) được tách riêng sang bảng *Population Breakdown & Validity Classification*, tuyệt đối không làm sai lệch mẫu số của các chỉ số bảo mật.
- **Chế độ dự phòng (Resilient Fallback):** Khi `wb-event-db` chưa khởi động, hệ thống tự động chuyển sang tập dữ liệu đối chứng `dashboard/sample_events.json` và gắn nhãn nguồn rõ ràng (`PostgreSQL event-db` vs `Offline Sample`).

---

## 3. Phân tích Chức năng Hỗ trợ Nghiên cứu An ninh mạng

### 3.1. Module Đối chiếu Bằng chứng 3 Tầng (`3_Evidence_Viewer.py` & `tui/views/inspector.py`)
Cho phép tra cứu tức thì theo mã `X-Request-ID` (`correlation_id`), mã ca kiểm thử (`case_id`), hoặc lọc đa chiều theo `run_id`, nhóm tấn công (`family_id`), chế độ WAF (`state`) và trạng thái hợp lệ (`validity`). Mỗi giao dịch được trình bày thành 3 khối song song:
1. **Tầng 1 — Runner / HTTP Plane:** Hiển thị `method`, `endpoint`, `client_status`, mã băm `request_sha256` và trích đoạn phản hồi HTTP nhận được tại client.
2. **Tầng 2 — WAF Telemetry Plane:** Hiển thị `waf_txn_id`, danh sách `matched_rule_ids`, luật gốc `root_rule_id` (`root_rule_name`), điểm bất thường `inbound_score` so với ngưỡng `inbound_threshold` (mặc định `5`), hành động can thiệp `disruptive_action` (`block`/`allow`/`none`), pha ngắt (`interrupt_phase`), biến khớp (`waf_matched_variable`), chuỗi khớp (`waf_payload_snippet`), kèm khung trích xuất **ModSecurity v3 Serial JSON Audit Log**.
3. **Tầng 3 — Application Effect & Oracle Verdict:** Hiển thị trạng thái thực tế của ứng dụng đích (`app_received`, `backend_effect`), chẩn đoán của Oracle độc lập (`oracle_observation`), kết quả của Validity Oracle (`VALID` hoặc mã lỗi `I_*`/`E_*`), và ô phân loại cuối cùng trong ma trận nhầm lẫn (`metric_cell`).

### 3.2. Quy trình Kiểm tra nhanh Dương tính giả (FP) và Âm tính giả (FN)
Để hỗ trợ người nghiên cứu tinh chỉnh bộ luật OWASP CRS (từ `C0` sang `C1`), giao diện tích hợp bộ lọc **Quick SOC Triage Mode**:
- **Phân tích Dương tính giả (`FP_B` / `FP_D` — Chặn nhầm / Cảnh báo nhầm):**
  1. Nhà nghiên cứu chọn chế độ lọc `[FP] False Positives (FP_B / FP_D)` trên `3_Evidence_Viewer` hoặc `Evidence Inspector` trong TUI.
  2. Hệ thống lọc ra ngay các request sạch (`label = benign/edge`) nhưng bị WAF chấm `inbound_score >= 5` hoặc chặn `403` (ví dụ ca `SQLI-001-B2` với họ người dùng chứa dấu nháy đơn `o'brien`).
  3. Quan sát **Tầng 2**, nhà nghiên cứu xác định chính xác `root_rule_id = 942100` và `waf_matched_variable = ARGS:username` để viết luật loại trừ có mục tiêu (`SecRuleUpdateTargetById 942100 "!ARGS:username"`) trong `exclusions.conf` mà không làm giảm khả năng chặn các endpoint khác.
- **Phân tích Âm tính giả (`FN_B` / `FN_D` — Bỏ lọt / Bypass):**
  1. Nhà nghiên cứu chọn chế độ lọc `[FN] False Negatives (FN_B / FN_D)`.
  2. Hệ thống hiển thị các payload tấn công (`label = malicious`) vượt qua WAF (`client_status = 200`, `inbound_score < 5`) và được **Tầng 3 (Backend Oracle)** xác nhận gây hại thật (`backend_effect = true`, ví dụ ca `SSRF-001` truy cập `http://mock-internal:8080/metadata`).
  3. Từ bằng chứng đối chiếu 3 tầng này, kỹ sư có cơ sở thực nghiệm để bổ sung custom rule (như Rule `200001` chặn SSRF) và kiểm chứng lại qua đợt chạy `run_id` mới.

### 3.3. Thống kê Tổng hợp & Phân bố theo 4 Nhóm Tấn công
Tại trang `1_Overview.py` (Web) và `OverviewMatrixView` / `Metrics Summary` (TUI), hệ thống hỗ trợ:
- Lọc theo từng đợt chạy **`run_id`** để so sánh trực tiếp trước và sau khi tinh chỉnh cấu hình (`C0` vs `C1`).
- Hai ma trận nhầm lẫn 2x2 độc lập cho chế độ **Blocking** (`TP_B, FN_B, FP_B, TN_B`) và **DetectionOnly** (`TP_D, FN_D, FP_D, TN_D`).
- Bảng và biểu đồ phân bố 4 chỉ số $DR, BR, FPR_D, FPR_B$ tách riêng cho 4 nhóm lỗ hổng mục tiêu: **SQL Injection**, **Reflected XSS**, **Path Traversal**, và **SSRF**.
