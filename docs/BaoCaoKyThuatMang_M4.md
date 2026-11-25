# Phụ Lục Báo Cáo Kỹ Thuật Hệ Thống & Mạng — Mục M4 (Đo Hiệu Năng Thực Nghiệm)

> **Phụ trách:** Văn Quân (Giai đoạn 5 — Đo lường Hiệu năng Hệ thống & Mạng, Báo cáo Thống kê, Nhật ký Kiểm toán)  
> **Đối chiếu đề bài:** Mục 6 — **M4** (Trang 10 PDF): *"CPU và RAM của agent lúc rảnh và lúc cao điểm; độ trễ phân giải DNS (p50, p95) có và không có agent; độ trễ áp dụng chính sách từ dashboard đến máy trẻ. Mỗi phép đo tối thiểu 30 mẫu, có nêu phương pháp đo."*  
> **Kịch bản tái lập tự động:** `python tests/benchmark_m4_full.py` (kết quả thô lưu tại `docs/m4_benchmark_results.json`) và `python tests/test_stage4_realtime.py` (Test 02).

---

## 1. Môi Trường Thực Nghiệm & Phương Pháp Đo Lường Khoa Học

### 1.1. Cấu hình môi trường đo
- **Hệ điều hành:** Windows 11 (Build `10.0.26200`, kiến trúc x64)
- **Trình thông dịch:** Python `3.13.7` (SQLite chế độ `WAL`, `FastAPI` + `Uvicorn` TLS 1.2+, `psutil`, `dnslib`, `websockets`)
- **Phần cứng:** 16 nhân logic (`cpu_logical_cores = 16`), bộ nhớ vật lý `31.49 GB RAM`
- **Kích thước mẫu:** **$N = 30$ mẫu độc lập** cho mỗi phép đo (tổng cộng $9 \times 30 = 270$ mẫu thu thập tự động).

### 1.2. Phương pháp đo (loại trừ nhiễu chéo)
1. **Đo tài nguyên CPU (%) và RAM RSS (MB) của riêng tiến trình `OGK-Agent`:**
   - Bộ đo `benchmark_m4_full.py` khởi chạy `OGK-Agent` (gồm đầy đủ `LocalCacheDB`, `ScreenTimeCounter`, `AppController`, `PolicyEnforcer`, `LocalDNSProxy`, `LocalIPCServer`) trong **một tiến trình con tách biệt hoàn toàn (`subprocess.Popen`)** và giám sát từ bên ngoài qua `psutil.Process(agent_pid)`. Cách đo này đảm bảo tài nguyên của máy chủ FastAPI và trình phát tải không bị cộng lẫn vào số liệu của Agent.
   - Phần trăm CPU được chuẩn hóa trên tổng số nhân logic của hệ thống (`cpu_percent / logical_cores`, thang `0% – 100%` tương đương cột CPU của **Windows Task Manager**); bộ nhớ đo theo **RSS (Resident Set Size)** tính bằng `MB`.
   - **Pha Rảnh (Idle — 30 mẫu):** Agent chạy chu kỳ đếm giờ `monotonic` định kỳ, lắng nghe cổng DNS và cổng IPC nhưng không có truy vấn dồn dập.
   - **Pha Cao điểm (Peak — 30 mẫu):** Hai luồng tải đồng thời bắn liên tục gói tin UDP DNS + truy vấn IPC `GET_STATUS` kết hợp vòng lặp `PolicyEnforcer.enforce_cycle()` quét danh sách tiến trình Windows và kiểm tra bộ đệm mã băm `SHA-256`.
2. **Đo độ trễ phân giải DNS (`p50`, `p95` tính bằng `ms`):**
   - Sử dụng đồng hồ độ phân giải nano-giây `time.perf_counter_ns()` đo thời gian khép kín từ lúc gửi gói UDP `DNSRecord.question(domain, "A")` đến khi nhận và giải mã xong gói phản hồi.
   - Đặt máy chủ DNS đích chuẩn hóa trên giao diện loopback để **tách bạch chính xác chi phí xử lý nội tại (overhead) của `LocalDNSProxy`** mà không bị nhiễu bởi biến động đường truyền Internet bên ngoài; thực hiện làm nóng socket (`warm-up`) 3 truy vấn trước khi thu thập 30 mẫu chính thức cho 3 trường hợp: *(a) Không có Agent*, *(b) Có Agent kiểm duyệt & chuyển tiếp tên miền giáo dục*, và *(c) Có Agent chặn/cưỡng chế SafeSearch/trả `NXDOMAIN` Canary DoH*.
3. **Đo độ trễ áp dụng chính sách & lệnh khẩn từ Dashboard đến Máy trẻ (`ms`):**
   - Khởi chạy máy chủ HTTPS thật (`uvicorn` + TLS 1.2+) và kết nối `AgentSyncClient` qua `wss://`.
   - **Luồng cập nhật Chính sách đầy đủ (30 mẫu):** Đo từ lúc phụ huynh gửi `PUT /policy/{device_id}` $\rightarrow$ Server tăng `version`, ký `HMAC-SHA256`, ghi `AuditLog` và đẩy tín hiệu `RELOAD_POLICY` qua WebSocket $\rightarrow$ Agent nhận tín hiệu, gọi Heartbeat tải bản chính sách mới qua HTTPS, kiểm định chữ ký `HMAC-SHA256`, lưu SQLite cục bộ và áp dụng vào `PolicyEnforcer`.
   - **Luồng Lệnh khẩn cấp tức thời `LOCK_NOW` / `UNLOCK_NOW` (30 mẫu — Test 02 GĐ4):** Đo thời gian truyền gói lệnh khẩn từ API phụ huynh qua `wss://` xuống đến đầu thu của Agent.

---

## 2. Bảng Tổng Hợp Kết Quả Thực Nghiệm (N = 30 Mẫu / Phép Đo)

| STT | Hạng mục đo lường ($N = 30$ mẫu) | Đơn vị | Min | Trung bình (Mean) | Trung vị (`p50`) | Phân vị 95 (`p95`) | Max | Độ lệch chuẩn | Đánh giá kỹ thuật |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **1** | **CPU tiến trình Agent — Lúc rảnh (Idle)** | `%` | `0.00` | `0.05` | **`0.00`** | **`0.00`** | `1.62` | `0.30` | Gần như bằng 0%, không gây nóng máy hay hao pin laptop học tập của trẻ. |
| **2** | **CPU tiến trình Agent — Lúc cao điểm (Peak)** | `%` | `3.23` | `6.69` | **`6.47`** | **`9.02`** | `12.96` | `1.94` | Ngay cả khi dồn dập DNS + quét tiến trình liên tục, `p95` chỉ chiếm `< 10%` CPU nhờ cache SHA-256 theo `(path, mtime)`. |
| **3** | **RAM RSS tiến trình Agent — Lúc rảnh (Idle)** | `MB` | `31.29` | `31.29` | **`31.29`** | **`31.29`** | `31.29` | `0.00` | Mức chiếm dụng bộ nhớ rất thấp (~31 MB), chạy mượt trên cả máy cấu hình yếu 4 GB RAM. |
| **4** | **RAM RSS tiến trình Agent — Lúc cao điểm (Peak)** | `MB` | `31.39` | `31.76` | **`31.75`** | **`31.94`** | `31.96` | `0.13` | Chỉ tăng nhẹ `+0.65 MB` dưới tải cao và ổn định phẳng, chứng minh **không rò rỉ bộ nhớ (No Memory Leak)**. |
| **5** | **Độ trễ DNS — Không có Agent (Baseline)** | `ms` | `0.088` | `0.108` | **`0.098`** | **`0.178`** | `0.195` | `0.029` | Mốc tham chiếu truy vấn UDP trực tiếp tới máy chủ DNS phân giải. |
| **6** | **Độ trễ DNS — Có Agent (Forward miền hợp lệ)** | `ms` | `0.318` | `0.453` | **`0.385`** | **`0.728`** | `0.918` | `0.145` | Độ trễ tăng thêm do `LocalDNSProxy`: **$\Delta p_{50} = +0.287\text{ ms}$**, **$\Delta p_{95} = +0.550\text{ ms}$** ($< 1\text{ ms}$, vô hình với người dùng). |
| **7** | **Độ trễ DNS — Có Agent (Chặn / SafeSearch / DoH)** | `ms` | `0.207` | `0.308` | **`0.342`** | **`0.417`** | `0.626` | `0.093` | Phản hồi trực tiếp từ bộ nhớ RAM (`0.0.0.0`, IP SafeSearch hoặc `NXDOMAIN`) dưới `0.5 ms`, không tốn RTT ra Internet. |
| **8** | **Áp dụng Chính sách (Dashboard $\rightarrow$ Agent E2E)** | `ms` | `98.17` | `108.29` | **`103.55`** | **`127.16`** | `128.16` | `9.81` | Trọn vòng `HTTPS PUT` + ký `HMAC` + `WSS` + `HTTPS Sync` đạt `p95 = 127.16 ms` (**nhanh gấp ~39 lần** ngưỡng `< 5.000 ms` của `F4`). |
| **9** | **Đẩy Lệnh khẩn WebSocket (`LOCK_NOW` / `ADD_TIME`)** | `ms` | `4.14` | `5.58` | **`4.91`** | **`7.35`** | `19.47` | `2.84` | Kênh `wss://` truyền lệnh khẩn tức thời dưới `20 ms`, vượt xa yêu cầu `< 5 giây` (Mục 4.3 & `F4`). |

---

## 3. Nhận Xét & Giải Thích Các Tối Ưu Hóa Kiến Trúc Đạt Được

1. **Vì sao RAM và CPU của Agent giữ được mức thấp (~31 MB RAM, `0.05%` CPU lúc rảnh)?**
   - Trong `AppController._get_exe_sha256()`, thay vì băm lại toàn bộ tệp `.exe` trên đĩa cứng mỗi chu kỳ 2 giây, nhóm lưu bộ nhớ đệm ánh xạ `(normalized_exe_path, mtime) -> sha256_digest` giới hạn tối đa 1.024 mục và bỏ qua danh sách tiến trình cốt lõi của hệ điều hành (`SAFE_SYSTEM_EXES`). Nhờ đó chi phí I/O đĩa bằng `0` ở các chu kỳ lặp lại.
2. **Vì sao độ trễ tăng thêm của `LocalDNSProxy` chỉ dưới `0.6 ms` (`Δp50 = +0.287 ms`, `Δp95 = +0.550 ms`)?**
   - `LocalDNSProxy` xử lý gói tin ở tầng UDP không trạng thái với thư viện nhẹ `dnslib`, kiểm tra danh sách miễn chặn `NT6` và danh sách chặn đã chuẩn hóa sẵn chữ thường trong RAM trước khi chuyển tiếp gói tin nguyên bản lên Upstream DNS. Đối với các tên miền bị chặn hoặc cưỡng chế SafeSearch, phản hồi được đóng gói ngay tại máy cục bộ (`p95 = 0.417 ms`), thậm chí còn nhanh hơn truy vấn DNS qua Internet thông thường (`15 – 40 ms`).
3. **Sự kết hợp tối ưu giữa WebSocket Push (`< 0.13s`) và Heartbeat Polling (`60s`):**
   - Nếu chỉ dùng Heartbeat 60 giây, phụ huynh đổi chính sách có thể phải chờ trung bình 30 giây. Nhờ kết hợp đẩy tín hiệu `RELOAD_POLICY` qua kênh `wss://` ngay trong hàm `PUT /policy/{device_id}`, thời gian cập nhật chính sách có xác thực chữ ký `HMAC-SHA256` rút xuống chỉ còn **`p50 = 103.55 ms` (`p95 = 127.16 ms`)**, vừa đảm bảo phản hồi tức thời vừa giữ nguyên cơ chế chịu lỗi Heartbeat 60 giây khi WebSocket chập chờn.
