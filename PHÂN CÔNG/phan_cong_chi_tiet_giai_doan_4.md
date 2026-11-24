# Bản Phân Công Chi Tiết Giai Đoạn 4: Kênh Lệnh Khẩn WebSocket (< 5 Giây), Tương Tác Hai Chiều & Giao Diện Minh Bạch (Tray UI + Web Dashboard)

Tài liệu này quy định chi tiết danh sách file, nội dung code hiện có, phần việc cần hoàn thiện (`TODO`), các lưu ý kỹ thuật cốt lõi (đối chiếu trực tiếp với `DoAn_UD_QL_SD_PC_TreEm.pdf`) và kịch bản tổng kết nghiệm thu cho **nhóm 3 thành viên (Văn Quân, Minh Nhật, Quang Minh)** trong **Giai đoạn 4** của dự án **OpenGuard Kids (OGK)**.

**Mục tiêu chung sau khi hoàn thành Giai đoạn 4:**
1. Phụ huynh bấm nút **"Khóa máy ngay"** hoặc **"Cộng thêm +15 phút"** trên điện thoại/trình duyệt -> lệnh bay qua WebSocket (`wss://`) xuống máy trẻ và có hiệu lực trong **dưới 5 giây** (yêu cầu mục 4.3 & F4 trong PDF).
2. Trẻ nhìn thấy biểu tượng OpenGuard Kids ở góc màn hình (NT1), nhận cảnh báo trước **10, 5, 1 phút + 60 giây ân hạn** (F1), xem được cửa sổ giải thích lý do khi bị chặn kèm tên người đặt luật (NT4), xem màn hình **"Hôm nay em đã dùng gì / Ứng dụng này ghi nhận gì về em"** (NT1, NT5, F3).
3. Trẻ bấm nút **"Xin thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"** (NT3) -> hiển thị ngay trên trang duyệt yêu cầu của phụ huynh -> phụ huynh bấm **Duyệt / Từ chối kèm lời nhắn** -> máy trẻ nhận phản hồi tức thời qua WebSocket.

## Bảng Tổng Hợp Phân Công Giai Đoạn 4 (Không Đụng File Của Nhau)

| Thành viên | Vai trò trong Giai đoạn 4 | Danh sách file phụ trách | Phân loại (Tự code / AI gen) |
| :--- | :--- | :--- | :--- |
| **Văn Quân** | Máy chủ WebSocket, API Lệnh khẩn / Duyệt yêu cầu, Trang Điều khiển & Đo độ trễ | `ogk-server/services/ws_manager.py`, `ogk-server/api/commands.py`, `ogk-server/web/routes.py`, `dashboard.html`, `requests.html`, `tests/test_stage4_realtime.py` (mới) | **Tự code 100%:** `ws_manager.py`, `commands.py`, `routes.py`. **AI gen 85–90%:** `dashboard.html`, `requests.html`, khung `test_stage4_realtime.py`. |
| **Minh Nhật** | WebSocket Client trên Agent, Thực thi lệnh khẩn & Trang Cấu hình Chính sách | `ogk-agent/service/sync_client.py`, `ogk-agent/service/policy_enforcer.py`, `ogk-agent/service/win_service.py`, `base.html`, `policy_editor.html`, `mobile.css` | **Tự code 100%:** `sync_client.py`, `policy_enforcer.py`, `win_service.py`. **AI gen 90%:** `base.html`, `policy_editor.html`, `mobile.css`. |
| **Quang Minh** | Toàn bộ Desktop Tray UI Minh bạch & Tương tác cho Trẻ (`ogk-agent/tray_ui/`) | `ogk-agent/tray_ui/main_tray.py`, `notifications.py`, `views/block_popup.py`, `views/request_dialog.py`, `views/transparency_window.py` | **Tự code:** Luồng polling IPC 5 giây, cảnh báo mốc 10-5-1 phút + 60s ân hạn, xử lý gọi cửa sổ trên luồng UI. **AI gen 85%:** Giao diện `pystray` và `tkinter`. |

## Phần 1: Chi Tiết Công Việc Của Văn Quân (Máy Chủ WebSocket, API Lệnh Khẩn, Trang Điều Khiển & Đo Độ Trễ)

### 1. File `ogk-server/services/ws_manager.py` — Quản lý kết nối WebSocket phía Server
* **Nội dung hiện có trong file:** Đã có lớp `WebSocketConnectionManager` với `active_connections: Dict[int, WebSocket]`, các hàm `connect`, `disconnect`, `is_online`, và khung hàm `send_command` đang trả về `False`.
* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**
  1. Kiểm tra `ws = self.active_connections.get(device_id)`. Nếu `ws is None`, trả về `False`.
  2. Đóng gói gói tin theo chuẩn `EmergencyCommandPayload` trong `shared/schemas.py`: `payload = EmergencyCommandPayload(command=command, params=params).model_dump(mode="json")`.
  3. Trong khối `try ... except Exception:`: gọi `await ws.send_json(payload)` và trả về `True`. Nếu xảy ra lỗi mạng (kết nối chết đột ngột), gọi `self.disconnect(device_id)` và trả về `False`.

### 2. File `ogk-server/api/commands.py` — Endpoint WebSocket & API Điều khiển / Xin thêm giờ
* **Nội dung hiện có trong file:** Đã có khung `@router.websocket("/ws/{device_id}")`, `POST /{device_id}/request-access`, và `POST /requests/{request_id}/decide`.
* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**
  1. **Bảo mật kết nối WebSocket tại `@router.websocket("/ws/{device_id}")`:**
     * Trước khi gọi `await ws_manager.connect(device_id, websocket)`, kiểm tra xác thực Agent: đọc `agent_token` từ `websocket.headers.get("x-agent-token")` hoặc query param `?token=...`.
     * Truy vấn bảng `Device` trong DB và kiểm tra `verify_password(agent_token, device.agent_token_hash)`. Nếu sai, gọi `await websocket.close(code=1008)` (Policy Violation) ngay lập tức.
     * Nếu đúng: gọi `await ws_manager.connect(device_id, websocket)`, ghi `AuditLog` (`WS_CONNECTED`), giữ vòng lặp `while True: msg = await websocket.receive_text()` để nhận ACK từ Agent. Khi bắt `WebSocketDisconnect`, gọi `ws_manager.disconnect(device_id)` và ghi `AuditLog` (`WS_DISCONNECTED`).
  2. **Thêm API `@router.post("/{device_id}/emergency-lock")` và `@router.post("/{device_id}/add-time")`:**
     * Kiểm tra quyền sở hữu `device.parent_id == current_parent.id` (chống lỗ hổng IDOR theo mục F5 trang 9 PDF).
     * Cập nhật bảng `Policy` (`is_emergency_locked = True/False` hoặc `bonus_minutes_today += minutes`), tăng `policy.version += 1`, lưu DB và ghi `AuditLog` (kèm IP, giá trị cũ và mới).
     * Gọi ngay `await ws_manager.send_command(device_id, CMD_LOCK_NOW / CMD_UNLOCK_NOW / CMD_ADD_TIME, {...})` để lệnh bay xuống máy trẻ trong `< 5 giây`.
  3. **Hoàn thiện `@router.post("/{device_id}/request-access")` (Trẻ gửi yêu cầu — Nguyên tắc NT3):**
     * Xác thực thiết bị qua `Depends(get_authenticated_device)`, nhận body `AccessRequestCreate` (`request_type` là `"MORE_TIME"` hoặc `"UNLOCK_TARGET"` cho nút *"Em nghĩ trang này bị chặn nhầm"*).
     * Lưu bản ghi mới vào bảng `access_requests` với `status="PENDING"`, ghi `AuditLog` và trả về `request_id`.
  4. **Thêm API `@router.get("/requests")` và hoàn thiện `@router.post("/requests/{request_id}/decide")`:**
     * `GET /requests`: Trả về danh sách các yêu cầu của các thiết bị thuộc quyền sở hữu của phụ huynh hiện tại (`ORDER BY created_at DESC`).
     * `POST /requests/{request_id}/decide`:
       * Cập nhật `req.status = "APPROVED" / "REJECTED"`, `req.parent_note`, `req.resolved_at = datetime.utcnow()`.
       * Nếu `APPROVED` và `req.request_type == "MORE_TIME"`: cộng `policy.bonus_minutes_today += req.requested_minutes`, tăng `policy.version += 1`.
       * Nếu `APPROVED` và `req.request_type == "UNLOCK_TARGET"`: gỡ `req.target_name` khỏi `dns_blacklist_json` hoặc `app_blacklist_json` của `Policy`, tăng `policy.version += 1`.
       * Gọi `await ws_manager.send_command(req.device_id, CMD_REQUEST_DECISION, {"status": req.status, "request_type": req.request_type, "added_minutes": ..., "target_name": req.target_name, "parent_note": req.parent_note})` để máy trẻ nhận phản hồi tức thời.

### 3. File `ogk-server/web/routes.py`, `dashboard.html` & `requests.html` — Điều hướng & Giao diện Điều khiển Phụ huynh
* **Nội dung hiện có:** `routes.py` đã có 6 route cơ bản; `dashboard.html` và `requests.html` mới có khung `<div class="card">`.
* **Công việc cần làm (`routes.py` tự code ~25 dòng; 2 file HTML nhờ AI gen 90% rồi nối đúng API của chính Văn Quân):**
  1. **`routes.py`:** Kiểm tra Cookie `access_token` (chưa đăng nhập thì `RedirectResponse(url="/login")`); ở trang `/` truy vấn danh sách thiết bị của phụ huynh kèm trạng thái Online/Offline từ `ws_manager.is_online(device.id)` truyền ra `dashboard.html`.
  2. **`dashboard.html`:** Hiển thị thẻ từng thiết bị (tên trẻ, chấm Online/Offline, phút đã dùng / hạn mức hôm nay) kèm 4 nút gọi `fetch()`:
     * `[Khóa máy ngay]` -> `POST /commands/{device_id}/emergency-lock` (`{"lock": true}`).
     * `[Mở khóa máy]` -> `POST /commands/{device_id}/emergency-lock` (`{"lock": false}`).
     * `[Thưởng +15 phút]` -> `POST /commands/{device_id}/add-time` (`{"minutes": 15}`).
     * `[Xóa toàn bộ dữ liệu của con tôi]` *(yêu cầu F3 trang 8 PDF)* -> hộp thoại xác nhận rồi gọi `DELETE /events/{device_id}/purge`.
  3. **`requests.html`:** Tải danh sách yêu cầu từ `GET /commands/requests`, hiển thị rõ loại yêu cầu (*Xin thêm giờ* hoặc *Báo chặn nhầm*), lý do của trẻ, ô nhập `parent_note` và 3 nút `[Duyệt +15p]`, `[Duyệt +30p / Mở chặn]`, `[Từ chối]` gọi `POST /commands/requests/{request_id}/decide`.

### 4. File `tests/test_stage4_realtime.py` — Kiểm thử & Đo độ trễ lệnh khẩn WebSocket
* **Mục đích:** Tự động kiểm tra luồng lệnh khẩn và thu thập số liệu độ trễ phục vụ mục **M4 (Đo hiệu năng — tối thiểu 30 mẫu)** của Báo cáo kỹ thuật trang 10 PDF.
* **Nội dung (AI gen khung `websockets` + `httpx`, Văn Quân chạy đo và kiểm chứng):**
  1. Giả lập 1 Agent kết nối vào `wss://127.0.0.1:8443/commands/ws/{device_id}` kèm `X-Agent-Token`.
  2. Dùng `httpx` gọi API khóa khẩn / cộng giờ từ phía Phụ huynh, ghi mốc `t_send = time.perf_counter()`.
  3. Ngay khi kết nối WebSocket nhận được gói JSON, ghi mốc `t_recv = time.perf_counter()` -> tính `latency_ms = (t_recv - t_send) * 1000`.
  4. Lặp lại **30 lần**, xuất ra giá trị trung bình, `p50`, `p95` và xác nhận tất cả đều `< 5000 ms` (`< 5 giây`).

## Phần 2: Chi Tiết Công Việc Của Minh Nhật (WebSocket Client Trên Agent, Thực Thi Lệnh Khẩn & Trang Chính Sách)

### 1. File `ogk-agent/service/sync_client.py` — WebSocket Client tự động nối lại & Gửi yêu cầu từ trẻ
* **Nội dung hiện có trong file:** Đã hoàn thiện `send_heartbeat_once()` ở Giai đoạn 3; hàm `async def listen_websocket_commands(self)` đang để `pass`.
* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**
  1. **Hoàn thiện `async def listen_websocket_commands(self)`:**
     * Chuyển URL sang `wss://`: `ws_url = self.server_url.replace("https://", "wss://").replace("http://", "ws://") + f"/commands/ws/{self.device_id}"`.
     * Tạo ngữ cảnh bảo mật TLS ghim chứng chỉ (Certificate Pinning theo F5 trang 9 PDF): `ssl_context = ssl.create_default_context(cafile=self.ca_cert_path)`.
     * Cài đặt vòng lặp tự động kết nối lại theo cơ chế **Exponential Backoff** (`backoff = 2`, tối đa `30` giây).
     * *Lưu ý phiên bản thư viện `websockets`:* Bản `>= 14` dùng tham số `additional_headers`; bản `12–13` dùng `extra_headers`. Kiểm tra bằng lệnh `pip show websockets` để truyền đúng tên tham số.

```python
backoff = 2
while True:
    try:
        async with websockets.connect(
            ws_url,
            ssl=ssl_context if ws_url.startswith("wss://") else None,
            additional_headers={"X-Agent-Token": self.agent_token},
        ) as ws:
            backoff = 2
            async for raw_msg in ws:
                cmd_data = json.loads(raw_msg)
                self.policy_enforcer.apply_emergency_command(cmd_data)
                await ws.send(json.dumps({"ack": cmd_data.get("command")}))
    except Exception as e:
        logger.warning(f"[WS] Mất kết nối ({e}), thử nối lại sau {backoff}s...")
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, 30)
```

  2. **Viết thêm hàm `submit_access_request(self, request_payload: dict) -> dict`:**
     * Dùng `httpx.Client(verify=self.ca_cert_path, timeout=10.0)` gửi `POST {self.server_url}/commands/{self.device_id}/request-access` kèm header `X-Device-Id`, `X-Agent-Token` để `LocalIPCServer` gọi mỗi khi trẻ bấm gửi đơn trên Tray UI.

### 2. File `ogk-agent/service/policy_enforcer.py` & `service/win_service.py` — Xử lý lệnh khẩn tức thời
* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**
  1. **Thêm hàm `apply_emergency_command(self, cmd_data: dict)` vào `policy_enforcer.py`:**
     * Lấy `command = cmd_data.get("command")`, `params = cmd_data.get("params", {})`.
     * `CMD_LOCK_NOW`: đặt `self.current_policy["is_emergency_locked"] = True`, lưu `local_cache`, gọi ngay `self.counter.lock_workstation("Phụ huynh đã kích hoạt khóa khẩn cấp từ xa")`.
     * `CMD_UNLOCK_NOW`: đặt `self.current_policy["is_emergency_locked"] = False`, lưu `local_cache`.
     * `CMD_ADD_TIME`: cộng `self.current_policy["bonus_minutes_today"] += int(params.get("added_minutes", 15))`, lưu `local_cache`, đẩy thông báo vào danh sách `self.pending_ui_notifications` để Tray UI hiện popup báo tin vui cho trẻ.
     * `CMD_RELOAD_POLICY`: gọi ngay `self.sync_client.send_heartbeat_once()` để tải Policy mới về.
     * `CMD_REQUEST_DECISION`: nếu `status == "APPROVED"` thì cập nhật giờ/gỡ chặn và đẩy thông báo kèm `parent_note` ra `self.pending_ui_notifications` để Tray UI hiển thị phản hồi của bố mẹ.
  2. **Nối luồng WebSocket vào `win_service.py`:**
     * Trong `OGKServiceRunner.start()`, khởi chạy thêm 1 luồng `threading.Thread(target=lambda: asyncio.run(self.sync_client.listen_websocket_commands()), daemon=True).start()`.

### 3. File `ogk-server/web/templates/base.html`, `policy_editor.html` & `static/css/mobile.css` — Khung Giao diện & Cấu hình Chính sách
* **Nội dung hiện có:** `base.html` có header cơ bản, `mobile.css` có biến màu và class `.card`/`.btn`, `policy_editor.html` mới có khung `TODO`.
* **Công việc cần làm (AI gen 90% HTML/CSS/JS — Minh Nhật kiểm tra nối đúng API `GET/PUT /policy/{device_id}`):**
  1. **`base.html` & `mobile.css`:** Bổ sung thanh điều hướng đáy (**Bottom Navigation Bar**) cố định ở dưới màn hình điện thoại gồm 4 tab: *Tổng quan (`/`) · Chính sách (`/policy-editor`) · Yêu cầu (`/requests-view`) · Báo cáo (`/reports-view`)*.
  2. **`policy_editor.html`:** Tạo form chỉnh sửa chính sách gọi `GET/PUT /policy/{device_id}` gồm:
     * Hạn mức thời gian ngày thường và cuối tuần (`weekday_quota_minutes`, `weekend_quota_minutes`).
     * Lưới chọn khung giờ cấm theo tuần (**độ phân giải 30 phút — ma trận 7×48** theo yêu cầu F1 trang 6 PDF).
     * Danh sách `.exe` bị chặn + ô nhập mã băm SHA-256.
     * Công tắc bật/tắt SafeSearch và danh sách tên miền bị chặn (có nút chọn nhanh theo 6 nhóm phân loại).

## Phần 3: Chi Tiết Công Việc Của Quang Minh (Toàn Bộ Desktop Tray UI Minh Bạch Cho Trẻ)

### 1. File `ogk-agent/tray_ui/main_tray.py` & `notifications.py` — Khay hệ thống & Cảnh báo mốc 10-5-1 phút
* **Nội dung hiện có trong file:** Khung class `OGKTrayApp` và `CountdownNotifier` đang để trống.
* **Công việc cần làm (Tự code luồng IPC & cảnh báo; AI gen 85% khung `pystray`):**
  1. **`notifications.py`:** Kiểm tra `remaining_minutes` khớp các mốc **`[10, 5, 1]`** (yêu cầu F1 trang 6 PDF) và mốc **0 phút (bắt đầu 60 giây ân hạn)**: hiển thị thông báo Windows nhắc trẻ lưu bài tập.
  2. **`main_tray.py`:**
     * Tạo icon trên System Tray bằng `pystray` + `Pillow` (vẽ hình chiếc khiên màu xanh dương — **luôn hiển thị công khai, không có chế độ ẩn** theo NT1 & F5).
     * Khi vừa khởi động, phát ngay 1 thông báo thân thiện: *"OpenGuard Kids đã sẵn sàng đồng hành cùng em hôm nay!"* (yêu cầu NT1 trang 2 PDF).
     * Chạy luồng nền mỗi **5 giây** gọi `self.ipc.send_ipc_command("GET_STATUS")`:
       * Cập nhật tiêu đề menu: `"Thời gian còn lại: XX phút"`.
       * Gọi `self.notifier.check_and_notify(...)`.
       * Nếu nhận được sự kiện chặn mới từ Service -> đưa vào hàng đợi để mở cửa sổ `block_popup.py` trên luồng chính Tkinter (tránh lỗi `RuntimeError: main thread is not in main loop` trên Windows).
       * Nếu nhận được phản hồi duyệt/từ chối từ bố mẹ -> bật thông báo kèm lời nhắn của bố mẹ.
     * Menu chuột phải gồm 3 mục rõ ràng:
       1. `Thời gian còn lại: XX phút`
       2. `Hôm nay em đã dùng gì & Quy tắc minh bạch` -> mở `transparency_window.py`
       3. `Xin thêm giờ / Em nghĩ trang này bị chặn nhầm` -> mở `request_dialog.py`

### 2. Ba file cửa sổ giao diện trẻ em trong `ogk-agent/tray_ui/views/` (AI gen 85% Tkinter + Quang Minh nối IPC & kiểm tra nội dung)
* **`block_popup.py` (Đáp ứng NT4 — Trang 2 PDF):**
  * Hiển thị rõ: tên ứng dụng/trang web bị chặn (`target_name`), **lý do cụ thể** (`reason`) và **ai đặt ra luật đó** (ví dụ: *"Bố/Mẹ đã đặt giới hạn này trong khung giờ học"*). Tuyệt đối không giả vờ báo lỗi mạng.
  * Có 2 nút: `[Đồng thuận (Đã hiểu)]` và `[Xin thêm giờ / Em nghĩ trang này bị chặn nhầm]` (bấm vào sẽ mở `request_dialog.py` điền sẵn `default_target=target_name`).
* **`request_dialog.py` (Đáp ứng NT3 — Trang 2 PDF):**
  * Cho trẻ chọn 1 trong 3 mục: `Xin thêm 15 phút`, `Xin thêm 30 phút`, hoặc `Em nghĩ trang/ứng dụng này bị chặn nhầm`.
  * Ô nhập lý do bắt buộc (tối thiểu 3 ký tự). Khi bấm `[Gửi cho bố mẹ]`, gọi `ipc_client.send_ipc_command("SUBMIT_ACCESS_REQUEST", {...})` và báo *"Đã gửi yêu cầu, em chờ bố mẹ trả lời nhé!"*.
* **`transparency_window.py` (Đáp ứng NT1, NT5 & F3 — Trang 2, 3, 8 PDF):**
  * Viết bằng **ngôn ngữ đơn giản, thân thiện cho học sinh cấp 1**, chia làm 3 tab/khối rõ ràng lấy dữ liệu từ `ipc_client.send_ipc_command("GET_TRANSPARENCY_INFO")`:
    1. **Ứng dụng này ghi nhận gì về em?** *(Nêu rõ: chỉ ghi tên ứng dụng, tên trang web chính và số phút dùng; KHÔNG chụp ảnh màn hình, KHÔNG đọc tin nhắn, KHÔNG ghi lại phím gõ)*.
    2. **Hôm nay em đã dùng gì?** *(Hiển thị tổng số phút đã dùng / còn lại, danh sách ứng dụng/web bị giới hạn và danh sách trang trường học/Tổng đài 111 luôn được mở)*.
    3. **Nhật ký thay đổi luật của bố mẹ** *(Hiển thị các lần bố mẹ đổi giờ hoặc duyệt thêm giờ theo nguyên tắc minh bạch hai chiều NT5)*.

## Phần 4: Cách Tổng Kết & Nghiệm Thu Giai Đoạn 4 (Cả 3 Người Cùng Chạy)

Sau khi gộp code của **Văn Quân**, **Minh Nhật**, và **Quang Minh**, cả nhóm mở đủ 3 thành phần: **OGK-Server**, **OGK-Agent Service (`debug`)**, và **OGK-Tray UI (`python tray_ui/main_tray.py`)**, sau đó chạy **4 bài kiểm thử thực tế**:

1. **Test 1 — Đo độ trễ lệnh khẩn WebSocket `< 5 giây` (Văn Quân & Minh Nhật):**
   * Chạy `python tests/test_stage4_realtime.py` -> Xác nhận kết quả 30 mẫu đều có độ trễ `< 5000 ms` (thực tế mạng LAN/localhost thường chỉ `20–150 ms`). Lưu lại file log kết quả này để đưa thẳng vào mục **M4** của Báo cáo kỹ thuật.
   * Mở `https://127.0.0.1:8443/` trên trình duyệt điện thoại (hoặc giả lập mobile F12 trên Chrome), bấm nút **"Khóa máy ngay"** -> Quan sát máy trẻ bị khóa màn hình (hoặc in log khóa) trong tích tắc.
2. **Test 2 — Luồng tương tác 2 chiều: Trẻ xin thêm giờ -> Bố mẹ duyệt -> Cộng giờ tức thời (Cả 3 người):**
   * Trên máy trẻ, bấm chuột phải vào icon chiếc khiên ở khay hệ thống -> chọn **"Xin thêm giờ"** -> nhập lý do *"Con cần thêm 15 phút để nộp bài tập Toán"* -> bấm Gửi.
   * Trên Web Dashboard phụ huynh (`/requests-view`), thấy yêu cầu hiện lên -> nhập lời nhắn *"Đồng ý, học xong nhớ nghỉ mắt nhé"* -> bấm **[Duyệt +15 phút]**.
   * Quan sát máy trẻ: trong dưới 5 giây, đồng hồ ở khay hệ thống tăng thêm 15 phút và hiện popup lời nhắn của bố mẹ.
3. **Test 3 — Giải thích minh bạch khi bị chặn & Báo chặn nhầm (Quang Minh & Văn Quân):**
   * Mở ứng dụng `notepad.exe` (nằm trong danh sách đen) -> `notepad.exe` bị tắt và lập tức hiện cửa sổ `block_popup.py` ghi rõ lý do + tên người đặt luật (không im lặng tắt ngầm).
   * Bấm nút **"Em nghĩ ứng dụng này bị chặn nhầm"** -> gửi yêu cầu -> Phụ huynh bấm duyệt gỡ chặn -> Mở lại `notepad.exe` thành công.
4. **Test 4 — Chống lạm dụng (Anti-stalkerware — F5 Trang 9):**
   * Tắt hẳn tiến trình `main_tray.py` (làm mất biểu tượng khay hệ thống) và chờ 60 giây -> Quan sát log của `win_service.py`: Service phát hiện mất kết nối Tray UI và tự động tạm dừng chế độ chặn để tuân thủ nguyên tắc *không chạy ẩn như phần mềm gián điệp*.

**Tiêu chí hoàn thành Giai đoạn 4:** Khi cả 4 kịch bản trên chạy thông suốt, toàn bộ phần tính năng cốt lõi và giao diện tương tác của sản phẩm đã hoàn thiện. Nhóm sẵn sàng bước sang **Giai đoạn 5: Biểu đồ Báo cáo (`reports.py`, `charts.js`), Audit Log, Đóng gói Windows Service (`install_service.bat`, `set_acl.ps1`) và Hoàn thiện Bộ Tài Liệu Bắt Buộc (`BaoCaoKyThuatMang.pdf` M1–M6, `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`)**.