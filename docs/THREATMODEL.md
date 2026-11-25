# Mô Hình Mối Đe Dọa & Kiểm Chứng Bảo Mật — OpenGuard Kids (THREATMODEL.md)

> **Phụ trách:** Quang Minh (Giai đoạn 5 — Bảo mật F5 & Đóng gói Hệ thống)  
> **Phạm vi đối chiếu:** Đề bài đồ án `DoAn_UD_QL_SD_PC_TreEm.pdf` (Nguyên tắc NT1–NT6, Danh mục Cấm, Yêu cầu F4 & F5) và chuẩn **OWASP ASVS v4.0**.

---

## 1. Kiến trúc Tin cậy & Ranh giới Bảo mật (Trust Boundaries)

Hệ thống **OpenGuard Kids (OGK)** hoạt động trên 4 vùng tin cậy (Trust Boundaries) tách biệt:

```mermaid
flowchart LR
    subgraph TB1["Vùng 1: Phiên Standard User (Máy trẻ)"]
        ChildUI["Tray UI (main_tray.py)\nTransparency View & Request Dialog"]
        Browser["Trình duyệt / Ứng dụng của trẻ"]
    end

    subgraph TB2["Vùng 2: Windows Service (NT AUTHORITY\\SYSTEM)"]
        IPC["LocalIPCServer\n127.0.0.1:49152 + Local Token"]
        Enforcer["PolicyEnforcer + AppController\n+ ScreenTimeCounter"]
        DNS["LocalDNSProxy\nUDP 127.0.0.1:53"]
        SQLite[("ProgramData\\OpenGuardKids\nagent_cache.db & agent_config.json\n(NTFS ACL khóa Users)")]
    end

    subgraph TB3["Vùng 3: Mạng LAN / Internet (Không tin cậy)"]
        TLS["HTTPS / WSS (TLS 1.2+)\nCertificate Pinning"]
    end

    subgraph TB4["Vùng 4: OGK-Server (FastAPI + SQLite WAL)"]
        Auth["Auth & RBAC 3 Role\n(scrypt, JWT 12h, Lockout 15p, CSRF)"]
        API["Policy HMAC-SHA256\nEvents / Reports / AuditLog"]
        ParentWeb["Dashboard Phụ huynh\n(Mobile Web)"]
    end

    ChildUI <-->|"TCP Loopback\nLocal Token 192-bit"| IPC
    Browser -->|"UDP/53"| DNS
    IPC --- Enforcer
    Enforcer --- SQLite
    Enforcer <--> TLS
    TLS <--> API
    ParentWeb <-->|"HTTPS + Cookie Secure/HttpOnly\n+ X-CSRF-Token"| Auth
    Auth --- API
```

### Giả định về Tác nhân đe dọa (Threat Actors)
1. **Tác nhân A — Chính trẻ em (Local Standard User):** Có toàn quyền thao tác bàn phím/chuột trong phiên Windows Standard User, có thể mở Task Manager, đổi tên tệp `.exe`, sửa ngày giờ Windows, rút cáp mạng, đổi DNS trình duyệt (DoH) hoặc tìm cách đọc/sửa tệp cấu hình cục bộ.
2. **Tác nhân B — Người lớn có ý đồ lạm dụng công cụ thành Stalkerware:** Tìm cách ẩn biểu tượng khỏi khay hệ thống, theo dõi lén màn hình/phím gõ/tin nhắn của người khác, hoặc khóa thiết bị vĩnh viễn mà không thể gỡ bỏ.
3. **Tác nhân C — Kẻ tấn công trong mạng LAN / Web bên ngoài:** Nghe lén Wi-Fi nội bộ (MITM), dò mật khẩu tài khoản phụ huynh (Brute-force), tấn công CSRF/IDOR chiếm quyền điều khiển thiết bị của gia đình khác hoặc tái sử dụng JWT đã đăng xuất.

---

## 2. Bảng Phân tích Mối đe dọa STRIDE (10 Mối đe dọa Cốt lõi)

| Mã | Nhóm STRIDE | Kịch bản tấn công & Tác nhân | Bề mặt / File liên quan | Mức rủi ro | Biện pháp phòng thủ đã cài đặt trong mã nguồn | Trạng thái & Giới hạn trung thực |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **T01** | **Spoofing** *(Giả mạo danh tính)* | **Kẻ tấn công mạng LAN / Internet** dò mật khẩu (Brute-force / Credential Stuffing) vào tài khoản phụ huynh để chiếm quyền mở khóa hoặc thay đổi chính sách. | `ogk-server/core/security.py`<br>`ogk-server/core/rate_limit.py`<br>`ogk-server/api/auth.py` | **Cao** | • Bắt buộc mật khẩu $\ge 10$ ký tự (`validate_password_strength`).<br>• Băm bằng **`scrypt`** ($N=2^{15}, r=8, p=1$, memory-hard ~32 MB).<br>• Chặn theo IP (`check_rate_limit`: 5 lần/60s -> HTTP 429).<br>• **Khóa tạm tài khoản 15 phút** (`HTTP 423 Locked`) sau 5 lần đăng nhập sai liên tiếp (`check_account_lockout`, `record_failed_login`) và ghi `PARENT_ACCOUNT_LOCKED` vào `AuditLog`. | **Đã triển khai đầy đủ.** *(Lưu ý: bộ đếm khóa tạm lưu trong RAM; khi mở rộng nhiều worker cần chuyển sang Redis/DB).* |
| **T02** | **Spoofing / Replay** *(Chiếm đoạt & tái sử dụng phiên)* | **Kẻ tấn công Web / thiết bị dùng chung** đánh cắp Cookie phiên hoặc tái sử dụng JWT cũ sau khi phụ huynh đã bấm **Đăng xuất**; hoặc dụ phụ huynh mở trang web độc hại thực hiện **CSRF**. | `ogk-server/core/config.py`<br>`ogk-server/core/security.py`<br>`ogk-server/api/auth.py`<br>`ogk-server/api/deps.py` | **Cao** | • Thời hạn JWT rút xuống tối đa **12 giờ** (`ACCESS_TOKEN_EXPIRE_MINUTES = 720`).<br>• Cookie đặt đủ cờ `HttpOnly=True`, `Secure=True`, `SameSite=Lax`.<br>• Mỗi JWT gắn `jti` (UUID4); `/auth/logout` đưa `jti` vào danh sách thu hồi phía máy chủ (`revoke_jwt_token`), khiến JWT bị từ chối ngay lập tức.<br>• Chống **CSRF** trên mọi thao tác ghi dùng Cookie bằng kiểm tra `Origin` + Double-Submit Cookie (`ogk_csrf_token` / `X-CSRF-Token`) hoặc `X-Requested-With`. | **Đã triển khai đầy đủ.** *(Loại bỏ khóa JWT hardcode, ép cấu hình `OGK_JWT_SECRET` khi `OGK_ENV=production`).* |
| **T03** | **Tampering** *(Chính trẻ sửa tệp cục bộ / giả mạo Policy)* | **Chính trẻ em** mở `C:\ProgramData\OpenGuardKids\agent_cache.db` bằng công cụ SQLite hoặc xóa/sửa tệp cấu hình để tự tăng hạn mức lên 999 phút hoặc xóa danh sách chặn. | `ogk-agent/installer/set_acl.ps1`<br>`ogk-agent/service/policy_enforcer.py`<br>`ogk-server/api/policy.py` | **Cao** | • **Lớp 1 (Hệ điều hành):** `set_acl.ps1` tắt kế thừa NTFS (`/inheritance:r`), chỉ cấp FullControl cho `SYSTEM` và `Administrators`, chặn tuyệt đối quyền Modify/Write/Delete của `BUILTIN\Users` lên `agent_cache.db` và `agent_config.json`.<br>• **Lớp 2 (Mật mã):** Mọi Policy đều ký toàn vẹn **HMAC-SHA256** (`sign_policy_payload`). Nếu bị sửa dù 1 byte, `PolicyEnforcer.verify_policy_signature()` từ chối nạp ngay. | **Đã triển khai đầy đủ** (phòng thủ 2 lớp). *(Giới hạn: nếu trẻ có quyền Administrator cục bộ thì có thể chiếm quyền sở hữu tệp NTFS).* |
| **T04** | **Tampering / Evasion** *(Chính trẻ đổi tên `.exe` & lùi đồng hồ)* | **Chính trẻ em** sao chép tệp trò chơi sang tên mới (VD: `game.exe` -> `baitap.exe`) hoặc chỉnh lùi đồng hồ Windows / BIOS để ăn gian thời gian sử dụng máy. | `ogk-agent/service/app_controller.py`<br>`ogk-agent/service/screentime_counter.py`<br>`ogk-agent/service/policy_enforcer.py` | **Trung bình – Cao** | • `AppController` quét cả tên `.exe` lẫn **mã băm SHA-256** của tệp thực thi (`_get_exe_sha256` kèm cache `(path, mtime)`), đóng tiến trình ngay cả khi đổi tên.<br>• `ScreenTimeCounter` đếm giờ bằng **`time.monotonic()`** (đồng hồ đơn điệu phần cứng không phụ thuộc giờ Windows) và phát hiện độ lệch `time.time() - time.monotonic() > 120s` để ghi sự kiện `CLOCK_TAMPERED`. | **Đã triển khai đầy đủ.** *(Lưu ý: nếu biên dịch lại file `.exe` làm đổi hash thì cần cập nhật hash mới).* |
| **T05** | **Denial of Service** *(Chính trẻ tắt Service / rút mạng)* | **Chính trẻ em** mở Task Manager bấm End Task tiến trình `OGKAgentService`, hoặc rút cáp mạng / tắt Wi-Fi để ngăn đồng bộ lệnh khóa từ phụ huynh. | `ogk-agent/installer/install_service.bat`<br>`ogk-agent/service/win_service.py`<br>`ogk-agent/service/local_cache.py` | **Cao** | • Service chạy dưới quyền `NT AUTHORITY\SYSTEM` nên tài khoản Standard User không có quyền dừng (`Access Denied`).<br>• `install_service.bat` cấu hình **Windows SCM Recovery** (`sc.exe failure OGKAgentService reset= 60 actions= restart/5000/restart/5000/restart/5000`) tự khởi động lại sau 5 giây nếu crash.<br>• Khi mất mạng, Agent chạy độc lập bằng `agent_cache.db` và lưu sự kiện vào hàng đợi kèm `idempotency_key` để gửi bù không trùng. | **Đã triển khai đầy đủ.** *(Đáp ứng đồng thời chịu lỗi M5).* |
| **T06** | **Elevation of Privilege / IDOR** *(Vượt quyền vai trò & truy cập chéo gia đình)* | **Phụ huynh B** sửa tham số `device_id` trong URL (`PUT /policy/1`, `DELETE /events/1/purge`) để điều khiển máy con của Phụ huynh A; hoặc **tài khoản trẻ (`child-view`)** cố gọi API sửa chính sách/gỡ cài đặt. | `ogk-server/api/deps.py`<br>`ogk-server/api/policy.py`<br>`ogk-server/api/events.py`<br>`ogk-server/api/auth.py` | **Cao** | • Phân quyền RBAC chặt chẽ 3 vai trò (`parent`, `child-view`, `admin`) qua `get_current_principal`, `require_roles`, `ensure_device_access`.<br>• `get_current_parent` từ chối mọi token `child-view` bằng `HTTP 403 Forbidden`.<br>• Mọi API đọc/ghi theo `device_id` đều kiểm tra `device.parent_id == current_parent.id` (trừ `admin`). | **Đã triển khai đầy đủ** (đã kiểm thử Anti-IDOR & RBAC 3 vai trò). |
| **T07** | **Spoofing / Elevation (Local IPC)** *(Giả mạo lệnh IPC từ tiến trình lạ)* | **Chính trẻ em / mã độc cục bộ** viết script kết nối TCP tới `127.0.0.1:49152` gửi lệnh giả hoặc giả mạo nhịp tim Tray UI để đánh lừa Windows Service. | `ogk-agent/service/ipc_server.py`<br>`ogk-agent/installer/set_acl.ps1` | **Trung bình** | • `LocalIPCServer` chỉ lắng nghe trên loopback `127.0.0.1` và yêu cầu **`Local Token` 192-bit** sinh mới mỗi lần khởi động (`secrets.token_hex(24)`), so sánh bằng `hmac.compare_digest`.<br>• `set_acl.ps1` đặt tệp `ipc_token.txt` chỉ đọc (`Users:R`), không cho ghi đè.<br>• Giới hạn kích thước gói tin IPC $\le 1\text{ MB}$ chống tràn bộ nhớ. | **Đã triển khai đầy đủ.** *(Giới hạn: mọi tiến trình chạy trong cùng phiên User hợp lệ đều có thể đọc `ipc_token.txt` vì Tray UI cần đọc tệp này).* |
| **T08** | **Repudiation** *(Chối bỏ hành vi thay đổi luật hoặc gỡ phần mềm)* | **Phụ huynh** thay đổi quy tắc âm thầm rồi phủ nhận với trẻ, hoặc **người khác** cố gỡ cài đặt Agent mà không để lại dấu vết kiểm toán. | `ogk-server/services/audit_service.py`<br>`ogk-server/api/auth.py`<br>`ogk-agent/installer/uninstall_cli.py`<br>`ogk-agent/tray_ui/views/transparency_window.py` | **Trung bình** | • Mọi thao tác nhạy cảm (`PARENT_LOGIN`, `UPDATE_POLICY`, `PURGE_CHILD_DATA`, `AGENT_UNINSTALLED`, ...) đều ghi vào `audit_logs` kèm `actor`, `ip_address`, `old_value`, `new_value`, `created_at`.<br>• **Minh bạch hai chiều (NT5):** Trẻ em xem trực tiếp cùng bộ Audit Log và Báo cáo trên Tab 2 & Tab 3 của `transparency_window.py` (qua IPC `GET_NT5_SERVER_DATA`).<br>• Gỡ cài đặt qua `uninstall_cli.py` bắt buộc xác thực mật khẩu phụ huynh và ghi `AGENT_UNINSTALLED` trước khi gỡ Service. | **Đã triển khai đầy đủ.** |
| **T09** | **Information Disclosure / Abuse (Kịch bản Stalkerware)** | **Người lớn lạm dụng phần mềm làm Stalkerware:** Tắt/ẩn biểu tượng khay hệ thống để giám sát lén người khác, tìm cách đọc tin nhắn/chụp màn hình/URL chi tiết, hoặc bỏ mặc máy bị khóa vĩnh viễn. | `ogk-agent/service/ipc_server.py`<br>`ogk-agent/service/policy_enforcer.py`<br>`ogk-agent/tray_ui/main_tray.py`<br>`ogk-server/api/events.py` | **Rất Cao** *(Đạo đức & Pháp lý)* | • **Chống ẩn icon (Anti-Stalkerware F5):** Tray UI không có chế độ ẩn; nếu Service không nhận nhịp tim từ Tray UI quá `tray_timeout_seconds`, `PolicyEnforcer` tự đặt `enforcement_paused = True` và **ngưng toàn bộ việc chặn/khóa**.<br>• **Tối thiểu dữ liệu (NT2):** `_sanitize_target_name()` cắt bỏ toàn bộ đường dẫn URL & query string, chỉ giữ tên miền gốc/tên `.exe`; tuyệt đối không có mã chụp màn hình, keylogger, đọc tin nhắn/camera/micro.<br>• **Fail-Open 7 ngày (F4):** Nếu mất liên lạc Server quá 7 ngày, tự động gỡ khóa khẩn cấp/lịch cũ để tránh khóa máy vĩnh viễn. | **Đã triển khai đầy đủ** (thiết kế bảo vệ ngay từ tầng kiến trúc). |
| **T10** | **Information Disclosure / Tampering (MITM & Vượt lọc DNS bằng DoH)** | **Kẻ tấn công trên Wi-Fi công cộng/LAN** nghe lén hoặc sửa gói tin giữa Agent và Server; hoặc **chính trẻ em** bật DNS-over-HTTPS (DoH) trên Chrome/Firefox để vượt qua `LocalDNSProxy`. | `ogk-server/main.py`<br>`ogk-agent/service/sync_client.py`<br>`ogk-agent/service/dns_proxy.py`<br>`shared/domain_categories_200.json` | **Trung bình – Cao** | • Toàn bộ lưu lượng REST API và WebSocket chạy trên **HTTPS/WSS (TLS 1.2+)** kèm ghim chứng chỉ gốc (`ca_cert_path` — Certificate Pinning) và ký HMAC-SHA256 cho Policy.<br>• Danh mục `doh_endpoints` trong `domain_categories_200.json` kết hợp `LocalDNSProxy` chặn điểm cuối DoH phổ biến và trả `NXDOMAIN` cho tên miền canary trình duyệt. | **Đã triển khai.** *(Giới hạn trung thực: ở mức người dùng không cài WFP driver/firewall tầng kernel, người dùng có VPN mã hóa ngoài vẫn có thể đi vòng DNS cục bộ — xem chi tiết Mục M3).* |

---

## 3. Checklist Đối chiếu OWASP ASVS (Mức độ Áp dụng cho OpenGuard Kids)

| Hạng mục OWASP ASVS | Yêu cầu cụ thể theo chuẩn F5 & ASVS | Cơ chế cài đặt trong OpenGuard Kids | File kiểm chứng | Trạng thái |
| :--- | :--- | :--- | :--- | :---: |
| **V2.1 — Password Security** | Mật khẩu dài tối thiểu 10 ký tự, không cắt ngắn mật khẩu dài. | `validate_password_strength()` kiểm tra `len >= 10`; dùng `scrypt` không có giới hạn 72-byte như `bcrypt`. | `ogk-server/core/security.py`<br>`ogk-server/api/auth.py` | Đạt |
| **V2.2 — Anti-Automation / Lockout** | Chống brute-force bằng giới hạn tần suất và khóa tạm tài khoản sau nhiều lần sai. | Sliding Window IP 5 lần/60s (HTTP 429) + khóa tạm tài khoản **15 phút** sau 5 lần sai liên tiếp (HTTP 423 + `Retry-After`). | `ogk-server/core/rate_limit.py`<br>`ogk-server/api/auth.py` | Đạt |
| **V2.4 — Credential Storage** | Băm mật khẩu bằng thuật toán kháng GPU/ASIC (Argon2id hoặc scrypt) có salt ngẫu nhiên riêng. | `CryptContext(schemes=["scrypt"], scrypt__default_rounds=15)` sử dụng `hashlib.scrypt` ($N=32768, r=8, p=1$, salt ngẫu nhiên). | `ogk-server/core/security.py` | Đạt |
| **V3.2 & V3.3 — Session Binding & Termination** | Thời hạn phiên hợp lý ($\le 12$h), đăng xuất phải vô hiệu hóa phiên thật sự phía máy chủ. | `ACCESS_TOKEN_EXPIRE_MINUTES = 720` (12 giờ); JWT chứa `jti`; `/auth/logout` thu hồi `jti` trong `_revoked_tokens`. | `ogk-server/core/config.py`<br>`ogk-server/core/security.py`<br>`ogk-server/api/auth.py` | Đạt |
| **V3.4 — Cookie-based Session Security** | Cookie phiên bắt buộc có cờ `HttpOnly`, `Secure` và `SameSite`. | `response.set_cookie(..., httponly=True, secure=settings.COOKIE_SECURE, samesite="lax")`. | `ogk-server/api/auth.py`<br>`ogk-server/core/config.py` | Đạt |
| **V4.1 & V4.2 — Access Control & Anti-IDOR** | Phân tách vai trò rõ ràng và kiểm tra quyền sở hữu ở mọi thao tác dữ liệu theo ID. | 3 vai trò `parent`, `child-view`, `admin`; `require_roles()` & `ensure_device_access()` chặn truy cập chéo `device.parent_id`. | `ogk-server/api/deps.py`<br>`ogk-server/api/policy.py` | Đạt |
| **V4.2.2 — CSRF Defense** | Bảo vệ mọi thao tác thay đổi trạng thái dùng Cookie chống giả mạo yêu cầu liên trang. | `verify_csrf_protection()` kiểm tra `Origin`, Double-Submit `X-CSRF-Token == ogk_csrf_token` hoặc Custom Header `X-Requested-With`. | `ogk-server/api/deps.py`<br>`ogk-server/api/auth.py` | Đạt |
| **V6.4 — Secret Management** | Không hardcode khóa bí mật cố định trong mã nguồn triển khai thực tế. | `_resolve_jwt_secret()` đọc `OGK_JWT_SECRET`, báo lỗi dừng khởi động ở `production` nếu thiếu/yếu, sinh khóa ngẫu nhiên ở Dev. | `ogk-server/core/config.py` | Đạt |
| **V7.1 & V7.2 — Audit Logging** | Ghi nhận đầy đủ sự kiện bảo mật (đăng nhập, khóa tài khoản, đổi luật, xóa dữ liệu, gỡ ứng dụng) kèm IP. | `record_audit_log()` lưu `actor`, `action`, `details`, `ip_address`, `old_value`, `new_value`, `created_at`. | `ogk-server/services/audit_service.py`<br>`ogk-server/api/auth.py` | Đạt |
| **V9.1 — Transport Layer Security** | Mọi giao tiếp Client–Server phải mã hóa bằng TLS 1.2+ và xác thực chứng chỉ. | Uvicorn chạy `ssl.PROTOCOL_TLS_SERVER`; Agent ghim `ca_cert_path` cho cả `httpx` lẫn `websockets`. | `ogk-server/main.py`<br>`ogk-agent/service/sync_client.py` | Đạt |

---

## 4. Xác nhận Tuân thủ Danh mục Cấm & 6 Nguyên tắc Minh bạch (NT1–NT6)

1. **Danh mục Cấm (Kiểm toán mã nguồn toàn kho):**
   - Không có chức năng chụp màn hình / quay video màn hình.
   - Không có keylogger hay đọc bộ đệm bàn phím (`GetAsyncKeyState`, hook bàn phím).
   - Không truy cập micro, webcam, tệp bài tập cá nhân hay tin nhắn của trẻ.
   - Không lưu trữ danh sách tên miền nhạy cảm thật (nhóm `khong_phu_hop_mo_phong` dùng 100% tên miền mô phỏng `.example.com`).
2. **6 Nguyên tắc Minh bạch (NT1–NT6):**
   - **NT1 (Công khai, không ẩn):** Biểu tượng khiên xanh luôn hiển thị trên System Tray; Service tự ngừng chặn nếu Tray UI mất nhịp tim.
   - **NT2 (Tối thiểu dữ liệu):** Chỉ ghi tổng thời gian sử dụng và tên ứng dụng/tên miền gốc khi vi phạm; tự dọn dữ liệu quá 90 ngày và có nút xóa sạch theo yêu cầu.
   - **NT3 (Tương tác hai chiều):** Trẻ chủ động gửi yêu cầu xin thêm 15/30 phút hoặc báo chặn nhầm kèm lý do; phụ huynh duyệt/từ chối kèm lời nhắn tức thời.
   - **NT4 (Giải thích trung thực):** Mọi lần chặn hiển thị hộp thoại giải thích rõ mục bị chặn, người đặt luật và lý do — không giả báo lỗi mạng.
   - **NT5 (Minh bạch hai chiều):** Màn hình `transparency_window.py` đồng bộ trực tiếp với `/reports/{device_id}/summary` và `/audit` qua IPC để trẻ và phụ huynh xem cùng 1 bộ số liệu & lịch sử thay đổi luật.
   - **NT6 (An toàn ưu tiên tuyệt đối):** Các cổng học tập & trợ giúp (`tongdai111.vn`, `baovetreem.gov.vn`, `moet.gov.vn`, `*.edu.vn`, `*.gov.vn`) luôn được miễn chặn vĩnh viễn trong `LocalDNSProxy`.
