# Kiến trúc OpenGuard Kids

[Hướng dẫn chạy](../README.md) · [Danh mục từng tệp](DANH_MUC_TEP.md) · [Luồng hoạt động](#luong) · [Dữ liệu](#du-lieu) · [API](#api) · [Vận hành và chẩn đoán](#van-hanh)

Một quy tắc đi qua ba mốc khác nhau. **Phụ huynh lưu thành công** khi Server ghi chính sách. **Máy trẻ nhận được** khi Agent đồng bộ và chấp nhận chữ ký. **Quy tắc có tác dụng** khi bộ phận phụ trách kiểm tra phiên làm việc, ứng dụng hoặc truy vấn DNS. Với một trang web, cần kiểm tra cả ba mốc và đường đi của truy vấn.

## 1. Thành phần và ranh giới

```mermaid
flowchart TB
    B["Trình duyệt phụ huynh"]
    subgraph Server["ogk-server"]
        W["web · Jinja2 và tài nguyên tĩnh"]
        A["api · REST và WebSocket"]
        D["core · cấu hình, phiên, SQLite"]
        M["models · bảng SQLAlchemy"]
        S["services · kết nối và nhật ký"]
        W --> M
        A --> D
        A --> M
        A --> S
        M --> DB[("ogk_central.db")]
        S --> DB
    end
    subgraph Windows["ogk-agent · máy trẻ"]
        T["tray_ui · phiên người dùng"] <-->|"JSON qua TCP cục bộ"| IPC["ipc_server"]
        IPC <--> E["policy_enforcer"]
        IPC <--> C["sync_client"]
        C <--> E
        C <--> L[("agent_cache.db")]
        E <--> L
        E --> G["screentime_counter và app_controller"]
        E --> P["dns_proxy"]
        P --> F["domain_feeds và domain_classifier"]
    end
    B <-->|"HTML, CSS, JS"| W
    B <-->|"JSON, CSV"| A
    C <-->|"HTTPS và WSS"| A
    P -->|"UDP"| R["DNS bên ngoài"]
    F -->|"HTTPS nếu bật cập nhật"| CDN["Nguồn danh sách"]
    H["shared · quy ước dữ liệu và chữ ký"] -.-> A
    H -.-> E
```

Các mũi tên nét đứt biểu thị mã dùng chung. `shared/` được nhập trực tiếp từ cây mã nguồn. Thư mục này không chạy thành dịch vụ riêng.

| Thành phần | Điểm khởi chạy | Việc đầu tiên |
| --- | --- | --- |
| Server | [main.py](../ogk-server/main.py) | `create_app()` gắn `/static`, bảy nhóm API và các trang HTML. FastAPI gọi `init_db()` trong `lifespan` trước khi nhận yêu cầu. |
| Dashboard | [web/routes.py](../ogk-server/web/routes.py) | Đọc phiên, lấy thiết bị thuộc tài khoản, dựng HTML từ Jinja2. JavaScript trong trang gọi API cùng máy chủ khi thao tác. |
| Công cụ ghép nối | [enroll_cli.py](../ogk-agent/installer/enroll_cli.py) | Gửi mã, tên máy và dấu nhận dạng thiết bị. Ghi cấu hình sau khi Server chấp nhận. |
| Agent | [win_service.py](../ogk-agent/service/win_service.py) | `OGKServiceRunner` nạp dữ liệu trong ngày và chính sách lưu đệm, nối bộ đếm, trình kiểm tra ứng dụng, DNS và IPC. Chỉ khởi chạy đồng bộ và WebSocket khi có cấu hình ghép nối. |
| Tray | [main_tray.py](../ogk-agent/tray_ui/main_tray.py) | Tìm token cục bộ, tạo biểu tượng khay và vòng lặp Tkinter. Luồng nền hỏi Agent, chuyển công việc hiển thị về luồng giao diện. |

<a id="luong"></a>

## 2. Các luồng hoạt động

### 2.1. Đăng nhập và ghép nối lần đầu

1. Trình duyệt mở `/login`. [auth.py](../ogk-server/api/auth.py) kiểm tra mật khẩu với scrypt, cấp JWT và đặt cookie phiên. Trang `/` đọc lại phiên để dựng danh sách máy của phụ huynh.
2. Phụ huynh tạo mã. [enroll.py](../ogk-server/api/enroll.py) tìm hoặc cấp `child_id`, tạo thiết bị chờ ghép và chính sách ban đầu. Mã có 8 ký tự, hết hạn sau 10 phút. Nhóm 6–11 có quy tắc DNS lấy từ [danh mục cục bộ](../shared/domain_categories_200.json).
3. Trên máy trẻ, CLI gửi mã vào `/enroll/verify`. Server kiểm tra hạn, gắn dấu nhận dạng với thiết bị, xóa mã đã dùng và trả cặp token. Server giữ giá trị băm của token. CLI dùng AES-GCM khi ghi token xuống đĩa.
4. Agent dùng `X-Device-Id` và `X-Agent-Token` khi gọi API thiết bị. Access token có hạn 15 phút. [sync_client.py](../ogk-agent/service/sync_client.py) chủ động làm mới khi còn khoảng 120 giây và có thể làm mới rồi thử lại một lần nếu heartbeat nhận HTTP 401.
5. Khi chưa có bản chính sách cục bộ, Agent báo phiên bản `0`. Server trả phiên bản đang lưu và chữ ký. Các lần sau Agent chỉ cần nhận toàn bộ chính sách khi hai phiên bản khác nhau.

### 2.2. Từ nút Lưu đến máy trẻ

```mermaid
sequenceDiagram
    participant P as Phụ huynh
    participant W as Trang chính sách
    participant S as Server
    participant D as SQLite trung tâm
    participant A as Agent Windows
    P->>W: Chọn thiết bị và chỉnh quy tắc
    W->>S: PUT /policy/{device_id}
    S->>S: Kiểm tra chủ sở hữu và dữ liệu
    S->>D: Lưu chính sách, tăng version và ghi nhật ký
    opt WebSocket đang kết nối
        S-->>A: RELOAD_POLICY
    end
    S-->>W: Chính sách đã lưu kèm chữ ký
    A->>S: POST /events/heartbeat với phiên bản hiện có
    alt Hai phiên bản khác nhau
        S-->>A: latest_policy và chữ ký HMAC
        A->>A: Xác minh, thay chính sách, lưu SQLite và cập nhật DNS
    else Đã cùng phiên bản
        S-->>A: policy_updated = false
    end
```

- [policy_editor.html](../ogk-server/web/templates/policy_editor.html) và [web-filter.js](../ogk-server/web/static/js/web-filter.js) quản lý bản nháp. Nhấn **Dùng gợi ý** chỉ đổi giá trị trên trang. Nút **Lưu chính sách** mới gửi dữ liệu.
- [policy.py](../ogk-server/api/policy.py) dùng `model_fields_set` để phân biệt trường bị bỏ qua với trường được cập nhật. [schemas.py](../shared/schemas.py) mô tả cấu trúc, [web_policy.py](../shared/web_policy.py) chuẩn hóa tên miền và ngoại lệ.
- [policy_signing.py](../shared/policy_signing.py) bỏ trường `hmac_signature` ở cấp ngoài, sắp xếp khóa, mã hóa JSON gọn bằng UTF-8 và tính HMAC-SHA256. Cả hai phía dùng cùng quy ước. Agent giữ chính sách đang dùng nếu chữ ký bản mới sai.
- `RELOAD_POLICY` kích hoạt một heartbeat sớm. Nếu WebSocket gián đoạn, heartbeat định kỳ vẫn lấy được trạng thái mới khi kết nối HTTP hoạt động. [ws_manager.py](../ogk-server/services/ws_manager.py) giữ kết nối trong bộ nhớ tiến trình. Kết quả gửi thành công chưa xác nhận máy đã thực hiện lệnh.

**Ví dụ cộng giờ.** Hạn mức hôm nay là 90 phút, đã được cộng 15 phút, máy báo dùng 42 phút. Thẻ trên Dashboard hiển thị `90 + 15 − 42 = 63` phút còn lại. Nếu phụ huynh cộng tiếp 15 phút và số phút sử dụng chưa đổi, số còn lại là 78. Server lưu tổng phút cộng là 30 và tăng phiên bản. Lệnh `ADD_TIME` có thể đến trước heartbeat. Khi nhận bản ký, Agent dùng tổng mới, tránh cộng lại cùng khoản khi đọc chính sách.

### 2.3. Agent thực thi và Tray hiển thị

| Nhịp mặc định | Công việc | Dấu hiệu quan sát |
| --- | --- | --- |
| Khoảng 2 giây | [PolicyEnforcer.enforce_cycle](../ogk-agent/service/policy_enforcer.py) cập nhật thời gian, kiểm tra Tray, khóa khẩn, lịch cấm, hạn mức rồi quét ứng dụng theo điều kiện. | Mốc cảnh báo 10, 5, 1 phút. Khi hết hạn mức có 60 giây ân hạn. Khóa khẩn và lịch cấm có nhánh xử lý riêng. |
| Khoảng 5 giây | Tray gửi `GET_STATUS` tới `127.0.0.1:49152` với token cục bộ. | Biểu tượng và cảnh báo phản ánh lần hỏi gần nhất. Khi IPC mất liên lạc, vòng thực thi bỏ qua bước cưỡng chế phụ thuộc Tray. |
| Khoảng 60 giây | Agent gửi tổng phút, sự kiện chờ, phiên bản và tình trạng các danh sách lọc. | `last_heartbeat_at` trên Server thay đổi khi nhận dữ liệu. Chỉ báo trực tuyến trên thẻ lại lấy từ kết nối WebSocket. |
| Theo từng truy vấn | DNS Proxy kiểm tra tên miền nhận qua UDP. | Có thể ghi cảnh báo hoặc sự kiện chặn độc lập với vòng kiểm tra thời gian. |

[Bộ đếm](../ogk-agent/service/screentime_counter.py) dùng đồng hồ đơn điệu để tính thời lượng, dùng ngày cục bộ để đổi ngày và tạm dừng tính thời gian khi máy nhàn rỗi quá 5 phút. [AppController](../ogk-agent/service/app_controller.py) đối chiếu tên tiến trình và mã băm SHA-256, bỏ qua tiến trình được bảo vệ. Danh sách ứng dụng học tập chỉ tham gia khi cờ `is_study_hour` được bật. Khi đọc hành vi thực tế cần xem cả nơi đặt cờ lẫn hàm quét.

### 2.4. Trẻ xin thêm giờ hoặc báo chặn nhầm

1. [request_dialog.py](../ogk-agent/tray_ui/views/request_dialog.py) thu nhận số phút hoặc đích cần mở cùng lý do. [ipc_client.py](../ogk-agent/tray_ui/ipc_client.py) gửi `SUBMIT_ACCESS_REQUEST`. Agent dùng thông tin thiết bị gọi API. Yêu cầu cần Server phản hồi để tạo bản ghi `PENDING`.
2. Phụ huynh mở `/requests-view`. [commands.py](../ogk-server/api/commands.py) lọc yêu cầu theo chủ sở hữu và kiểm tra trạng thái trước khi quyết định.
3. Nếu duyệt `MORE_TIME`, Server cộng số phút. Nếu duyệt `UNLOCK_TARGET`, Server gỡ mục chặn phù hợp và có thể lưu ngoại lệ cho đúng tên miền. Phê duyệt một tên miền không tự mở rộng sang mọi miền con. Quy tắc thay đổi kéo theo phiên bản mới.
4. Server lưu `APPROVED` hoặc `REJECTED`, lời nhắn và nhật ký, sau đó gửi `REQUEST_DECISION` nếu có kết nối. Khi bị ngắt kết nối, Agent có thể lấy chính sách mới qua heartbeat sau. Thông báo tức thời bị lỡ không có hàng đợi phát lại riêng.

### 2.5. DNS và danh sách bên ngoài

[LocalDNSProxy](../ogk-agent/service/dns_proxy.py) chỉ xử lý truy vấn được gửi tới địa chỉ nó đang nghe. Địa chỉ mặc định là `127.0.0.1:53` qua UDP. Nếu phải dùng cổng dự phòng `5353`, Windows không tự chuyển truy vấn sang đó. Nút lưu trên Dashboard cũng không thay đổi cấu hình mạng Windows.

| Thứ tự | Điều kiện | Xử lý |
| --- | --- | --- |
| 1 | Miền miễn chặn NT6 hoặc đích DNS qua HTTPS đặc biệt | Ưu tiên miền hỗ trợ. Các đích DoH đã biết và tên miền thử nghiệm DoH có cách xử lý riêng. |
| 2 | Ngoại lệ đã duyệt hoặc danh sách thủ công | Ngoại lệ khớp chính xác. Mục chặn khớp cả miền con theo ranh giới dấu chấm. |
| 3 | Chế độ nghiêm ngặt | Chặn phần còn lại khi chưa được duyệt. |
| 4 | Lọc tự động | So với các nhóm đã bật trong bản lưu cục bộ. [Bộ phân loại](../ogk-agent/service/domain_classifier.py) có thể cảnh báo hoặc chặn dựa trên từ trong tên miền. |
| 5 | Cần trả lời truy vấn | Áp dụng SafeSearch cho đích hỗ trợ hoặc chuyển tới DNS phù hợp. Với truy vấn A bị chặn cục bộ, trả `0.0.0.0`. Truy vấn AAAA bị chặn nhận câu trả lời rỗng. |

[domain_feeds.py](../ogk-agent/service/domain_feeds.py) tải nền các nhóm HaGeZi được chọn qua HTTPS, kiểm tra nội dung rồi thay bản cũ trong `web-feeds/`. Khi bật tự cập nhật, Agent kiểm tra theo giờ và tải lại bản đủ 24 giờ. Nếu tải lỗi, Agent giữ bản hợp lệ trước đó. **Số mục thay đổi theo nguồn và ngày tải.** Tổng số mục của ba nhóm có thể đếm trùng một tên miền. Tệp `domain_categories_200.json` chứa 220 mục cục bộ, tách biệt với các danh sách này.

Khi gặp cảnh báo hoặc chặn, Agent giới hạn tên miền trong sự kiện còn tối đa ba nhãn cuối. Trình duyệt và ứng dụng nền đều có thể sinh truy vấn. Một sự kiện DNS không đủ để suy ra trang cụ thể mà trẻ đã đọc. Xem [hướng dẫn kiểm tra bằng tên miền giả lập](../README.md#bảo-vệ-web-thông-minh) và [phạm vi dữ liệu](PRIVACY.md).

### 2.6. Đồng bộ sự kiện và báo cáo

```mermaid
sequenceDiagram
    participant L as SQLite trên máy trẻ
    participant A as Agent
    participant S as API sự kiện
    participant D as SQLite trung tâm
    A->>L: Ghi sự kiện vào hàng đợi
    A->>L: Đọc tối đa 50 dòng đang chờ
    L-->>A: ID cục bộ và nội dung
    A->>S: Heartbeat gồm lô sự kiện, thời gian và phiên bản
    alt Server chấp nhận
        S->>D: Bỏ khóa trùng, cập nhật thiết bị, ghi giao dịch
        S-->>A: HTTP 200 và trạng thái chính sách
        A->>L: Xóa đúng ID của lô đã gửi
    else Lỗi mạng hoặc Server từ chối
        A->>L: Giữ lô đã lưu để gửi lại
    end
```

- `pop_pending_events()` chỉ đọc. [events.py](../ogk-server/api/events.py) loại trùng theo `idempotency_key` trong lô và qua ràng buộc duy nhất tại DB. Điều này hữu ích khi Server đã ghi dữ liệu nhưng phản hồi thất lạc. Sự kiện thiếu khóa không có cùng bảo đảm.
- Mẫu `HEARTBEAT_USAGE` được tạo tại thời điểm gửi nếu có ứng dụng đang hoạt động và phiên người dùng hợp lệ. Mẫu được thêm trực tiếp vào gói tin. Hàng đợi chỉ khôi phục các sự kiện đã ghi xuống đĩa. Biểu đồ từng ứng dụng có thể thiếu khoảng thời gian mất mạng.
- [Dashboard](../ogk-server/web/routes.py) lấy `devices.used_minutes_today` từ nhịp gần nhất. [Báo cáo](../ogk-server/api/reports.py) cộng thời lượng sự kiện theo ngày. Riêng hôm nay, báo cáo chọn giá trị lớn hơn giữa số phút từ sự kiện và số phút thiết bị gửi. Khoảng tuần gồm bốn nhóm bảy ngày liên tiếp. Tệp CSV dùng cùng hàm tổng hợp.
- Tray gọi `GET_TRANSPARENCY_INFO` để xem thông tin cục bộ. Với `GET_NT5_SERVER_DATA`, [ipc_server.py](../ogk-agent/service/ipc_server.py) dùng thông tin xác thực thiết bị lấy báo cáo và nhật ký. Server giới hạn quyền đọc theo máy.

<a id="du-lieu"></a>

## 3. Dữ liệu nằm ở đâu

### SQLite trên Server

[core/database.py](../ogk-server/core/database.py) tạo engine, bật WAL và khóa ngoại cho SQLite, cung cấp phiên DB cho yêu cầu và bổ sung các cột tương thích khi khởi động. Đường dẫn mặc định là `./ogk_central.db` tính từ **thư mục chạy lệnh**. Nếu chạy theo README, tệp nằm trong `ogk-server/`.

```mermaid
erDiagram
    parents ||--o{ devices : "sở hữu"
    devices ||--o| policies : "có chính sách"
    devices ||--o{ events : "phát sinh"
    devices ||--o{ access_requests : "gửi yêu cầu"
    devices o|--o{ audit_logs : "liên quan"
```

| Bảng | Nội dung và cách sử dụng |
| --- | --- |
| [parents](../ogk-server/models/parent.py) | Tên đăng nhập duy nhất, mật khẩu đã băm và tên hiển thị. Một phụ huynh có thể sở hữu nhiều máy. |
| [devices](../ogk-server/models/device.py) | `parent_id` xác định chủ sở hữu. `child_id` nhóm các máy của cùng trẻ trong một gia đình. Khi không có ID chỉ định, bước ghép có thể tái sử dụng ID theo tên trẻ. Không có bảng `children` riêng. Thiết bị còn chứa trạng thái ghép, token đã băm, nhịp cuối, số phút và `feed_status_json`. |
| [policies](../ogk-server/models/policy.py) | `device_id` duy nhất, phiên bản, hạn mức, phút cộng, lịch cấm, khóa khẩn, luật ứng dụng, DNS và `web_filter_json`. Hai máy cùng `child_id` có thể có quy tắc khác nhau. |
| [events](../ogk-server/models/event.py) | Sự kiện của máy gồm loại, đích, lý do, thời lượng, thời điểm và khóa chống trùng. Dùng để lập báo cáo và liệt kê lượt lọc gần đây. |
| [access_requests](../ogk-server/models/access_request.py) | Yêu cầu của trẻ, số phút hoặc đích cần mở, lý do, trạng thái và phản hồi của phụ huynh. |
| [audit_logs](../ogk-server/models/audit_log.py) | Ai làm gì, khi nào, IP, chi tiết và giá trị trước/sau nếu có. Một số thao tác tài khoản không gắn `device_id`. |

**Phạm vi xóa.** Khi xử lý heartbeat, Server xóa các dòng `events` quá 90 ngày. Việc dọn này phụ thuộc vào việc nhận heartbeat và chỉ áp dụng cho bảng sự kiện. Thao tác `purge` xóa sự kiện của máy đã chọn rồi thử gửi `PURGE_CACHE`. Nếu Agent đang mất kết nối, sự kiện còn chờ trên máy có thể được gửi lại. Tài khoản, yêu cầu và nhật ký kiểm toán có vòng đời riêng.

### Trên máy trẻ

[service/config.py](../ogk-agent/service/config.py) lấy `OGK_AGENT_DATA_DIR`, mặc định `./agent_data`. [Trình cài đặt](../ogk-agent/installer/install_service.bat) đặt thư mục dịch vụ là `C:\ProgramData\OpenGuardKids`. CLI, Agent và Tray cần tìm thấy đúng dữ liệu của cùng lượt ghép nối.

| Vị trí | Vai trò | Khi khởi động lại |
| --- | --- | --- |
| `agent_cache.db` → `cached_policy` | Một dòng `id = 1` lưu phiên bản và JSON chính sách gần nhất. | Agent kiểm tra chữ ký nếu có. Bản có chữ ký sai bị từ chối. |
| `agent_cache.db` → `offline_events_queue` | ID tự tăng, JSON sự kiện và thời điểm tạo. | Tiếp tục gửi lô đang chờ. |
| `agent_cache.db` → `daily_usage_state` | Ngày cục bộ và số giây đã dùng. | Phục hồi bộ đếm theo ngày hiện tại. |
| `agent_config.json` và `agent_master.key` | Địa chỉ Server, ID, đường dẫn chứng chỉ, token đã mã hóa và khóa AES. Có hỗ trợ bọc khóa bằng DPAPI trên Windows. | Cần quyền đọc phù hợp để dùng lại thông tin ghép nối. |
| `ipc_token.txt` | Token xác thực giao tiếp giữa hai tiến trình trên cùng máy. | Tray đọc token để gọi IPC. |
| `web-feeds/` | Danh sách đã tải hợp lệ theo nhóm. | Có thể áp dụng lại khi không truy cập được CDN. |

Các tệp `.db-wal` và `.db-shm` có thể thuộc một phiên SQLite đang chạy. Không đưa cơ sở dữ liệu thật, token, tệp khóa, chứng chỉ cá nhân hoặc dữ liệu của trẻ vào Git. Khi sao lưu, dùng cơ chế sao lưu SQLite hoặc dừng tiến trình và kiểm tra trạng thái WAL trước.

<a id="api"></a>

## 4. Điểm vào và quyền truy cập

[main.py](../ogk-server/main.py) ghép tiền tố với đường dẫn của từng router. Bảng dưới liệt kê 23 thao tác HTTP của ứng dụng và một kết nối WebSocket. Có thể tra cấu trúc yêu cầu và phản hồi HTTP ở `/docs` khi chạy Server.

**Phụ huynh** trong các bảng chỉ tài khoản đã xác thực và có quyền trên đối tượng được chọn. **Thiết bị** là Agent đã ghép nối có token hợp lệ. **Quyền đọc** do [deps.py](../ogk-server/api/deps.py) kiểm tra theo vai trò và phạm vi thiết bị. Phụ huynh đọc máy thuộc tài khoản, `child-view` chỉ đọc máy của mình, `admin` có phạm vi rộng hơn ở các API hỗ trợ. Quyền đọc báo cáo không tự cấp quyền sửa chính sách.

### Tài khoản và thiết bị

| Điểm vào | Ai gọi | Kết quả chính |
| --- | --- | --- |
| `POST /auth/register` | Người đăng ký | Tạo tài khoản có mật khẩu đã băm. |
| `POST /auth/login` | Người đăng nhập | Xác minh mật khẩu, tạo phiên và cookie. |
| `POST /auth/logout` | Người kết thúc phiên | Thu hồi token được gửi và xóa cookie phiên. |
| `GET /auth/me` | Chủ phiên | Đọc thông tin xác thực và vai trò. |
| `POST /auth/child-view-token` | Thiết bị | Cấp JWT chỉ đọc gắn với một máy. |
| `POST /auth/verify-uninstall` | Công cụ gỡ dịch vụ | Xác minh mật khẩu, kiểm tra quyền khi có ID máy, thu hồi quyền và ghi nhật ký theo yêu cầu. |
| `POST /enroll/create-code` | Phụ huynh | Tạo thiết bị chờ ghép và mã tạm thời. |
| `POST /enroll/verify` | CLI có mã ghép | Đổi mã hợp lệ lấy thông tin ghép nối. |
| `POST /enroll/refresh` | Agent có refresh token | Cấp lại access token sau khi đối chiếu thiết bị. |
| `POST /enroll/{device_id}/revoke` | Phụ huynh | Thu hồi thông tin xác thực của máy. |

### Chính sách, sự kiện và điều khiển

| Điểm vào | Ai gọi | Kết quả chính |
| --- | --- | --- |
| `GET /policy/{device_id}` | Phụ huynh hoặc thiết bị tương ứng | Đọc chính sách có chữ ký. |
| `PUT /policy/{device_id}` | Phụ huynh | Cập nhật trường gửi lên, tăng phiên bản và báo Agent tải lại. |
| `POST /events/heartbeat` | Thiết bị | Gửi số phút, lô sự kiện và thống kê bộ lọc. Nhận thời gian Server, chính sách nếu cần. |
| `GET /events/{device_id}` | Phụ huynh | Đọc lịch sử phân trang. `web_only=true` lọc hoạt động bảo vệ web. |
| `DELETE /events/{device_id}/purge` | Phụ huynh | Xóa sự kiện của máy và thử gửi lệnh dọn hàng đợi. |
| `WS /commands/ws/{device_id}` | Thiết bị | Giữ kênh nhận lệnh từ Server. |
| `POST /commands/{device_id}/emergency-lock` | Phụ huynh | Đặt cờ `lock`, phát `LOCK_NOW` hoặc `UNLOCK_NOW`. |
| `POST /commands/{device_id}/add-time` | Phụ huynh | Cộng phút rồi phát `ADD_TIME`. |
| `POST /commands/{device_id}/request-access` | Thiết bị | Tạo yêu cầu xin thêm thời gian hoặc mở đích. |
| `GET /commands/requests` | Phụ huynh | Liệt kê yêu cầu thuộc tài khoản. |
| `POST /commands/requests/{request_id}/decide` | Phụ huynh | Duyệt hoặc từ chối yêu cầu và gửi phản hồi. |

### Báo cáo và nhật ký

| Điểm vào | Ai gọi | Kết quả chính |
| --- | --- | --- |
| `GET /reports/{device_id}/summary` | Quyền đọc | Tổng hợp 1–90 ngày, mặc định 7 ngày, các tuần gần nhất và Top 10. |
| `GET /reports/{device_id}/export.csv` | Quyền đọc | Tải báo cáo CSV có BOM để hiển thị tiếng Việt. |
| `GET /audit` | Quyền đọc | Lọc và phân trang lịch sử thao tác theo phạm vi được phép. |

### Sáu trang HTML

| Trang | Mẫu Jinja2 | Nguồn dữ liệu và thao tác |
| --- | --- | --- |
| `GET /login` | [login.html](../ogk-server/web/templates/login.html) | Đăng nhập hoặc đăng ký. |
| `GET /` | [dashboard.html](../ogk-server/web/templates/dashboard.html) | Thẻ thiết bị, yêu cầu đang chờ, mã ghép, khóa và cộng giờ. |
| `GET /policy-editor` | [policy_editor.html](../ogk-server/web/templates/policy_editor.html) | Chọn thiết bị, tải và lưu quy tắc, kiểm tra hoạt động bộ lọc. |
| `GET /requests-view` | [requests.html](../ogk-server/web/templates/requests.html) | Đọc yêu cầu, duyệt hoặc từ chối và gửi lời nhắn. |
| `GET /reports-view` | [reports.html](../ogk-server/web/templates/reports.html) | Chọn thời gian, xem biểu đồ và tải CSV. |
| `GET /audit-view` | [audit_log.html](../ogk-server/web/templates/audit_log.html) | Tra cứu lịch sử thay đổi. |

Các tài nguyên trong `web/static/` được phục vụ tại `/static` từ chính Server. Font, ảnh và thư viện giao diện dùng được khi máy truy cập được Server trong mạng nội bộ, kể cả khi mất Internet. Việc đăng nhập, tải báo cáo mới và lưu quy tắc vẫn cần kết nối tới Server.

<a id="van-hanh"></a>

## 5. Vận hành và chẩn đoán

### Cấu hình cần đối chiếu

| Biến | Thành phần đọc | Giá trị hoặc hành vi khi bỏ trống |
| --- | --- | --- |
| `OGK_HOST`, `OGK_PORT` | Server | `0.0.0.0` và `8443`. Hướng dẫn demo đặt riêng `127.0.0.1`. |
| `OGK_DB_URL` | Server và seed | `sqlite:///./ogk_central.db`. Cùng thư mục chạy và cùng biến để đọc chung dữ liệu. |
| `OGK_SSL_CERT`, `OGK_SSL_KEY` | Server | `../certs/server.crt` và `../certs/server.key`. Thiếu một tệp, nhánh chạy `main.py` chuyển sang HTTP. |
| `OGK_ENV`, `OGK_JWT_SECRET` | Server | Ở chế độ phát triển, khóa thiếu hoặc yếu có thể bị thay bằng khóa tạm. Chế độ `production` yêu cầu khóa phù hợp, tối thiểu 32 ký tự. |
| `OGK_COOKIE_SECURE`, `OGK_ADMIN_USERNAMES` | Server | Mặc định cookie cần HTTPS. Tài khoản quản trị lấy từ danh sách tên cách nhau bằng dấu phẩy. |
| `OGK_AGENT_DATA_DIR`, `OGK_SERVER_CERT` | Agent | `./agent_data` và `../certs/server.crt`. Ưu tiên kiểm tra cả đường dẫn chứng chỉ mà CLI đã ghi lúc ghép. |
| `OGK_POLICY_HMAC_SECRET` | Agent | Nếu cấu hình ghép có `policy_hmac_secret` thì dùng trước. Sau đó mới xét biến này, `OGK_JWT_SECRET` và khóa dự phòng trong mã Agent. |
| `OGK_DNS_PORT` | Agent | `53`. Kiểm tra log để biết cổng thực tế. |

**Giới hạn cần xử lý trước khi triển khai trên máy thật**

- Server đang dùng chung khóa JWT và HMAC chính sách. Máy có khóa xác minh HMAC cũng có khả năng tạo chữ ký. Nên tách khóa phiên khỏi cơ chế ký chính sách, ưu tiên mô hình Server giữ khóa riêng và Agent chỉ giữ khóa công khai. Không tái sử dụng khóa demo cho dữ liệu thật.
- Một số đường gọi của CLI và Agent bỏ xác minh TLS nếu thiếu tệp chứng chỉ. Cần kiểm tra đường dẫn, tên máy và độ tin cậy của chứng chỉ. Trong môi trường sử dụng thật nên yêu cầu kết nối thất bại khi không thể xác minh.
- Khi nạp SQLite, Agent còn chấp nhận bản lưu không có chữ ký để hỗ trợ dữ liệu cũ và cập nhật cục bộ. Cần giới hạn quyền ghi vào thư mục dữ liệu. Việc kiểm tra chữ ký chính sách đồng bộ không bảo vệ mọi tệp trên ổ đĩa.
- [Cấu hình phiên](../ogk-server/core/config.py) mặc định 12 giờ cho web và 60 phút cho `child-view`. [Bộ bảo mật](../ogk-server/core/security.py) áp dụng khóa tạm 15 phút sau 5 lần sai. Thao tác ghi dùng cookie được kiểm tra CSRF. Kết nối WebSocket, giới hạn tần suất và một số trạng thái phiên nằm trong bộ nhớ một tiến trình. Trước khi chạy nhiều worker cần thiết kế cách chia sẻ các trạng thái này.
- Khi ghi nhận lần đồng bộ gần nhất đã quá 7 ngày, Agent chuyển sang hạn mức dự phòng và bỏ qua một số quy tắc như lịch cấm và quét ứng dụng. Mốc `last_server_sync_at` nằm trong bộ nhớ tiến trình. Không nên suy ra thời gian mất mạng chính xác qua nhiều lần khởi động lại từ biến này.

### Khi kết quả khác dự kiến

| Hiện tượng | Cách đối chiếu theo thứ tự |
| --- | --- |
| Vừa chạy seed nhưng không thấy thiết bị | So sánh thư mục chạy, `OGK_DB_URL` và tài khoản đăng nhập giữa seed và Server. |
| Lưu quy tắc thành công nhưng máy vẫn dùng bản cũ | Kiểm tra ID máy, thời điểm heartbeat, phiên bản trong phản hồi, log xác minh chữ ký và đường dẫn `agent_cache.db`. |
| Thẻ báo ngoại tuyến dù có dữ liệu mới | Xem riêng thời điểm heartbeat và trạng thái WebSocket. Client chờ 2 giây khi nối lại, tăng dần đến tối đa 30 giây giữa các lần thử lỗi. |
| Tray không có số phút | Đối chiếu thư mục dữ liệu, quyền đọc `ipc_token.txt`, cổng IPC và tiến trình Agent. |
| Bộ lọc có số mục nhưng trang vẫn mở | Kiểm tra cổng đang nghe, hỏi trực tiếp Proxy bằng tên miền giả lập trong README, rồi kiểm tra DNS mà ứng dụng thực sự sử dụng và ngoại lệ của tên miền. |
| Báo cáo chênh với thẻ hôm nay | So sánh thời điểm làm mới, số phút ở heartbeat và tổng thời lượng sự kiện. Kiểm tra ranh giới ngày giữa giờ máy trẻ và thời gian Server. |

### Chọn bài kiểm tra khi sửa mã

| Khu vực thay đổi | Bộ kiểm tra phù hợp |
| --- | --- |
| Đếm giờ, xử lý tiến trình, IPC, chữ ký, đồng bộ | [Giai đoạn 2](../ogk-agent/test_stage2_local.py) với `--no-gui` trên máy làm việc, [giai đoạn 3](../tests/test_stage3_sync.py) |
| Lệnh khẩn và phản hồi yêu cầu | [Giai đoạn 4](../tests/test_stage4_realtime.py) |
| Xác thực, phân quyền, báo cáo và seed | [Kiểm thử bảo mật](../tests/test_stage5_minh.py) và [kiểm thử báo cáo](../tests/test_stage5_quan.py) |
| DNS, danh sách và chính sách web | [Lọc cục bộ](../tests/test_web_filter.py) và [đồng bộ xuyên suốt](../tests/test_web_policy_sync.py) |

Khi thêm trường chính sách, kiểm tra lần lượt schema dùng chung, cột lưu trữ và nâng cấp DB, phần đọc/ghi chính sách, chữ ký, Agent, biểu mẫu và kiểm thử. Khi thêm tệp hoặc tuyến API, cập nhật [danh mục](DANH_MUC_TEP.md) và bảng điểm vào ở trên.
