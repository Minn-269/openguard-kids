# Báo Cáo Rà Soát & Sửa Lỗi Tối Thiểu (Giai Đoạn 1 & Giai Đoạn 2)

> [!IMPORTANT]
> Toàn bộ các chỉnh sửa dưới đây chỉ vá đúng dòng gây lỗi (**surgical patch**), giữ nguyên 100% cấu trúc, tên biến và thuật toán của **Minh Nhật** và **Quang Minh**.

---

## 1. Bảng Tổng Hợp Các Lỗi & Bản Vá

| STT | Giai đoạn | File | Thành viên phụ trách | Mô tả lỗi | Dòng sửa tối thiểu |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | Giai đoạn 1 | [enroll.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-server/api/enroll.py#L8-L99) | Minh Nhật | Quên import `status` ở dòng 8 nhưng dùng `status.HTTP_400_BAD_REQUEST` ở dòng 94 (gây lỗi `NameError` HTTP 500 khi nhập mã sai hoặc dùng lại mã lần 2); thiếu gọi `check_rate_limit` ở `/enroll/verify`. | Thêm `Request, status` vào dòng import và 1 dòng `check_rate_limit(...)`. |
| **2** | Giai đoạn 1 | [requirements.txt](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-server/requirements.txt#L6-L7) | Nhóm (Server) | `passlib[bcrypt]>=1.7.4` xung đột với `bcrypt>=4.1.0` (văng `ValueError: password cannot be longer than 72 bytes` khi gọi `hash_password`). | Thêm 1 dòng `bcrypt==4.0.1`. |
| **3** | Giai đoạn 1 | [enroll_cli.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-agent/installer/enroll_cli.py#L6-L11) | Minh Nhật | Dòng 6–11 bị lặp 2 lần `import argparse` và `import socket`. | Xóa 2 dòng import trùng lặp. |
| **4** | Giai đoạn 2 | [app_controller.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-agent/service/app_controller.py#L77-L80) | Quang Minh | Dòng 80 truyền `raw_name` (chưa chuẩn hóa chữ thường) vào `self.on_app_blocked(...)`. | Đổi `raw_name` $\rightarrow$ `exe_name` (1 từ). |
| **5** | Giai đoạn 2 | [policy_enforcer.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-agent/service/policy_enforcer.py#L20-L25) | Quang Minh | 1) `__init__` chưa nạp lại số giây đã dùng từ `local_cache.load_daily_usage` khi `counter.used_seconds_today == 0`.<br>2) Đã khai báo `self._warned_thresholds` nhưng chưa đánh dấu các mốc cảnh báo sớm `15` phút và `5` phút trong `enforce_cycle()`. | Thêm 2 dòng nạp `load_daily_usage` ở `__init__` và 5 dòng kiểm tra mốc `(15, 5)` ở `enforce_cycle()`. |

---

## 2. Chi Tiết Từng Chỗ Đã Sửa (Before / After Diff)

### 2.1. File [ogk-server/api/enroll.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-server/api/enroll.py)
```diff
 from pydantic import BaseModel
 from sqlalchemy.orm import Session
-from fastapi import APIRouter, Depends, HTTPException
+from fastapi import APIRouter, Depends, HTTPException, Request, status
 from api.deps import get_current_parent
 from core.database import get_db
+from core.rate_limit import check_rate_limit
```
```diff
 @router.post("/verify")
 def verify_enrollment_code_endpoint(
     payload: VerifyEnrollRequest,
+    request: Request,
     db: Session = Depends(get_db),
 ):
     ...
+    check_rate_limit(request, max_requests=5, window_seconds=60)
     code = payload.enrollment_code.strip().upper()
```

### 2.2. File [ogk-server/requirements.txt](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-server/requirements.txt)
```diff
 python-jose[cryptography]>=3.3.0
 passlib[bcrypt]>=1.7.4
+bcrypt==4.0.1
 slowapi>=0.1.9
```

### 2.3. File [ogk-agent/installer/enroll_cli.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-agent/installer/enroll_cli.py)
```diff
 import argparse
-import socket
-import argparse
 import json
 import os
 import socket
```

### 2.4. File [ogk-agent/service/app_controller.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-agent/service/app_controller.py)
```diff
                     if exe_name not in notified_apps:
                         notified_apps.add(exe_name)
                         if self.on_app_blocked:
-                            self.on_app_blocked(raw_name, block_reason)
+                            self.on_app_blocked(exe_name, block_reason)
```

### 2.5. File [ogk-agent/service/policy_enforcer.py](file:///D:/D%E1%BB%93%20%C3%A1n%20h%E1%BB%8Dc%20t%E1%BA%ADp%202627%20HK1/openguard-kids/ogk-agent/service/policy_enforcer.py)
```diff
+import logging
 from datetime import datetime
 from typing import Dict, Any, List
+
+logger = logging.getLogger("OGKPolicyEnforcer")
```
```diff
         self.recent_blocked_events: List[Dict[str, Any]] = []
         self._warned_thresholds: set = set()
+        self.last_warning_minutes = None
 
+        if self.local_cache and hasattr(self.local_cache, "load_daily_usage") and self.counter.used_seconds_today == 0:
+            self.counter.used_seconds_today = self.local_cache.load_daily_usage(self._current_date_str)
+
         if self.dns_proxy and self.current_policy.get("dns_blacklist"):
```
```diff
+        remaining_minutes = self.get_remaining_minutes_today()
+        for threshold in (15, 5):
+            if 0 < remaining_minutes <= threshold and threshold not in self._warned_thresholds:
+                self._warned_thresholds.add(threshold)
+                self.last_warning_minutes = remaining_minutes
+                logger.warning(f"[CẢNH BÁO] Còn {remaining_minutes} phút sử dụng máy trong hôm nay.")
+
         app_blacklist = self.current_policy.get("app_blacklist", [])
```

> [!NOTE]
> Mỗi mốc 15 phút / 5 phút chỉ cảnh báo **1 lần/ngày** (tập `_warned_thresholds` được xóa khi sang ngày mới — logic sẵn có của Quang Minh). Biến `last_warning_minutes` để Tray UI (Giai đoạn 3) đọc qua IPC và hiện popup cho trẻ.

---

## 3. Các Điểm Lưu Ý (Không Sửa – Ngoài Phạm Vi Lỗi)
- `rate_limit.py` đếm chung theo IP cho mọi endpoint, nên `/auth/login` và `/enroll/verify` dùng chung hạn mức 5 lần/60 giây trên cùng 1 IP. Chấp nhận được ở Giai đoạn 1–2.
- Có 1 file trùng `phan_cong_chi_tiet_giai_doan_2 (1).md` ở thư mục gốc repo (do commit `776aeb4`) – không phải code nên giữ nguyên, nhóm tự quyết định xóa.

---

## 4. Kết Quả Kiểm Thử Sau Khi Vá Lỗi
- **Giai đoạn 1 (`ogk-server` & `enroll_cli`):** Đăng ký $\rightarrow$ Đăng nhập $\rightarrow$ Tạo mã 6 ký tự $\rightarrow$ Ghép nối lần 1 (`HTTP 200`) $\rightarrow$ Thử dùng lại mã lần 2 trả về đúng `HTTP 400 Bad Request` (`{"detail": "Mã ghép nối không hợp lệ hoặc đã được sử dụng"}`).
- **Giai đoạn 2 (`test_stage2_local.py`):** Cả 4/4 bài kiểm thử tự động (`Test 1`, `Test 2`, `Test 3`, `Test 4`) đều đạt **`[PASS]`**.
