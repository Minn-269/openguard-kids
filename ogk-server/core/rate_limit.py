"""
FILE: ogk-server/core/rate_limit.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 1 & Tuần 4
MỤC TIÊU: Giới hạn tần suất gọi API (Rate Limit) để chống brute-force mật khẩu và chống quá tải Server.
"""
import time
from collections import defaultdict
from fastapi import Request, HTTPException, status

# Bộ nhớ đệm lưu thời điểm gọi request theo địa chỉ IP: {ip: [timestamp1, timestamp2, ...]}
_request_history = defaultdict(list)


def check_rate_limit(request: Request, max_requests: int = 10, window_seconds: int = 60):
    """
    TODO [SV1 - Tuần 4]: Thực thi thuật toán Sliding Window Rate Limiter.
    Yêu cầu cần làm (Mục 4.1.1 & Mục 5 trong Đặc tả):
      - Chống tấn công dò mật khẩu (brute-force) ở API `/auth/login` và `/enroll/verify` (VD: tối đa 5 lần / 60 giây).
      - Chống quá tải ở các API lấy danh sách sự kiện/báo cáo.
    Các bước thực hiện:
      1. Lấy IP của client từ `request.client.host`.
      2. Lọc bỏ các timestamp trong `_request_history[client_ip]` đã cũ hơn `now - window_seconds`.
      3. Nếu số lượng request còn lại trong cửa sổ >= `max_requests`, ném ngoại lệ:
         `raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Quá nhiều yêu cầu, vui lòng thử lại sau.")`
      4. Nếu hợp lệ, thêm `now` vào danh sách lịch sử của IP đó.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    client_ip = request.client.host if request and request.client else "unknown"
    now = time.monotonic()
    cutoff = now - window_seconds

    history = [ts for ts in _request_history[client_ip] if ts > cutoff]
    _request_history[client_ip] = history

    if len(history) >= max_requests:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Quá nhiều yêu cầu, vui lòng thử lại sau.",
        )

    _request_history[client_ip].append(now)
