"""
FILE: ogk-server/api/events.py
PHỤ TRÁCH: Sinh viên 2 (Heartbeat Sync) & Sinh viên 1 (Pagination) - Tuần 2 & Tuần 4
MỤC TIÊU: Tiếp nhận gói tin Heartbeat mỗi 60 giây từ Agent và truy xuất danh sách sự kiện có phân trang.
"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from core.database import get_db

router = APIRouter()


@router.post("/heartbeat")
def receive_agent_heartbeat(db: Session = Depends(get_db)):
    """
    TODO [SV2 - Tuần 2]: Xử lý gói tin Heartbeat (mỗi 60 giây) từ OGK-Agent gửi lên.
    Kiến thức mạng cốt lõi:
      Heartbeat đóng 3 vai trò trong cùng 1 HTTP Request để tiết kiệm tài nguyên mạng:
        (a) Báo hiệu máy trẻ vẫn đang Online (cập nhật `device.last_heartbeat_at` và `used_minutes_today`).
        (b) Đẩy lô sự kiện (`events_batch`) mà Agent đã gom trong 60s qua (hoặc gom lúc mất mạng) vào bảng `events`.
        (c) So sánh `current_policy_version` của Agent với `policy.version` trên Server:
            - Nếu khớp: trả về `policy_updated = False` (không cần truyền lại toàn bộ JSON policy).
            - Nếu lệch: trả về `policy_updated = True` kèm `latest_policy` để Agent cập nhật Local Cache.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    return {"message": "TODO: SV2 xử lý Heartbeat 60s và đồng bộ Policy"}


@router.get("/{device_id}")
def list_device_events(
    device_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """
    TODO [SV1 - Tuần 4]: Truy vấn lịch sử sự kiện của máy trẻ có áp dụng phân trang (Pagination).
    Yêu cầu cần làm (Mục 3 & Mục 5 trong Đặc tả):
      - Sử dụng `.offset((page - 1) * page_size).limit(page_size)` trong SQLAlchemy.
      - Trả về tổng số bản ghi (`total`), trang hiện tại (`page`), và mảng dữ liệu (`items`).
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    return {"device_id": device_id, "page": page, "items": []}
