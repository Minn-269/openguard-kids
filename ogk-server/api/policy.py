"""
FILE: ogk-server/api/policy.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 2
MỤC TIÊU: Đọc và cập nhật chính sách quản lý thiết bị (Quota ngày, Lịch tuần, App Blacklist/Whitelist, DNS Filtering).
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from core.database import get_db

router = APIRouter()


@router.get("/{device_id}")
def get_device_policy(device_id: int, db: Session = Depends(get_db)):
    """Trả về chính sách hiện tại của thiết bị."""
    # TODO [SV1 - Tuần 2]: Truy vấn bảng `Policy` theo `device_id` và chuyển sang `PolicyPayload`.
    return {"device_id": device_id, "message": "TODO: SV1 trả về PolicyPayload"}


@router.put("/{device_id}")
async def update_device_policy(device_id: int, db: Session = Depends(get_db)):
    """
    TODO [SV1 & SV2 - Tuần 2 & 3]: Phụ huynh cập nhật chính sách từ Web Dashboard.
    Các bước thực hiện:
      1. Tăng `policy.version += 1` mỗi khi phụ huynh lưu thay đổi.
      2. Lưu Quota ngày thường/cuối tuần, khung giờ cấm trong tuần, danh sách .exe và tên miền.
      3. Gọi `audit_service.log_action(...)` để lưu vết vào `audit_logs` (đảm bảo tính minh bạch với trẻ).
      4. Gọi `ws_manager.send_command(device_id, CMD_RELOAD_POLICY, ...)` để đẩy chính sách nóng xuống Agent ngay lập tức!
    """
    return {"device_id": device_id, "message": "TODO: SV1 cập nhật chính sách & đẩy thông báo WebSocket"}
