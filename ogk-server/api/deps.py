"""
FILE: ogk-server/api/deps.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 1
MỤC TIÊU: Các hàm Dependency kiểm tra quyền truy cập của Phụ huynh (JWT) và của Máy trẻ (Agent Token).
"""
from fastapi import Depends, HTTPException, Header, Cookie, status
from sqlalchemy.orm import Session
from core.database import get_db
from models.parent import Parent
from models.device import Device


def get_current_parent(
    authorization: str = Header(default=None),
    access_token: str = Cookie(default=None),
    db: Session = Depends(get_db),
) -> Parent:
    """
    TODO [SV1 - Tuần 1]: Xác thực phiên đăng nhập của phụ huynh qua Header Bearer hoặc Cookie.
    Các bước thực hiện:
      1. Trích xuất chuỗi JWT từ `authorization` (dạng "Bearer <token>") hoặc từ cookie `access_token`.
      2. Gọi `decode_parent_jwt(token)` trong `core.security`.
      3. Truy vấn bảng `Parent` theo `parent_id` trong payload; nếu không tồn tại, trả lỗi HTTP 401.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    raise NotImplementedError("SV1 cần hoàn thiện dependency get_current_parent")


def get_authenticated_device(
    x_agent_token: str = Header(..., description="Token riêng của từng OGK-Agent"),
    x_device_id: int = Header(..., description="ID thiết bị của trẻ"),
    db: Session = Depends(get_db),
) -> Device:
    """
    TODO [SV1 - Tuần 1]: Xác thực OGK-Agent mỗi khi gửi Heartbeat hoặc yêu cầu xin thêm giờ.
    Các bước thực hiện:
      1. Tìm bản ghi `Device` theo `x_device_id` trong DB.
      2. Kiểm tra `device.is_enrolled == True` và dùng `verify_password(x_agent_token, device.agent_token_hash)`.
      3. Nếu sai token, trả về HTTP 403 Forbidden. Nếu đúng, trả về đối tượng `device`.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    raise NotImplementedError("SV1 cần hoàn thiện dependency get_authenticated_device")
