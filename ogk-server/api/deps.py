"""
FILE: ogk-server/api/deps.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 1
MỤC TIÊU: Các hàm Dependency kiểm tra quyền truy cập của Phụ huynh (JWT) và của Máy trẻ (Agent Token).
"""
from fastapi import Depends, HTTPException, Header, Cookie, status
from sqlalchemy.orm import Session
from core.database import get_db
from core.security import decode_parent_jwt, verify_password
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
    credential_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authorization token.",
        headers={"WWW-Authenticate": "Bearer"}
    )

    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif access_token:
        token = access_token.removeprefix("Bearer ").strip()

    if not token:
        raise credential_error

    payload = decode_parent_jwt(token)
    if payload is None or "sub" not in payload:
        raise credential_error

    try:
        parent_id = int(payload["sub"])
    except (TypeError, ValueError):
        raise credential_error

    parent = db.get(Parent, parent_id)
    if parent is None:
        raise credential_error
    return parent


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
    auth_error = HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Unrecognized device."
    )

    device = db.get(Device, x_device_id)

    if (
        device is None
        or not device.is_enrolled
        or not device.agent_token_hash
        or not verify_password(x_agent_token, device.agent_token_hash)
    ):
        raise auth_error
    return device
