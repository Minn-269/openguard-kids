"""
FILE: ogk-server/api/auth.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 1
MỤC TIÊU: Xác thực tài khoản phụ huynh (/auth/register, /auth/login, /auth/logout).
"""
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
from core.database import get_db
from core.rate_limit import check_rate_limit

router = APIRouter()


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
def login_parent(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """
    TODO [SV1 - Tuần 1]: Xử lý đăng nhập cho phụ huynh.
    Các bước thực hiện:
      1. Gọi `check_rate_limit(request, max_requests=5, window_seconds=60)` để chống brute-force.
      2. Tìm `Parent` theo `payload.username`.
      3. Kiểm tra mật khẩu bằng `verify_password(payload.password, parent.password_hash)`.
      4. Phát hành JWT bằng `create_parent_jwt` và ghi vào bảng `AuditLog` sự kiện đăng nhập.
    """
    check_rate_limit(request, max_requests=5, window_seconds=60)
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    return {"message": "TODO: SV1 cài đặt xử lý đăng nhập và trả về JWT"}
