"""
FILE: ogk-server/core/security.py
PHỤ TRÁCH: Sinh viên 1 (Backend & DB Lead) - Tuần 1
MỤC TIÊU: Băm mật khẩu phụ huynh, phát hành/xác thực JWT và sinh khóa riêng cho từng Agent.
"""
import secrets
from datetime import datetime, timedelta
from typing import Optional
from jose import jwt, JWTError
from passlib.context import CryptContext
from core.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(plain_password: str) -> str:
    """Băm mật khẩu phụ huynh bằng thuật toán bcrypt."""
    return pwd_context.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Kiểm tra mật khẩu nhập vào với mật khẩu băm trong DB."""
    return pwd_context.verify(plain_password, hashed_password)


def create_parent_jwt(parent_id: int, username: str) -> str:
    """
    TODO [SV1 - Tuần 1]: Tạo JWT Token cho phiên đăng nhập của phụ huynh.
    Các bước thực hiện:
      1. Tạo dictionary `payload` gồm:
         - "sub": str(parent_id)
         - "username": username
         - "exp": thời điểm hết hạn = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
      2. Dùng `jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)` để ký và trả về chuỗi JWT.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    payload = {
        "sub": str(parent_id),
        "username": username,
        "exp": datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    }

    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token


def decode_parent_jwt(token: str) -> Optional[dict]:
    """
    TODO [SV1 - Tuần 1]: Giải mã và kiểm tra chữ ký/thời hạn của JWT Token.
    Các bước thực hiện:
      1. Dùng `jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])`.
      2. Bắt ngoại lệ `JWTError` nếu token giả mạo hoặc hết hạn và trả về `None`.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        return payload
    except JWTError:
        return None


def generate_enrollment_code() -> str:
    """Sinh mã ghép nối (Enrollment Code) ngắn gọn gồm 6 ký tự in hoa/số (VD: 'A8F9K2')."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(6))


def generate_agent_token() -> str:
    """Sinh khóa xác thực dài hạn (256-bit) cấp riêng cho từng OGK-Agent sau khi ghép nối."""
    return secrets.token_urlsafe(32)
