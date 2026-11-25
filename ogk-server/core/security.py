"""
FILE: ogk-server/core/security.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 1 & Giai đoạn 5 (Chuẩn hóa Bảo mật F5)
MỤC TIÊU:
  - Băm mật khẩu phụ huynh bằng thuật toán `scrypt` (memory-hard, đúng chuẩn F5 & không bị
    giới hạn 72 byte như bcrypt) kèm kiểm tra độ dài tối thiểu 10 ký tự.
  - Phát hành và xác thực JWT phiên 12 giờ có trường `jti` (JWT ID) và `role` (`parent`, `child-view`, `admin`).
  - Duy trì danh sách thu hồi phiên phía máy chủ (Token Blacklist) để `/auth/logout` hủy phiên thật sự.
  - Sinh mã chống CSRF, mã ghép nối thiết bị và khóa xác thực Agent.
"""
from datetime import datetime, timedelta, timezone
import secrets
import threading
import time
from typing import Dict, Optional
import uuid

from jose import JWTError, jwt
from passlib.context import CryptContext

from core.config import settings

# Sử dụng scrypt chuẩn OpenSSL (hashlib.scrypt qua passlib):
# N = 2^15 = 32768, r = 8, p = 1 (~32 MB RAM chống dò mật khẩu GPU/ASIC)
pwd_context = CryptContext(
    schemes=["scrypt"],
    deprecated="auto",
    scrypt__default_rounds=15,
)

# Bộ nhớ thu hồi phiên phía máy chủ (Server-side JWT Blacklist): {jti: expire_unix_timestamp}
_revoked_tokens: Dict[str, float] = {}
_revoked_tokens_lock = threading.Lock()


def validate_password_strength(plain_password: str) -> None:
    """
    Kiểm tra độ mạnh mật khẩu theo chuẩn F5 (Trang 8 PDF):
      - Phải là chuỗi ký tự không rỗng (không chỉ toàn khoảng trắng).
      - Độ dài tối thiểu `settings.MIN_PASSWORD_LENGTH` (10 ký tự).
    Ném `ValueError` kèm thông báo tiếng Việt rõ ràng nếu không đạt yêu cầu.
    """
    if not isinstance(plain_password, str) or not plain_password.strip():
        raise ValueError("Mật khẩu không được để trống.")
    if len(plain_password) < settings.MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Mật khẩu phải có ít nhất {settings.MIN_PASSWORD_LENGTH} ký tự theo chuẩn bảo mật F5."
        )


def hash_password(plain_password: str) -> str:
    """Băm mật khẩu phụ huynh hoặc token thiết bị bằng thuật toán memory-hard `scrypt`."""
    if not isinstance(plain_password, str) or not plain_password:
        raise ValueError("Giá trị cần băm không được để trống.")
    return pwd_context.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Kiểm tra mật khẩu nhập vào với chuỗi băm `scrypt` trong DB (an toàn với hash lỗi định dạng)."""
    if not plain_password or not hashed_password:
        return False
    try:
        return bool(pwd_context.verify(plain_password, hashed_password))
    except (ValueError, TypeError):
        return False


def _prune_expired_revocations(now_ts: Optional[float] = None) -> None:
    """Dọn bỏ các `jti` đã tự hết hạn khỏi bộ nhớ thu hồi để tránh rò rỉ RAM."""
    current = time.time() if now_ts is None else now_ts
    expired_keys = [jti for jti, exp_ts in _revoked_tokens.items() if exp_ts <= current]
    for jti in expired_keys:
        _revoked_tokens.pop(jti, None)


def revoke_jwt_token(token: str) -> bool:
    """
    Thu hồi (hủy hiệu lực) một JWT phía máy chủ khi phụ huynh gọi `/auth/logout`.
    Lưu `jti` kèm mốc hết hạn `exp` vào `_revoked_tokens` cho tới khi token tự hết hạn.
    """
    if not token:
        return False
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except JWTError:
        return False

    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti.strip():
        return False

    raw_exp = payload.get("exp")
    if isinstance(raw_exp, (int, float)):
        exp_ts = float(raw_exp)
    else:
        exp_ts = time.time() + (settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)

    with _revoked_tokens_lock:
        _prune_expired_revocations()
        _revoked_tokens[jti] = exp_ts
    return True


def is_token_revoked(jti: Optional[str]) -> bool:
    """Kiểm tra `jti` của JWT đã bị hủy phiên phía máy chủ (đã logout) hay chưa."""
    if not jti:
        return False
    with _revoked_tokens_lock:
        _prune_expired_revocations()
        return jti in _revoked_tokens


def clear_revoked_tokens() -> None:
    """Xóa sạch bộ nhớ thu hồi token (chỉ dùng trong kiểm thử tự động)."""
    with _revoked_tokens_lock:
        _revoked_tokens.clear()


def create_parent_jwt(
    parent_id: int,
    username: str,
    role: str = "parent",
    expires_delta: Optional[timedelta] = None,
) -> str:
    """
    Tạo JWT Token cho phiên đăng nhập Web của phụ huynh hoặc quản trị viên:
      - Hạn mặc định 12 giờ (`settings.ACCESS_TOKEN_EXPIRE_MINUTES = 720`).
      - Gắn `jti` (UUID4) duy nhất phục vụ thu hồi phiên phía máy chủ khi đăng xuất.
      - Gắn `role` (`parent` hoặc `admin`) phục vụ phân quyền RBAC 3 vai trò.
    """
    now = datetime.now(timezone.utc)
    ttl = (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload = {
        "sub": str(parent_id),
        "username": username,
        "role": role,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def create_child_view_jwt(
    device_id: int,
    child_name: str = "",
    expires_delta: Optional[timedelta] = None,
) -> str:
    """
    Tạo JWT chỉ đọc cho vai trò `child-view` (gắn cố định với `device_id`),
    dùng để máy trẻ xem báo cáo và Audit Log của chính mình theo Nguyên tắc NT5.
    """
    now = datetime.now(timezone.utc)
    ttl = (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.CHILD_VIEW_TOKEN_EXPIRE_MINUTES)
    )
    payload = {
        "sub": f"device:{device_id}",
        "device_id": int(device_id),
        "username": child_name.strip() or f"ChildDevice:{device_id}",
        "role": "child-view",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_parent_jwt(token: str) -> Optional[dict]:
    """
    Giải mã và kiểm tra toàn diện chữ ký, thời hạn và trạng thái thu hồi của JWT Token.
    Trả về `None` nếu token giả mạo, hết hạn hoặc đã bị hủy phiên qua `/auth/logout`.
    """
    if not token:
        return None
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except JWTError:
        return None

    jti = payload.get("jti")
    if isinstance(jti, str) and is_token_revoked(jti):
        return None
    return payload


def generate_csrf_token() -> str:
    """Sinh chuỗi ngẫu nhiên 256-bit chống tấn công CSRF (Double-Submit Cookie)."""
    return secrets.token_urlsafe(32)


def generate_enrollment_code(length: int = 6) -> str:
    """Sinh mã ghép nối thiết bị gồm `length` ký tự in hoa/số dễ đọc (tránh O/0/I/1)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(int(length)))


def generate_agent_token() -> str:
    """Sinh khóa xác thực dài hạn (256-bit) cấp riêng cho từng OGK-Agent sau khi ghép nối."""
    return secrets.token_urlsafe(32)
