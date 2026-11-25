"""
FILE: ogk-server/api/deps.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 1 & Giai đoạn 5 (Chuẩn hóa Bảo mật F5)
MỤC TIÊU:
  - Xác thực phiên Phụ huynh / Quản trị qua Header Bearer hoặc Cookie (`access_token`)
    có kiểm tra danh sách thu hồi phiên (logout blacklist) và cơ chế chống CSRF cho thao tác ghi.
  - Xác thực thiết bị máy trẻ (OGK-Agent) qua `X-Device-Id` + `X-Agent-Token`.
  - Định nghĩa đầy đủ hệ thống phân quyền RBAC 3 vai trò chuẩn F5 (`parent`, `child-view`, `admin`)
    và tiện ích chống IDOR (`ensure_device_access`).
"""
from dataclasses import dataclass
import hmac
from typing import Callable, Optional, Tuple
from urllib.parse import urlparse

from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from core.config import settings
from core.database import get_db
from core.security import decode_parent_jwt, verify_password
from models.device import Device
from models.parent import Parent

# 3 vai trò phân quyền chuẩn theo PDF (F5 - Trang 9)
ROLE_PARENT = "parent"
ROLE_CHILD_VIEW = "child-view"
ROLE_ADMIN = "admin"
VALID_ROLES = (ROLE_PARENT, ROLE_CHILD_VIEW, ROLE_ADMIN)

# Các phương thức HTTP làm thay đổi trạng thái cần bảo vệ chống CSRF khi dùng Cookie
MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass
class AuthPrincipal:
    """Đối tượng đại diện cho chủ thể đã xác thực thuộc 1 trong 3 vai trò: parent | child-view | admin."""

    role: str
    username: str
    parent: Optional[Parent] = None
    device: Optional[Device] = None
    device_id: Optional[int] = None
    jti: Optional[str] = None

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    @property
    def is_parent(self) -> bool:
        return self.role == ROLE_PARENT

    @property
    def is_child_view(self) -> bool:
        return self.role == ROLE_CHILD_VIEW

    @property
    def actor_label(self) -> str:
        if self.is_admin:
            return f"Admin:{self.username}"
        if self.is_parent:
            return f"Parent:{self.username}"
        return f"ChildView:{self.device_id}"


def _clean_optional_str(value: object) -> Optional[str]:
    """
    Chỉ chấp nhận giá trị kiểu `str` thực sự (bỏ qua đối tượng `Header`/`Cookie` mặc định
    khi một hàm dependency được gọi trực tiếp như hàm Python thường).
    """
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


def resolve_parent_role(parent: Parent, token_role: Optional[str] = None) -> str:
    """
    Xác định vai trò (`admin` hoặc `parent`) của tài khoản phụ huynh:
      1. Ưu tiên cột `parent.role` nếu mô hình DB đã được mở rộng.
      2. Kiểm tra tên đăng nhập trong biến môi trường `OGK_ADMIN_USERNAMES`.
      3. Nếu JWT hợp lệ ghi nhận `admin` và khớp cấu hình, giữ `admin`; mặc định là `parent`.
    """
    db_role = getattr(parent, "role", None)
    if isinstance(db_role, str) and db_role.strip().lower() in (ROLE_PARENT, ROLE_ADMIN):
        return db_role.strip().lower()

    username_lower = (getattr(parent, "username", "") or "").strip().lower()
    if username_lower and username_lower in settings.ADMIN_USERNAMES:
        return ROLE_ADMIN

    if token_role == ROLE_ADMIN and username_lower in settings.ADMIN_USERNAMES:
        return ROLE_ADMIN

    return ROLE_PARENT


def extract_token_and_source(
    authorization: Optional[str],
    access_token: Optional[str],
) -> Tuple[Optional[str], bool]:
    """
    Trích xuất chuỗi JWT từ Header `Authorization: Bearer <token>` hoặc Cookie `access_token`.
    Trả về `(token, used_cookie)`:
      - `used_cookie = False` nếu lấy từ Header Bearer (miễn nhiễm CSRF).
      - `used_cookie = True` nếu lấy từ Cookie (bắt buộc kiểm tra CSRF trên thao tác ghi).
    """
    auth_str = _clean_optional_str(authorization)
    if auth_str and auth_str.lower().startswith("bearer "):
        bearer_token = auth_str[7:].strip()
        if bearer_token:
            return bearer_token, False

    cookie_str = _clean_optional_str(access_token)
    if cookie_str:
        clean_cookie = cookie_str.removeprefix("Bearer ").strip()
        if clean_cookie:
            return clean_cookie, True

    return None, False


def _is_same_origin_header(origin_value: str, request: Request) -> bool:
    """Kiểm tra header `Origin` / `Referer` có khớp cùng nguồn (host/port) với Request hiện tại không."""
    try:
        parsed_origin = urlparse(origin_value)
    except ValueError:
        return False
    if not parsed_origin.netloc:
        return False

    request_host = (request.headers.get("host") or request.url.netloc or "").strip().lower()
    origin_host = parsed_origin.netloc.strip().lower()
    return bool(request_host) and origin_host == request_host


def verify_csrf_protection(
    request: Optional[Request],
    csrf_cookie: Optional[str] = None,
    csrf_header: Optional[str] = None,
    requested_with: Optional[str] = None,
    allow_same_origin_fetch_metadata: bool = False,
) -> None:
    """
    Kiểm tra bảo vệ chống tấn công CSRF (F5 - Trang 9) cho các thao tác ghi sử dụng Cookie phiên:
      1. Chỉ áp dụng cho phương thức thay đổi trạng thái (`POST`, `PUT`, `PATCH`, `DELETE`).
      2. Nếu có header `Origin`, bắt buộc phải cùng nguồn (Same-Origin) -> chặn ngay Cross-Origin.
      3. Chấp nhận một trong các bằng chứng chống CSRF hợp lệ:
         - Double-Submit Cookie: Header `X-CSRF-Token` khớp hoàn toàn với Cookie `ogk_csrf_token`.
         - Custom Header: Header `X-Requested-With` không rỗng (trình duyệt chặn gửi chéo nguồn nếu không có CORS).
         - (Tùy chọn cho endpoint tương thích trình duyệt cũ như `/auth/logout`): `Sec-Fetch-Site: same-origin`.
    """
    if request is None:
        return
    if request.method.upper() not in MUTATING_HTTP_METHODS:
        return

    origin = request.headers.get("origin")
    if origin and not _is_same_origin_header(origin, request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Từ chối yêu cầu Cross-Origin (bảo vệ chống CSRF).",
        )

    cookie_val = _clean_optional_str(csrf_cookie) or _clean_optional_str(
        request.cookies.get(settings.CSRF_COOKIE_NAME)
    )
    header_val = _clean_optional_str(csrf_header) or _clean_optional_str(
        request.headers.get(settings.CSRF_HEADER_NAME)
    )
    req_with_val = _clean_optional_str(requested_with) or _clean_optional_str(
        request.headers.get("x-requested-with")
    )

    # Cách 1: Double-Submit CSRF Token khớp tuyệt đối (so sánh hằng thời gian chống timing attack)
    if cookie_val and header_val and hmac.compare_digest(cookie_val, header_val):
        return

    # Nếu client chủ động gửi X-CSRF-Token nhưng sai -> từ chối ngay
    if header_val:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Mã chống giả mạo CSRF (X-CSRF-Token) không hợp lệ.",
        )

    # Cách 2: Custom Header `X-Requested-With` kết hợp SameSite=Lax & không phải Cross-Origin
    if req_with_val:
        return

    # Cách 3 (chỉ bật cho endpoint cần tương thích nút fetch cũ trên trình duyệt hiện đại):
    # Header `Sec-Fetch-Site` được trình duyệt tự gắn và mã JS độc hại không thể giả mạo.
    if allow_same_origin_fetch_metadata:
        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch_site == "same-origin":
            return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            "Thiếu mã chống giả mạo CSRF cho thao tác ghi dùng Cookie. "
            "Vui lòng gửi kèm header 'X-CSRF-Token' hoặc 'X-Requested-With'."
        ),
    )


def get_current_parent(
    request: Request = None,
    authorization: Optional[str] = Header(default=None),
    access_token: Optional[str] = Cookie(default=None),
    ogk_csrf_token: Optional[str] = Cookie(default=None),
    x_csrf_token: Optional[str] = Header(default=None),
    x_requested_with: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Parent:
    """
    Xác thực phiên đăng nhập của Phụ huynh / Quản trị viên qua Header Bearer hoặc Cookie:
      1. Trích xuất JWT và phát hiện nguồn xác thực (Bearer vs. Cookie).
      2. Nếu dùng Cookie trên thao tác ghi (`POST`/`PUT`/`PATCH`/`DELETE`), bắt buộc qua kiểm tra CSRF.
      3. Giải mã JWT và kiểm tra token chưa bị thu hồi (`/auth/logout` blacklist).
      4. Từ chối token chỉ đọc `child-view` bằng HTTP 403 Forbidden.
      5. Truy vấn bảng `Parent` và gắn thêm thông tin vai trò (`_auth_role`, `_token_jti`).
    """
    credential_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Phiên đăng nhập không hợp lệ, đã hết hạn hoặc đã đăng xuất.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    token, used_cookie = extract_token_and_source(authorization, access_token)
    if not token:
        raise credential_error

    if used_cookie:
        verify_csrf_protection(
            request=request,
            csrf_cookie=ogk_csrf_token,
            csrf_header=x_csrf_token,
            requested_with=x_requested_with,
        )

    payload = decode_parent_jwt(token)
    if payload is None or "sub" not in payload:
        raise credential_error

    token_role = str(payload.get("role") or ROLE_PARENT).strip().lower()
    if token_role == ROLE_CHILD_VIEW:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tài khoản chế độ trẻ em (child-view) chỉ có quyền xem minh bạch, không được thực hiện thao tác phụ huynh.",
        )

    try:
        parent_id = int(payload["sub"])
    except (TypeError, ValueError):
        raise credential_error

    parent = db.get(Parent, parent_id)
    if parent is None:
        raise credential_error

    # Gắn siêu dữ liệu phiên lên đối tượng Parent trong phạm vi request hiện tại
    setattr(parent, "_auth_role", resolve_parent_role(parent, token_role))
    setattr(parent, "_token_jti", payload.get("jti"))
    return parent


def get_authenticated_device(
    x_agent_token: str = Header(..., description="Token riêng của từng OGK-Agent"),
    x_device_id: int = Header(..., description="ID thiết bị của trẻ"),
    db: Session = Depends(get_db),
) -> Device:
    """
    Xác thực OGK-Agent mỗi khi gửi Heartbeat, đọc báo cáo NT5 hoặc gửi yêu cầu xin thêm giờ:
      1. Tìm bản ghi `Device` theo `x_device_id` trong DB.
      2. Kiểm tra `device.is_enrolled == True` và xác thực `x_agent_token` với `device.agent_token_hash` (scrypt).
      3. Nếu sai hoặc đã bị thu hồi khi gỡ thiết bị -> trả về HTTP 403 Forbidden.
    """
    auth_error = HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Thiết bị chưa được ghép nối hoặc khóa xác thực Agent không hợp lệ.",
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


def get_current_principal(
    request: Request = None,
    authorization: Optional[str] = Header(default=None),
    access_token: Optional[str] = Cookie(default=None),
    ogk_csrf_token: Optional[str] = Cookie(default=None),
    x_csrf_token: Optional[str] = Header(default=None),
    x_requested_with: Optional[str] = Header(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_device_id: Optional[int] = Header(default=None),
    db: Session = Depends(get_db),
) -> AuthPrincipal:
    """
    Dependency hợp nhất hỗ trợ đầy đủ 3 vai trò theo đặc tả F5 (Trang 9 PDF):
      - `child-view`: xác thực bằng cặp header Agent (`X-Device-Id` + `X-Agent-Token`)
        hoặc JWT có `role="child-view"` (chỉ có quyền đọc đúng thiết bị của trẻ theo NT5).
      - `parent`: xác thực bằng JWT Phụ huynh (Bearer hoặc Cookie kèm CSRF).
      - `admin`: xác thực bằng JWT Quản trị viên.
    """
    agent_token_str = _clean_optional_str(x_agent_token)
    if agent_token_str is not None and isinstance(x_device_id, int):
        device = get_authenticated_device(
            x_agent_token=agent_token_str,
            x_device_id=x_device_id,
            db=db,
        )
        return AuthPrincipal(
            role=ROLE_CHILD_VIEW,
            username=device.child_name or f"Device:{device.id}",
            device=device,
            device_id=device.id,
        )

    credential_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Vui lòng đăng nhập hoặc cung cấp thông tin xác thực hợp lệ.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    token, used_cookie = extract_token_and_source(authorization, access_token)
    if not token:
        raise credential_error

    if used_cookie:
        verify_csrf_protection(
            request=request,
            csrf_cookie=ogk_csrf_token,
            csrf_header=x_csrf_token,
            requested_with=x_requested_with,
        )

    payload = decode_parent_jwt(token)
    if payload is None or "sub" not in payload:
        raise credential_error

    token_role = str(payload.get("role") or ROLE_PARENT).strip().lower()

    if token_role == ROLE_CHILD_VIEW:
        raw_device_id = payload.get("device_id")
        try:
            dev_id = int(raw_device_id)
        except (TypeError, ValueError):
            raise credential_error
        device = db.get(Device, dev_id)
        if device is None or not device.is_enrolled:
            raise credential_error
        return AuthPrincipal(
            role=ROLE_CHILD_VIEW,
            username=device.child_name or str(payload.get("username") or f"Device:{device.id}"),
            device=device,
            device_id=device.id,
            jti=payload.get("jti"),
        )

    try:
        parent_id = int(payload["sub"])
    except (TypeError, ValueError):
        raise credential_error

    parent = db.get(Parent, parent_id)
    if parent is None:
        raise credential_error

    resolved_role = resolve_parent_role(parent, token_role)
    return AuthPrincipal(
        role=resolved_role,
        username=parent.username,
        parent=parent,
        jti=payload.get("jti"),
    )


def require_roles(*allowed_roles: str) -> Callable[..., AuthPrincipal]:
    """
    Factory tạo FastAPI Dependency kiểm tra quyền RBAC cho 3 vai trò (`parent`, `child-view`, `admin`).
    Ví dụ: `principal: AuthPrincipal = Depends(require_roles("parent", "admin"))`.
    """
    normalized = tuple(r.strip().lower() for r in allowed_roles if r and r.strip())
    invalid = [r for r in normalized if r not in VALID_ROLES]
    if invalid:
        raise ValueError(f"Vai trò phân quyền không hợp lệ: {invalid}. Hợp lệ: {VALID_ROLES}")

    def _dependency(principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
        if principal.role not in normalized:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Vai trò '{principal.role}' không có quyền thực hiện thao tác này "
                    f"(yêu cầu một trong: {', '.join(normalized)})."
                ),
            )
        return principal

    return _dependency


# Dependency viết tắt dành riêng cho quản trị viên hệ thống
require_admin = require_roles(ROLE_ADMIN)


def ensure_device_access(
    principal: AuthPrincipal,
    device: Device,
    write: bool = False,
) -> None:
    """
    Kiểm tra quyền sở hữu thiết bị chống IDOR theo đúng 3 vai trò RBAC:
      - `admin`: được phép đọc và quản trị mọi thiết bị.
      - `parent`: chỉ được đọc/ghi các thiết bị do chính mình quản lý (`device.parent_id == parent.id`).
      - `child-view`: CHỈ được đọc (`write=False`) và chỉ trên đúng thiết bị của mình (`principal.device_id == device.id`).
    """
    if principal.is_admin:
        return

    if principal.is_parent:
        if principal.parent is None or device.parent_id != principal.parent.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bạn không có quyền truy cập thiết bị thuộc tài khoản phụ huynh khác (chống IDOR).",
            )
        return

    if principal.is_child_view:
        if write:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Vai trò child-view chỉ có quyền đọc minh bạch (NT5), không được phép chỉnh sửa.",
            )
        if principal.device_id != device.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Thiết bị child-view chỉ được xem dữ liệu của chính mình.",
            )
        return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Không xác định được quyền truy cập cho vai trò hiện tại.",
    )
