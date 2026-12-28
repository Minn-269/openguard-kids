"""
FILE: ogk-server/api/auth.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 1 & Giai đoạn 5 (Chuẩn hóa Bảo mật F5)
MỤC TIÊU: Xác thực tài khoản phụ huynh và phiên làm việc an toàn theo chuẩn F5:
          - `/auth/register`: bắt buộc mật khẩu >= 10 ký tự, băm bằng thuật toán `scrypt`.
          - `/auth/login`: giới hạn tần suất IP (5 lần/60s) + khóa tạm tài khoản 15 phút
            sau 5 lần đăng nhập sai liên tiếp; phát hành JWT hạn 12 giờ kèm Cookie
            `HttpOnly; Secure; SameSite=Lax` và Cookie chống CSRF (`ogk_csrf_token`).
          - `/auth/logout`: kiểm tra CSRF nếu dùng Cookie, hủy phiên thật sự phía máy chủ
            (đưa `jti` vào blacklist) và xóa cookie.
          - `/auth/me`: trả thông tin chủ thể hiện tại kèm vai trò (`parent` / `child-view` / `admin`).
          - `/auth/child-view-token`: cấp JWT chỉ đọc cho máy trẻ xem báo cáo & Audit Log (NT5).
          - `/auth/verify-uninstall`: xác thực mật khẩu phụ huynh và ghi `AGENT_UNINSTALLED`
            vào Audit Log phục vụ gỡ cài đặt hợp pháp (`uninstall_cli.py` — F4).
"""

import os

from core.config import settings
from core.database import get_db
from core.rate_limit import (
    check_account_lockout,
    check_rate_limit,
    extract_client_ip,
    record_failed_login,
    reset_failed_logins,
)
from core.security import (
    create_child_view_jwt,
    create_parent_jwt,
    decode_parent_jwt,
    generate_csrf_token,
    hash_password,
    revoke_jwt_token,
    validate_password_strength,
    verify_password,
)
from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request, Response, status
from models.device import Device
from models.parent import Parent
from pydantic import BaseModel
from services.audit_service import record_audit_log
from sqlalchemy.orm import Session

from api.deps import (
    AuthPrincipal,
    extract_token_and_source,
    get_authenticated_device,
    get_current_principal,
    resolve_parent_role,
    verify_csrf_protection,
)

router = APIRouter()


class RegisterRequest(BaseModel):
    username: str
    password: str
    full_name: str = "Phụ huynh"


class LoginRequest(BaseModel):
    username: str
    password: str


class UninstallVerifyRequest(BaseModel):
    username: str
    password: str
    device_id: int | None = None
    device_hostname: str | None = None
    reason: str = "Phụ huynh chủ động gỡ cài đặt OGK-Agent"


def _get_client_ip(request: Request | None) -> str | None:
    """Lấy địa chỉ IP nguồn thực tế từ Request (hỗ trợ cả chạy trực tiếp lẫn sau Cloudflare Tunnel)."""
    ip = extract_client_ip(request)
    return None if ip == "unknown" else ip


def _resolve_cookie_secure(request: Request | None) -> bool:
    """
    Hỗ trợ `OGK_COOKIE_SECURE=auto` để khi chạy sau Cloudflare Tunnel / Reverse Proxy:
      - Truy cập qua `https://*.trycloudflare.com` (có `X-Forwarded-Proto: https`) tự bật `Secure=True`.
      - Truy cập cục bộ `http://127.0.0.1:8080` tự dùng `Secure=False`.
    """
    raw_mode = os.getenv("OGK_COOKIE_SECURE", "").strip().lower()
    if raw_mode == "auto" and request is not None:
        fwd_proto = (request.headers.get("x-forwarded-proto") or "").split(",", 1)[0].strip().lower()
        return request.url.scheme == "https" or fwd_proto == "https"
    return settings.COOKIE_SECURE


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_parent(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Đăng ký tài khoản phụ huynh mới (bắt buộc mật khẩu >= 10 ký tự, băm bằng scrypt)."""
    username = payload.username.strip()
    if not username or len(username) < 3:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tên đăng nhập phải có ít nhất 3 ký tự.",
        )

    try:
        validate_password_strength(payload.password)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    existing = db.query(Parent).filter(Parent.username == username).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tên đăng nhập đã tồn tại.",
        )

    parent = Parent(
        username=username,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name.strip() or "Phụ huynh",
    )
    db.add(parent)
    db.commit()
    db.refresh(parent)

    role = resolve_parent_role(parent)
    record_audit_log(
        db=db,
        actor=f"Parent:{parent.username}",
        action="PARENT_REGISTER",
        details=f"Đăng ký tài khoản '{parent.username}' (vai trò: {role})",
        ip_address=_get_client_ip(request),
    )

    return {
        "id": parent.id,
        "username": parent.username,
        "full_name": parent.full_name,
        "role": role,
    }


@router.post("/login")
def login_parent(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Xử lý đăng nhập cho phụ huynh / quản trị viên chuẩn F5:
      1. Chặn brute-force theo IP (`check_rate_limit`: 5 lần / 60s).
      2. Kiểm tra trạng thái khóa tạm 15 phút của tài khoản (`check_account_lockout`).
      3. Xác thực mật khẩu `scrypt`; nếu sai 5 lần liên tiếp -> khóa tài khoản 15 phút (HTTP 423).
      4. Nếu đúng -> đặt lại bộ đếm sai, phát hành JWT hạn 12 giờ + CSRF token + Cookie bảo mật.
    """
    check_rate_limit(request, max_requests=5, window_seconds=60)

    username = payload.username.strip()
    client_ip = _get_client_ip(request)
    check_account_lockout(username)

    parent = db.query(Parent).filter(Parent.username == username).first()
    if parent is None or not verify_password(payload.password, parent.password_hash):
        attempts, locked_until = record_failed_login(username)
        if locked_until is not None:
            record_audit_log(
                db=db,
                actor=f"Parent:{username or 'unknown'}",
                action="PARENT_ACCOUNT_LOCKED",
                details=(
                    f"Khóa tạm tài khoản '{username}' trong {settings.ACCOUNT_LOCKOUT_MINUTES} phút "
                    f"do đăng nhập sai {attempts} lần liên tiếp"
                ),
                ip_address=client_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=(
                    f"Đăng nhập sai {attempts} lần liên tiếp. Tài khoản đã bị khóa tạm "
                    f"{settings.ACCOUNT_LOCKOUT_MINUTES} phút để chống dò mật khẩu."
                ),
                headers={"Retry-After": str(settings.ACCOUNT_LOCKOUT_MINUTES * 60)},
            )

        record_audit_log(
            db=db,
            actor=f"Parent:{username or 'unknown'}",
            action="PARENT_LOGIN_FAILED",
            details=f"Đăng nhập thất bại lần {attempts}/{settings.MAX_FAILED_LOGIN_ATTEMPTS} cho tài khoản '{username}'",
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sai tài khoản hoặc mật khẩu.",
        )

    reset_failed_logins(username)
    role = resolve_parent_role(parent)
    token = create_parent_jwt(parent_id=parent.id, username=parent.username, role=role)
    csrf_token = generate_csrf_token()
    max_age_seconds = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60

    record_audit_log(
        db=db,
        actor=f"Parent:{parent.username}",
        action="PARENT_LOGIN",
        details=f"Tài khoản '{parent.username}' (vai trò: {role}) đăng nhập thành công",
        ip_address=client_ip,
    )

    cookie_secure = _resolve_cookie_secure(request)
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
        max_age=max_age_seconds,
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
        max_age=max_age_seconds,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": max_age_seconds,
        "role": role,
        "csrf_token": csrf_token,
    }


@router.post("/logout")
def logout_parent(
    request: Request,
    response: Response,
    authorization: str | None = Header(default=None),
    access_token: str | None = Cookie(default=None),
    ogk_csrf_token: str | None = Cookie(default=None),
    x_csrf_token: str | None = Header(default=None),
    x_requested_with: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """
    Đăng xuất tài khoản phụ huynh:
      1. Bảo vệ chống CSRF nếu phiên đang xác thực qua Cookie.
      2. Hủy hiệu lực thật sự JWT phía máy chủ (đưa `jti` vào danh sách thu hồi).
      3. Ghi sự kiện `PARENT_LOGOUT` vào Audit Log và xóa cả hai cookie phiên & CSRF.
    """
    token, used_cookie = extract_token_and_source(authorization, access_token)
    if used_cookie:
        verify_csrf_protection(
            request=request,
            csrf_cookie=ogk_csrf_token,
            csrf_header=x_csrf_token,
            requested_with=x_requested_with,
            allow_same_origin_fetch_metadata=True,
        )

    actor = "Parent:unknown"
    revoked = False
    if token:
        decoded = decode_parent_jwt(token)
        if decoded and decoded.get("username"):
            actor = f"Parent:{decoded['username']}"
        revoked = revoke_jwt_token(token)

    record_audit_log(
        db=db,
        actor=actor,
        action="PARENT_LOGOUT",
        details="Đăng xuất và thu hồi phiên JWT phía máy chủ"
        if revoked
        else "Đăng xuất và xóa cookie phiên",
        ip_address=_get_client_ip(request),
    )

    response.delete_cookie(
        key="access_token",
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
    )
    return {
        "ok": True,
        "revoked": revoked,
        "message": "Đã đăng xuất và hủy phiên làm việc trên máy chủ thành công.",
    }


@router.get("/me")
def get_current_session_info(principal: AuthPrincipal = Depends(get_current_principal)):
    """Trả về thông tin phiên xác thực hiện tại và vai trò RBAC (`parent` / `child-view` / `admin`)."""
    return {
        "role": principal.role,
        "username": principal.username,
        "parent_id": principal.parent.id if principal.parent is not None else None,
        "device_id": principal.device_id,
    }


@router.post("/child-view-token")
def issue_child_view_token(
    device: Device = Depends(get_authenticated_device),
):
    """
    Cấp JWT chỉ đọc cho vai trò `child-view` gắn cố định với `device.id`
    để máy trẻ tra cứu báo cáo và lịch sử thay đổi luật theo Nguyên tắc NT5.
    """
    token = create_child_view_jwt(device_id=device.id, child_name=device.child_name)
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": "child-view",
        "device_id": device.id,
        "expires_in": settings.CHILD_VIEW_TOKEN_EXPIRE_MINUTES * 60,
    }


@router.post("/verify-uninstall")
def verify_parent_uninstall(
    payload: UninstallVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Xác thực mật khẩu phụ huynh cho quy trình gỡ cài đặt hợp pháp (`uninstall_cli.py` - F4):
      1. Chống brute-force (rate limit IP + khóa tạm tài khoản 15 phút).
      2. Kiểm tra đúng tài khoản & mật khẩu phụ huynh.
      3. Nếu kèm `device_id`, xác minh quyền sở hữu thiết bị (chống IDOR) và thu hồi `agent_token_hash`.
      4. Ghi sự kiện `AGENT_UNINSTALLED` vào bảng `audit_logs` trước khi Agent dừng & gỡ Service.
    """
    check_rate_limit(request, max_requests=5, window_seconds=60)

    username = payload.username.strip()
    client_ip = _get_client_ip(request)
    check_account_lockout(username)

    parent = db.query(Parent).filter(Parent.username == username).first()
    if parent is None or not verify_password(payload.password, parent.password_hash):
        attempts, locked_until = record_failed_login(username)
        if locked_until is not None:
            record_audit_log(
                db=db,
                actor=f"Parent:{username or 'unknown'}",
                action="PARENT_ACCOUNT_LOCKED",
                details=(
                    f"Khóa tạm tài khoản '{username}' khi xác thực gỡ cài đặt sai {attempts} lần liên tiếp"
                ),
                device_id=payload.device_id,
                ip_address=client_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=(
                    f"Xác thực sai {attempts} lần liên tiếp. Tài khoản bị khóa tạm "
                    f"{settings.ACCOUNT_LOCKOUT_MINUTES} phút."
                ),
                headers={"Retry-After": str(settings.ACCOUNT_LOCKOUT_MINUTES * 60)},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sai tài khoản hoặc mật khẩu phụ huynh. Từ chối gỡ cài đặt.",
        )

    reset_failed_logins(username)
    role = resolve_parent_role(parent)

    device: Device | None = None
    if payload.device_id is not None:
        device = db.get(Device, payload.device_id)
        if device is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Không tìm thấy thiết bị #{payload.device_id}.",
            )
        if role != "admin" and device.parent_id != parent.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bạn không có quyền gỡ cài đặt thiết bị thuộc tài khoản phụ huynh khác.",
            )
        # Thu hồi khóa xác thực của thiết bị ngay khi gỡ cài đặt hợp pháp (F5)
        device.is_enrolled = False
        device.agent_token_hash = None
        db.commit()

    host_note = f" trên máy '{payload.device_hostname}'" if payload.device_hostname else ""
    clean_reason = (payload.reason or "Phụ huynh chủ động gỡ cài đặt OGK-Agent").strip()
    record_audit_log(
        db=db,
        actor=f"Parent:{parent.username}",
        action="AGENT_UNINSTALLED",
        details=f"Phụ huynh '{parent.username}' xác thực gỡ cài đặt OGK-Agent{host_note}. Lý do: {clean_reason}",
        device_id=device.id if device is not None else None,
        ip_address=client_ip,
        old_value="installed",
        new_value="uninstalled",
    )

    return {
        "ok": True,
        "authorized": True,
        "device_id": device.id if device is not None else payload.device_id,
        "token_revoked": device is not None,
        "message": "Xác thực phụ huynh thành công và đã ghi nhận AGENT_UNINSTALLED vào Audit Log.",
    }
