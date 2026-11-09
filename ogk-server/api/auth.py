"""
FILE: ogk-server/api/auth.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 1
MỤC TIÊU: Xác thực tài khoản phụ huynh (/auth/register, /auth/login, /auth/logout).
"""
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from core.database import get_db
from core.rate_limit import check_rate_limit
from models.parent import Parent
from core.security import hash_password, verify_password, create_parent_jwt
from services.audit_service import record_audit_log

router = APIRouter()


class RegisterRequest(BaseModel):
    username: str
    password: str
    full_name: str = "Phụ huynh"


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_parent(payload: RegisterRequest, db: Session = Depends(get_db)):
    """Đăng ký tài khoản phụ huynh mới."""
    username = payload.username.strip()
    if not username or not payload.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tên đăng nhập và mật khẩu không được để trống.",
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

    record_audit_log(
        db=db,
        actor=f"Parent:{parent.username}",
        action="PARENT_REGISTER",
        details=f"Đăng ký tài khoản phụ huynh '{parent.username}'",
    )

    return {
        "id": parent.id,
        "username": parent.username,
        "full_name": parent.full_name,
    }


@router.post("/login")
def login_parent(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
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
    parent = db.query(Parent).filter(Parent.username == payload.username).first()

    if parent is None or not verify_password(payload.password, parent.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sai tài khoản hoặc mật khẩu.",
        )

    token = create_parent_jwt(parent_id=parent.id, username=parent.username)
    record_audit_log(
        db=db,
        actor=f"Parent:{parent.username}",
        action="PARENT_LOGIN",
        details=f"Phụ huynh '{parent.username}' đăng nhập thành công",
    )

    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        samesite="lax",
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }


@router.post("/logout")
def logout_parent(response: Response):
    """Đăng xuất tài khoản phụ huynh bằng cách xóa cookie phiên."""
    response.delete_cookie(key="access_token")
    return {"ok": True, "message": "Đã đăng xuất thành công."}
