"""
FILE: ogk-server/api/enroll.py
PHỤ TRÁCH: Minh Nhật - Giai đoạn 1 & Giai đoạn 5
MỤC TIÊU:
  1. Ghép nối (Enroll) máy tính của trẻ qua mã 8 ký tự có hạn 10 phút (Mục 4.3 PDF).
  2. Hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị` qua `child_id` và nạp sẵn
     chính sách mặc định cho trẻ 6–11 tuổi (SafeSearch + chặn nhóm mô phỏng & DoH — F2).
  3. Cấp cặp Access Token (hạn 15 phút) + Refresh Token dài hạn gắn với `device_id` &
     `device_fingerprint`, hỗ trợ làm mới (`/enroll/refresh`) và thu hồi (`/enroll/{id}/revoke`) (F5).
"""
from datetime import datetime, timedelta
import inspect
import json
import os
import secrets
import sys
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from api.deps import get_current_parent
from core.database import get_db
from core.rate_limit import check_rate_limit
from core.security import generate_agent_token, hash_password, verify_password
from models.device import Device
from models.parent import Parent
from models.policy import Policy
from services.audit_service import record_audit_log

router = APIRouter()

ENROLLMENT_CODE_LENGTH = 8
ENROLLMENT_EXPIRE_MINUTES = 10
AGENT_ACCESS_TOKEN_EXPIRE_MINUTES = 15
_ENROLL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class CreateEnrollCodeRequest(BaseModel):
    child_name: str
    device_name: str = "Windows-11-PC"
    child_id: Optional[int] = None
    age_group: str = "6-11"


class VerifyEnrollRequest(BaseModel):
    enrollment_code: str
    device_hostname: str
    device_fingerprint: Optional[str] = None


class RefreshAgentTokenRequest(BaseModel):
    device_id: int
    refresh_token: str
    device_fingerprint: Optional[str] = None


def _generate_unique_enrollment_code_8(db: Session) -> str:
    """Sinh mã ghép đôi 8 ký tự in hoa/số (tránh 0/O, 1/I) đảm bảo không trùng trong DB."""
    for _ in range(10):
        code = "".join(secrets.choice(_ENROLL_ALPHABET) for _ in range(ENROLLMENT_CODE_LENGTH))
        exists = db.query(Device.id).filter(Device.enrollment_code == code).first()
        if exists is None:
            return code
    return "".join(secrets.choice(_ENROLL_ALPHABET) for _ in range(ENROLLMENT_CODE_LENGTH))


def _resolve_child_id(db: Session, parent_id: int, child_name: str, explicit_child_id: Optional[int]) -> int:
    """
    Ánh xạ `child_id` hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị` (F4):
    - Nếu truyền rõ `child_id` -> dùng trực tiếp.
    - Nếu cùng phụ huynh đã có thiết bị mang cùng `child_name` -> dùng chung `child_id` đó.
    - Ngược lại -> cấp `child_id` mới tăng dần.
    """
    if explicit_child_id is not None and explicit_child_id > 0:
        return int(explicit_child_id)

    clean_name = child_name.strip()
    same_child = (
        db.query(Device.child_id)
        .filter(
            Device.parent_id == parent_id,
            Device.child_name == clean_name,
            Device.child_id.isnot(None),
        )
        .first()
    )
    if same_child and same_child[0] is not None:
        return int(same_child[0])

    max_cid = db.query(func.max(Device.child_id)).scalar()
    return int(max_cid or 0) + 1


def _load_default_6_11_dns_blacklist() -> List[str]:
    """
    Tải danh sách tên miền chặn mặc định cho trẻ 6–11 tuổi từ `shared/domain_categories_200.json`
    (gồm nhóm `khong_phu_hop_mo_phong` và `doh_endpoints` theo F2 Trang 7 PDF).
    """
    categories_path = os.path.join(_ROOT_DIR, "shared", "domain_categories_200.json")
    domains: List[str] = []
    try:
        if os.path.exists(categories_path):
            with open(categories_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            cats = raw.get("categories", {}) if isinstance(raw, dict) else {}
            for group_key in ("khong_phu_hop_mo_phong", "doh_endpoints"):
                for d in cats.get(group_key, []) or []:
                    clean = str(d).strip().lower().strip(".")
                    if clean and clean not in domains:
                        domains.append(clean)
    except (OSError, json.JSONDecodeError):
        pass

    if not domains:
        domains = [
            "adult-test-sim-01.example.com",
            "gambling-test-sim-01.example.com",
            "dns.google",
            "cloudflare-dns.com",
        ]
    return domains


def _record_enroll_audit(
    db: Session,
    actor: str,
    action: str,
    details: str,
    device_id: int,
    ip_address: Optional[str] = None,
    old_value: Optional[str] = None,
    new_value: Optional[str] = None,
):
    """Ghi Audit Log tương thích cả chữ ký cơ bản lẫn chữ ký mở rộng (IP, old_value, new_value)."""
    kwargs: Dict[str, Any] = {
        "db": db,
        "actor": actor,
        "action": action,
        "details": details,
        "device_id": device_id,
    }
    params = inspect.signature(record_audit_log).parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_var_kw or "ip_address" in params:
        kwargs["ip_address"] = ip_address
    if accepts_var_kw or "old_value" in params:
        kwargs["old_value"] = old_value
    if accepts_var_kw or "new_value" in params:
        kwargs["new_value"] = new_value
    record_audit_log(**kwargs)


@router.post("/create-code")
def create_enrollment_code_endpoint(
    payload: CreateEnrollCodeRequest,
    request: Request,
    parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    Phụ huynh tạo hồ sơ máy của trẻ và nhận mã ghép đôi 8 ký tự có hạn 10 phút (Mục 4.3 PDF),
    đồng thời khởi tạo sẵn chính sách mặc định phù hợp lứa tuổi 6–11 (F2).
    """
    child_name = payload.child_name.strip()
    if not child_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tên trẻ không được để trống.",
        )

    now_utc = datetime.utcnow()
    code = _generate_unique_enrollment_code_8(db)
    expires_at = now_utc + timedelta(minutes=ENROLLMENT_EXPIRE_MINUTES)
    child_id = _resolve_child_id(db, parent.id, child_name, payload.child_id)
    age_group = (payload.age_group or "6-11").strip()

    new_device = Device(
        parent_id=parent.id,
        child_id=child_id,
        child_name=child_name,
        age_group=age_group,
        device_name=(payload.device_name or "Windows-11-PC").strip(),
        enrollment_code=code,
        enrollment_expires_at=expires_at,
        is_enrolled=False,
    )
    db.add(new_device)
    db.commit()
    db.refresh(new_device)

    default_dns_blacklist = _load_default_6_11_dns_blacklist() if age_group == "6-11" else []
    policy_kwargs: Dict[str, Any] = {
        "device_id": new_device.id,
        "weekday_quota_minutes": 120,
        "weekend_quota_minutes": 180,
        "dns_blacklist_json": default_dns_blacklist,
    }
    if hasattr(Policy, "safe_search_enabled"):
        policy_kwargs["safe_search_enabled"] = True

    default_policy = Policy(**policy_kwargs)
    db.add(default_policy)
    db.commit()

    client_ip = request.client.host if request and request.client else None
    _record_enroll_audit(
        db=db,
        actor=f"Parent:{parent.username}",
        action="CREATE_ENROLL_CODE",
        details=(
            f"Tạo mã ghép đôi 8 ký tự (hạn {ENROLLMENT_EXPIRE_MINUTES}p) cho thiết bị "
            f"'{new_device.device_name}' của '{child_name}' (child_id={child_id})"
        ),
        device_id=new_device.id,
        ip_address=client_ip,
        old_value=None,
        new_value=json.dumps(
            {
                "device_id": new_device.id,
                "child_id": child_id,
                "age_group": age_group,
                "expires_at": expires_at.isoformat(),
            },
            ensure_ascii=False,
        ),
    )

    return {
        "device_id": new_device.id,
        "child_id": child_id,
        "enrollment_code": code,
        "expires_in_seconds": ENROLLMENT_EXPIRE_MINUTES * 60,
        "expires_at": expires_at.isoformat(),
    }


@router.post("/verify")
def verify_enrollment_code_endpoint(
    payload: VerifyEnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    OGK-Agent gửi mã ghép đôi 8 ký tự + `device_fingerprint` để xác nhận đồng ý của phụ huynh,
    nhận cặp Access Token (hạn 15 phút) + Refresh Token dài hạn (Mục 4.3 & F5 PDF).
    """
    check_rate_limit(request, max_requests=5, window_seconds=60)
    code = payload.enrollment_code.strip().upper()
    now_utc = datetime.utcnow()

    device = (
        db.query(Device)
        .filter(Device.enrollment_code == code, Device.is_enrolled == False)
        .first()
    )

    if not device:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép nối không hợp lệ hoặc đã được sử dụng",
        )

    if device.enrollment_expires_at is not None and now_utc > device.enrollment_expires_at:
        device.enrollment_code = None
        device.enrollment_expires_at = None
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép nối đã hết hạn sau 10 phút, vui lòng tạo mã mới trên Dashboard.",
        )

    access_token = generate_agent_token()
    refresh_token = generate_agent_token()
    access_expires_at = now_utc + timedelta(minutes=AGENT_ACCESS_TOKEN_EXPIRE_MINUTES)

    device.agent_token_hash = hash_password(access_token)
    device.access_token_expires_at = access_expires_at
    device.refresh_token_hash = hash_password(refresh_token)
    device.token_revoked_at = None
    device.device_name = payload.device_hostname.strip() or device.device_name
    if payload.device_fingerprint:
        device.device_fingerprint = payload.device_fingerprint.strip()[:256]
    device.is_enrolled = True
    device.enrollment_code = None
    device.enrollment_expires_at = None
    db.commit()

    client_ip = request.client.host if request and request.client else None
    _record_enroll_audit(
        db=db,
        actor=f"Agent:{payload.device_hostname}",
        action="ENROLL_VERIFIED",
        details=f"Thiết bị '{payload.device_hostname}' ghép nối thành công (ID={device.id}, child_id={device.child_id})",
        device_id=device.id,
        ip_address=client_ip,
        old_value='{"is_enrolled":false}',
        new_value=json.dumps(
            {
                "is_enrolled": True,
                "device_name": device.device_name,
                "has_fingerprint": bool(device.device_fingerprint),
            },
            ensure_ascii=False,
        ),
    )

    return {
        "device_id": device.id,
        "child_id": device.child_id,
        "child_name": device.child_name,
        "agent_token": access_token,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_in": AGENT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "access_token_expires_at": access_expires_at.isoformat(),
    }


@router.post("/refresh")
def refresh_agent_token_endpoint(
    payload: RefreshAgentTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Cấp mới Access Token (hạn 15 phút) cho OGK-Agent thông qua Refresh Token hợp lệ (F5 Trang 9).
    Từ chối ngay nếu thiết bị đã bị phụ huynh thu hồi (`token_revoked_at != None`) hoặc sai fingerprint.
    """
    check_rate_limit(request, max_requests=20, window_seconds=60)
    device = db.get(Device, payload.device_id)
    if (
        device is None
        or not device.is_enrolled
        or device.token_revoked_at is not None
        or not device.refresh_token_hash
        or not verify_password(payload.refresh_token, device.refresh_token_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Refresh token không hợp lệ hoặc thiết bị đã bị thu hồi.",
        )

    if (
        device.device_fingerprint
        and payload.device_fingerprint
        and payload.device_fingerprint.strip() != device.device_fingerprint
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Định danh phần cứng (device_fingerprint) không khớp với thiết bị đã đăng ký.",
        )

    now_utc = datetime.utcnow()
    new_access_token = generate_agent_token()
    access_expires_at = now_utc + timedelta(minutes=AGENT_ACCESS_TOKEN_EXPIRE_MINUTES)

    device.agent_token_hash = hash_password(new_access_token)
    device.access_token_expires_at = access_expires_at
    db.commit()

    return {
        "device_id": device.id,
        "agent_token": new_access_token,
        "access_token": new_access_token,
        "expires_in": AGENT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "access_token_expires_at": access_expires_at.isoformat(),
    }


@router.post("/{device_id}/revoke")
def revoke_device_token_endpoint(
    device_id: int,
    request: Request,
    parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    Thu hồi toàn bộ Access Token & Refresh Token khi gỡ thiết bị hoặc phát hiện bất thường (F5 Trang 9).
    Kiểm tra quyền sở hữu `device.parent_id == parent.id` chống IDOR.
    """
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    if device.parent_id != parent.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền thu hồi thiết bị này.",
        )

    now_utc = datetime.utcnow()
    device.is_enrolled = False
    device.agent_token_hash = None
    device.refresh_token_hash = None
    device.access_token_expires_at = None
    device.token_revoked_at = now_utc
    db.commit()

    client_ip = request.client.host if request and request.client else None
    _record_enroll_audit(
        db=db,
        actor=f"Parent:{parent.username}",
        action="REVOKE_DEVICE_TOKEN",
        details=f"Thu hồi quyền kết nối và hủy token của thiết bị '{device.device_name}' (ID={device.id})",
        device_id=device.id,
        ip_address=client_ip,
        old_value='{"is_enrolled":true}',
        new_value=json.dumps({"is_enrolled": False, "revoked_at": now_utc.isoformat()}),
    )

    return {
        "ok": True,
        "device_id": device.id,
        "revoked_at": now_utc.isoformat(),
        "message": f"Đã thu hồi token và ngắt quyền truy cập của thiết bị #{device.id}.",
    }