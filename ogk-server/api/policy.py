"""
FILE: ogk-server/api/policy.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 3
MỤC TIÊU: Đọc và cập nhật chính sách quản lý thiết bị (Quota ngày, Lịch tuần, App Blacklist/Whitelist,
          App SHA-256 Blacklist, DNS Filtering, SafeSearch) kèm chữ ký toàn vẹn HMAC-SHA256,
          kiểm tra quyền sở hữu chống IDOR và ghi Nhật ký kiểm toán (Audit Log).
"""
import hashlib
import hmac
import inspect
import json
import os
import sys
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request, status
from pydantic import Field
from sqlalchemy.orm import Session

# Đảm bảo import được gói `shared` bất kể chạy server từ thư mục nào
_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from api.deps import get_authenticated_device, get_current_parent
from core.config import settings
from core.database import get_db
from models.device import Device
from models.parent import Parent
from models.policy import Policy
from services.audit_service import record_audit_log
from services.ws_manager import ws_manager
from shared.constants import CMD_RELOAD_POLICY
from shared.schemas import PolicyPayload, WebFilter

router = APIRouter()


class PolicySignedPayload(PolicyPayload):
    """
    Mở rộng PolicyPayload đảm bảo luôn có đủ các trường Giai đoạn 3
    (tương thích cả trước và sau khi shared/schemas.py được cập nhật).
    """

    app_blacklist_sha256: List[str] = Field(
        default_factory=list,
        description="Danh sách mã băm SHA-256 của file .exe bị chặn",
    )
    safe_search_enabled: bool = Field(
        True,
        description="Bật/tắt cưỡng chế SafeSearch trên DNS Proxy",
    )
    hmac_signature: Optional[str] = Field(
        None,
        description="Chữ ký toàn vẹn HMAC-SHA256 của Policy",
    )


class PolicyUpdateRequest(PolicySignedPayload):
    """Schema nhận dữ liệu cập nhật chính sách từ Web Dashboard / Swagger UI."""

    pass


def _normalize_for_signing(value: Any) -> Any:
    """Chuyển đổi đệ quy các đối tượng Pydantic (vd: TimeSlot) sang dict/list chuẩn JSON."""
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {k: _normalize_for_signing(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_for_signing(item) for item in value]
    return value


def sign_policy_payload(policy_dict: Dict[str, Any], secret_key: Optional[str] = None) -> str:
    """
    Tạo chữ ký toàn vẹn HMAC-SHA256 cho nội dung chính sách (Policy).
    - Bỏ qua trường `hmac_signature` trước khi băm để đảm bảo tính nhất quán khi xác thực.
    - Sử dụng JSON chuẩn hóa (`sort_keys=True`, `separators=(",", ":")`) để Server và Agent
      luôn tạo ra cùng một chuỗi byte đầu vào.
    """
    normalized = _normalize_for_signing(policy_dict)
    if not isinstance(normalized, dict):
        raise TypeError("policy_dict phải là một dict hoặc Pydantic BaseModel.")

    payload_without_sig = {k: v for k, v in normalized.items() if k != "hmac_signature"}
    canonical_json_bytes = json.dumps(
        payload_without_sig,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    key_str = settings.JWT_SECRET_KEY if secret_key is None else secret_key
    return hmac.new(
        key_str.encode("utf-8"),
        canonical_json_bytes,
        hashlib.sha256,
    ).hexdigest()


def verify_policy_signature(policy_dict: Dict[str, Any], secret_key: Optional[str] = None) -> bool:
    """Kiểm tra tính hợp lệ của trường `hmac_signature` trong gói tin Policy."""
    normalized = _normalize_for_signing(policy_dict)
    if not isinstance(normalized, dict):
        return False
    provided_sig = normalized.get("hmac_signature")
    if not isinstance(provided_sig, str) or not provided_sig.strip():
        return False
    expected_sig = sign_policy_payload(normalized, secret_key=secret_key)
    return hmac.compare_digest(expected_sig, provided_sig.strip())


def _clean_string_list(items: Optional[List[str]], strip_dots: bool = False) -> List[str]:
    """Chuẩn hóa danh sách chuỗi về chữ thường, loại bỏ khoảng trắng và phần tử trùng lặp."""
    cleaned: List[str] = []
    seen = set()
    for item in items or []:
        if not item:
            continue
        val = item.strip().lower()
        if strip_dots:
            val = val.strip(".")
        if val and val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def _policy_to_unsigned_dict(policy: Policy) -> Dict[str, Any]:
    """Chuyển bản ghi ORM `Policy` sang dictionary đầy đủ trường (chưa có chữ ký)."""
    raw_blocked = policy.blocked_hours_json or {}
    normalized_blocked: Dict[str, List[Dict[str, str]]] = {}
    if isinstance(raw_blocked, dict):
        for day_key, slots in raw_blocked.items():
            clean_day = str(day_key).strip().lower()
            clean_slots: List[Dict[str, str]] = []
            for slot in slots or []:
                if isinstance(slot, dict) and "start" in slot and "end" in slot:
                    clean_slots.append({"start": str(slot["start"]), "end": str(slot["end"])})
                elif hasattr(slot, "start") and hasattr(slot, "end"):
                    clean_slots.append({"start": str(slot.start), "end": str(slot.end)})
            normalized_blocked[clean_day] = clean_slots

    safe_search = getattr(policy, "safe_search_enabled", True)
    sha256_list = getattr(policy, "app_blacklist_sha256_json", None) or []

    return {
        "version": int(policy.version or 1),
        "weekday_quota_minutes": int(policy.weekday_quota_minutes),
        "weekend_quota_minutes": int(policy.weekend_quota_minutes),
        "bonus_minutes_today": int(policy.bonus_minutes_today or 0),
        "is_emergency_locked": bool(policy.is_emergency_locked),
        "blocked_hours": normalized_blocked,
        "app_blacklist": list(policy.app_blacklist_json or []),
        "app_whitelist": list(policy.app_whitelist_json or []),
        "dns_blacklist": list(policy.dns_blacklist_json or []),
        "web_filter": WebFilter.model_validate(policy.web_filter_json or {}).model_dump(),
        "app_blacklist_sha256": list(sha256_list),
        "safe_search_enabled": True if safe_search is None else bool(safe_search),
    }


def build_signed_policy_payload(policy: Policy) -> PolicySignedPayload:
    """Đóng gói bản ghi `Policy` thành `PolicySignedPayload` kèm chữ ký `hmac_signature`."""
    unsigned_dict = _policy_to_unsigned_dict(policy)
    signature = sign_policy_payload(unsigned_dict)
    return PolicySignedPayload(**unsigned_dict, hmac_signature=signature)


def _record_policy_audit(
    db: Session,
    actor: str,
    action: str,
    details: str,
    device_id: int,
    ip_address: Optional[str],
    old_value: str,
    new_value: str,
):
    """
    Ghi nhận Audit Log tương thích cả trước và sau khi `audit_service.record_audit_log`
    được Văn Quân bổ sung thêm các tham số `ip_address`, `old_value`, `new_value`.
    """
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


def _authorize_policy_reader(
    device_id: int,
    authorization: Optional[str] = Header(default=None),
    access_token: Optional[str] = Cookie(default=None),
    x_agent_token: Optional[str] = Header(default=None),
    x_device_id: Optional[int] = Header(default=None),
    db: Session = Depends(get_db),
) -> Device:
    """
    Xác thực người đọc Policy:
      - Hỗ trợ Agent đã ghép nối (qua `X-Device-Id` + `X-Agent-Token`, chỉ được đọc thiết bị của chính mình).
      - Hỗ trợ Phụ huynh đăng nhập (qua JWT Bearer / Cookie, kiểm tra `device.parent_id == parent.id` chống IDOR).
    """
    if x_agent_token is not None and x_device_id is not None:
        auth_device = get_authenticated_device(
            x_agent_token=x_agent_token,
            x_device_id=x_device_id,
            db=db,
        )
        if auth_device.id != device_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Agent không có quyền đọc chính sách của thiết bị khác.",
            )
        return auth_device

    current_parent = get_current_parent(
        authorization=authorization,
        access_token=access_token,
        db=db,
    )
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    if device.parent_id != current_parent.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền xem chính sách của thiết bị này.",
        )
    return device


@router.get("/{device_id}", response_model=PolicySignedPayload)
def get_device_policy(
    device_id: int,
    device: Device = Depends(_authorize_policy_reader),
    db: Session = Depends(get_db),
):
    """Trả về chính sách hiện tại của thiết bị kèm chữ ký toàn vẹn HMAC-SHA256."""
    policy = db.query(Policy).filter(Policy.device_id == device.id).first()
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chưa có chính sách nào được cấu hình cho thiết bị này.",
        )
    return build_signed_policy_payload(policy)


@router.put("/{device_id}", response_model=PolicySignedPayload)
async def update_device_policy(
    device_id: int,
    payload: PolicyUpdateRequest,
    request: Request,
    current_parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    Phụ huynh cập nhật chính sách quản lý thiết bị:
      1. Kiểm tra quyền sở hữu thiết bị (`device.parent_id == current_parent.id`) chống IDOR.
      2. Lưu cấu hình cũ (`old_val_str`) phục vụ Nhật ký kiểm toán (Audit Log).
      3. Tăng `policy.version += 1` và cập nhật các trường được gửi lên.
      4. Ghi `AuditLog` kèm `actor`, `ip_address`, `old_value`, `new_value`.
      5. Đẩy lệnh `CMD_RELOAD_POLICY` qua WebSocket nếu Agent đang trực tuyến và trả về Policy đã ký HMAC.
    """
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    if device.parent_id != current_parent.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền chỉnh sửa chính sách của thiết bị này.",
        )

    policy = db.query(Policy).filter(Policy.device_id == device_id).first()
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy bản ghi chính sách của thiết bị này.",
        )

    old_val_str = json.dumps(
        _policy_to_unsigned_dict(policy),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    fields_set = payload.model_fields_set
    policy.version = (policy.version or 0) + 1

    if "weekday_quota_minutes" in fields_set:
        policy.weekday_quota_minutes = payload.weekday_quota_minutes
    if "weekend_quota_minutes" in fields_set:
        policy.weekend_quota_minutes = payload.weekend_quota_minutes
    if "bonus_minutes_today" in fields_set:
        policy.bonus_minutes_today = payload.bonus_minutes_today
    if "is_emergency_locked" in fields_set:
        policy.is_emergency_locked = payload.is_emergency_locked
    if "blocked_hours" in fields_set:
        policy.blocked_hours_json = {
            str(day).strip().lower(): [
                slot.model_dump() if hasattr(slot, "model_dump") else dict(slot)
                for slot in slots
            ]
            for day, slots in (payload.blocked_hours or {}).items()
        }
    if "app_blacklist" in fields_set:
        policy.app_blacklist_json = _clean_string_list(payload.app_blacklist)
    if "app_blacklist_sha256" in fields_set:
        policy.app_blacklist_sha256_json = _clean_string_list(payload.app_blacklist_sha256)
    if "app_whitelist" in fields_set:
        policy.app_whitelist_json = _clean_string_list(payload.app_whitelist)
    if "dns_blacklist" in fields_set:
        policy.dns_blacklist_json = _clean_string_list(payload.dns_blacklist, strip_dots=True)
    if "web_filter" in fields_set:
        # Merge partial API updates without losing a previously approved exception.
        merged = {**(policy.web_filter_json or {}), **payload.web_filter.model_dump(exclude_unset=True)}
        policy.web_filter_json = WebFilter.model_validate(merged).model_dump()
    if set((policy.web_filter_json or {}).get("allowlist", [])) & set(policy.dns_blacklist_json or []):
        raise HTTPException(status_code=422, detail="Một tên miền không thể nằm trong cả hai danh sách chặn và cho phép.")
    if "safe_search_enabled" in fields_set:
        policy.safe_search_enabled = bool(payload.safe_search_enabled)

    db.commit()
    db.refresh(policy)

    signed_policy = build_signed_policy_payload(policy)
    new_val_str = json.dumps(
        _policy_to_unsigned_dict(policy),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    client_ip = request.client.host if request and request.client else None
    _record_policy_audit(
        db=db,
        actor=f"Parent:{current_parent.username}",
        action="UPDATE_POLICY",
        details=f"Cập nhật chính sách thiết bị #{device_id} ('{device.device_name}') lên phiên bản v{policy.version}",
        device_id=device_id,
        ip_address=client_ip,
        old_value=old_val_str,
        new_value=new_val_str,
    )

    try:
        await ws_manager.send_command(
            device_id,
            CMD_RELOAD_POLICY,
            {"version": policy.version},
        )
    except Exception:
        pass

    return signed_policy
