"""
FILE: ogk-server/api/enroll.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 1
MỤC TIÊU: Ghép nối (Enroll) máy tính của trẻ vào tài khoản phụ huynh qua mã ghép nối 6 ký tự.
"""
from pydantic import BaseModel
from sqlalchemy.orm import Session
from fastapi import APIRouter, Depends, HTTPException, Request, status
from api.deps import get_current_parent
from core.database import get_db
from core.rate_limit import check_rate_limit
from core.security import generate_enrollment_code, generate_agent_token, hash_password
from models.parent import Parent
from models.device import Device
from models.policy import Policy
from services.audit_service import record_audit_log

router = APIRouter()


class CreateEnrollCodeRequest(BaseModel):
    child_name: str
    device_name: str = "Windows-11-PC"


class VerifyEnrollRequest(BaseModel):
    enrollment_code: str
    device_hostname: str


@router.post("/create-code")
def create_enrollment_code_endpoint(
    payload: CreateEnrollCodeRequest,
    parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    TODO [SV1 - Tuần 1]: Phụ huynh tạo hồ sơ máy của trẻ và nhận mã ghép nối 6 ký tự.
    Các bước thực hiện:
      1. Sinh `code = generate_enrollment_code()`.
      2. Tạo bản ghi `Device(child_name=..., enrollment_code=code, is_enrolled=False)`.
      3. Tạo luôn bản ghi `Policy` mặc định gắn với `device.id` vừa tạo.
      4. Trả về `device_id` và `enrollment_code` để phụ huynh nhập lên máy trẻ.
    """
    code = generate_enrollment_code()

    new_device = Device(
        parent_id=parent.id,
        child_name=payload.child_name,
        device_name=payload.device_name,
        enrollment_code=code,
        is_enrolled=False,
    )
    db.add(new_device)
    db.commit()
    db.refresh(new_device)

    default_policy = Policy(device_id=new_device.id)
    db.add(default_policy)
    db.commit()

    record_audit_log(
        db=db,
        actor=f"Parent:{parent.username}",
        action="CREATE_ENROLL_CODE",
        details=f"Tạo mã ghép nối cho thiết bị '{payload.device_name}' của '{payload.child_name}'",
        device_id=new_device.id,
    )

    return {"device_id": new_device.id, "enrollment_code": code}


@router.post("/verify")
def verify_enrollment_code_endpoint(
    payload: VerifyEnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    TODO [SV1 - Tuần 1]: OGK-Agent gửi mã ghép nối lên để nhận khóa xác thực riêng (`agent_token`).
    Các bước thực hiện:
      1. Tìm `Device` có `enrollment_code == payload.enrollment_code` và `is_enrolled == False`.
      2. Sinh `raw_token = generate_agent_token()`, lưu bản băm `hash_password(raw_token)` vào `device.agent_token_hash`.
      3. Đặt `device.is_enrolled = True` và xóa `device.enrollment_code = None` (mã chỉ dùng 1 lần).
      4. Ghi `AuditLog` sự kiện ghép nối thành công và trả về `{"device_id": device.id, "agent_token": raw_token}`.
    """
    check_rate_limit(request, max_requests=5, window_seconds=60)
    code = payload.enrollment_code.strip().upper()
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

    raw_token = generate_agent_token()
    device.agent_token_hash = hash_password(raw_token)
    device.device_name = payload.device_hostname
    device.is_enrolled = True
    device.enrollment_code = None
    db.commit()

    record_audit_log(
        db=db,
        actor=f"Agent:{payload.device_hostname}",
        action="ENROLL_VERIFIED",
        details=f"Thiết bị '{payload.device_hostname}' ghép nối thành công (ID={device.id})",
        device_id=device.id,
    )

    return {
        "device_id": device.id,
        "agent_token": raw_token,
        "child_name": device.child_name,
    }