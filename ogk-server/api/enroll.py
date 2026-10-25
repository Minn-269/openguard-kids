"""
FILE: ogk-server/api/enroll.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 1
MỤC TIÊU: Ghép nối (Enroll) máy tính của trẻ vào tài khoản phụ huynh qua mã ghép nối 6 ký tự.
"""
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
from core.database import get_db

router = APIRouter()


class CreateEnrollCodeRequest(BaseModel):
    child_name: str
    device_name: str = "Windows-11-PC"


class VerifyEnrollRequest(BaseModel):
    enrollment_code: str
    device_hostname: str


@router.post("/create-code")
def create_enrollment_code_endpoint(payload: CreateEnrollCodeRequest, db: Session = Depends(get_db)):
    """
    TODO [SV1 - Tuần 1]: Phụ huynh tạo hồ sơ máy của trẻ và nhận mã ghép nối 6 ký tự.
    Các bước thực hiện:
      1. Sinh `code = generate_enrollment_code()`.
      2. Tạo bản ghi `Device(child_name=..., enrollment_code=code, is_enrolled=False)`.
      3. Tạo luôn bản ghi `Policy` mặc định gắn với `device.id` vừa tạo.
      4. Trả về `device_id` và `enrollment_code` để phụ huynh nhập lên máy trẻ.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    return {"message": "TODO: SV1 sinh mã ghép nối 6 ký tự"}


@router.post("/verify")
def verify_enrollment_code_endpoint(payload: VerifyEnrollRequest, db: Session = Depends(get_db)):
    """
    TODO [SV1 - Tuần 1]: OGK-Agent gửi mã ghép nối lên để nhận khóa xác thực riêng (`agent_token`).
    Các bước thực hiện:
      1. Tìm `Device` có `enrollment_code == payload.enrollment_code` và `is_enrolled == False`.
      2. Sinh `raw_token = generate_agent_token()`, lưu bản băm `hash_password(raw_token)` vào `device.agent_token_hash`.
      3. Đặt `device.is_enrolled = True` và xóa `device.enrollment_code = None` (mã chỉ dùng 1 lần).
      4. Ghi `AuditLog` sự kiện ghép nối thành công và trả về `{"device_id": device.id, "agent_token": raw_token}`.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    return {"message": "TODO: SV1 xác thực mã ghép nối và cấp agent_token"}
