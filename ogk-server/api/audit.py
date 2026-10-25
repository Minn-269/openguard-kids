"""
FILE: ogk-server/api/audit.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 4
MỤC TIÊU: Truy xuất Nhật ký kiểm toán (Audit Log) có phân trang để đảm bảo tính minh bạch.
"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from core.database import get_db

router = APIRouter()


@router.get("")
def list_audit_logs(
    device_id: int = Query(default=None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """
    TODO [SV1 - Tuần 4]: Truy vấn bảng `audit_logs` sắp xếp mới nhất lên đầu (`ORDER BY created_at DESC`)
    kèm phân trang (`offset`, `limit`).
    """
    return {"page": page, "page_size": page_size, "items": []}
