"""
FILE: ogk-server/api/reports.py
PHỤ TRÁCH: Sinh viên 4 & Sinh viên 1 - Tuần 4
MỤC TIÊU: Tổng hợp dữ liệu thống kê cho biểu đồ trên Dashboard phụ huynh.
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from core.database import get_db

router = APIRouter()


@router.get("/{device_id}/summary")
def get_usage_report_summary(device_id: int, db: Session = Depends(get_db)):
    """
    TODO [SV4 & SV1 - Tuần 4]: Tổng hợp số liệu báo cáo (Mục 4.1.4 trong Đặc tả).
    Yêu cầu trả về JSON gồm 3 nhóm dữ liệu để vẽ biểu đồ:
      1. Tổng thời gian sử dụng máy theo từng ngày trong 7 ngày gần nhất.
      2. Top 5 ứng dụng (.exe) sử dụng nhiều nhất hoặc bị chặn nhiều nhất (GROUP BY target_name).
      3. Danh sách các tên miền (website) đã bị DNS Proxy chặn kèm thời점 và lý do.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    return {
        "device_id": device_id,
        "daily_usage_minutes": [],
        "top_blocked_apps": [],
        "top_blocked_domains": [],
    }
