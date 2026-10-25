"""
FILE: ogk-agent/service/local_cache.py
PHỤ TRÁCH: Sinh viên 3 - Tuần 1 & Tuần 3
MỤC TIÊU: Lưu trữ chính sách (Policy) và hàng đợi sự kiện (Event Queue) vào SQLite cục bộ
          để đảm bảo Hoạt động ngoại tuyến (Offline Resilience) khi trẻ ngắt mạng Internet.
"""
import sqlite3
import json
from typing import List, Dict, Any, Optional
from service.config import LOCAL_DB_PATH


class LocalCacheDB:
    def __init__(self, db_path: str = LOCAL_DB_PATH):
        self.db_path = db_path
        self._init_tables()

    def _init_tables(self):
        """
        TODO [SV3 - Tuần 1]: Tạo các bảng SQLite cục bộ trên máy trẻ.
        Yêu cầu cần tạo 3 bảng:
          1. `cached_policy (id INTEGER PRIMARY KEY, version INTEGER, policy_json TEXT, updated_at TEXT)`
             -> Lưu bản sao chính sách mới nhất để ngay cả khi trẻ rút dây mạng và khởi động lại máy,
                Service vẫn đọc được hạn mức thời gian và danh sách cấm.
          2. `offline_events_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, event_json TEXT, created_at TEXT)`
             -> Lưu tạm mọi sự kiện vi phạm hoặc thống kê thời gian khi mất kết nối tới OGK-Server.
          3. `daily_usage_state (date_str TEXT PRIMARY KEY, used_seconds INTEGER)`
             -> Lưu số giây đã sử dụng trong ngày để không bị reset về 0 nếu máy tính khởi động lại.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass

    def save_policy(self, version: int, policy_dict: Dict[str, Any]):
        """TODO [SV3 - Tuần 1]: Ghi đè bản sao chính sách mới nhất vào bảng `cached_policy`."""
        pass

    def load_policy(self) -> Optional[Dict[str, Any]]:
        """TODO [SV3 - Tuần 1]: Đọc bản sao chính sách từ SQLite cục bộ khi Service khởi động."""
        return None

    def enqueue_event(self, event_dict: Dict[str, Any]):
        """TODO [SV3 - Tuần 3]: Đẩy một sự kiện mới vào hàng đợi `offline_events_queue`."""
        pass

    def pop_pending_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        """
        TODO [SV3 - Tuần 3]: Lấy tối đa `limit` sự kiện đang chờ trong `offline_events_queue`
        để `sync_client.py` gửi bù lên Server khi có mạng trở lại.
        Lưu ý: Chỉ xóa các sự kiện này khỏi bảng sau khi Server đã trả về HTTP 200 OK!
        """
        return []
