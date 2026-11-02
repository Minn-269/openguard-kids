"""
PHỤ TRÁCH: Văn Quân - Giai đoạn 1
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
        """Khởi tạo 3 bảng SQLite cục bộ trên máy trẻ."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS cached_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS offline_events_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_usage_state (
                    date_str TEXT PRIMARY KEY,
                    used_seconds INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.commit()

    def save_policy(self, version: int, policy_dict: Dict[str, Any]):
        """Ghi đè bản sao chính sách mới nhất vào bảng `cached_policy`."""
        policy_json_str = json.dumps(policy_dict, ensure_ascii=False)
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT OR REPLACE INTO cached_policy (id, version, policy_json, updated_at)
                VALUES (1, ?, ?, datetime('now'));
                """,
                (version, policy_json_str),
            )
            conn.commit()

    def load_policy(self) -> Optional[Dict[str, Any]]:
        """Đọc bản sao chính sách từ SQLite cục bộ khi Service khởi động."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT policy_json FROM cached_policy WHERE id = 1;")
            row = cursor.fetchone()
            if row and row[0]:
                return json.loads(row[0])
            return None

    def enqueue_event(self, event_dict: Dict[str, Any]):
        """TODO [Tuần 3]: Đẩy một sự kiện mới vào hàng đợi `offline_events_queue`."""
        pass

    def pop_pending_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        """TODO [Tuần 3]: Lấy tối đa `limit` sự kiện đang chờ trong `offline_events_queue`."""
        return []