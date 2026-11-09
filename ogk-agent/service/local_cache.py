"""
FILE: ogk-agent/service/local_cache.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 1 & Giai đoạn 2
MỤC TIÊU: Lưu trữ chính sách (Policy) và hàng đợi sự kiện (Event Queue) vào SQLite cục bộ
          để đảm bảo Hoạt động ngoại tuyến (Offline Resilience) khi trẻ ngắt mạng Internet.
"""
import os
import sqlite3
import json
from contextlib import closing
from datetime import datetime
from typing import List, Dict, Any, Optional
from service.config import LOCAL_DB_PATH


class LocalCacheDB:
    def __init__(self, db_path: str = LOCAL_DB_PATH):
        self.db_path = db_path
        self._init_tables()

    def _connect(self) -> sqlite3.Connection:
        """
        Mở một kết nối mới cho mỗi thao tác (an toàn khi nhiều luồng cùng gọi).
        Luôn dùng kèm `closing(...)` để đóng file DB ngay sau khi dùng (tránh khóa file trên Windows).
        """
        return sqlite3.connect(self.db_path, timeout=10)

    def _init_tables(self):
        """Khởi tạo 3 bảng SQLite cục bộ trên máy trẻ."""
        db_dir = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(db_dir, exist_ok=True)
        with closing(self._connect()) as conn:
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

    # ------------------------------------------------------------------
    # Chính sách (Policy) - Giai đoạn 1
    # ------------------------------------------------------------------
    def save_policy(self, version: int, policy_dict: Dict[str, Any]):
        """Ghi đè bản sao chính sách mới nhất vào bảng `cached_policy`."""
        policy_json_str = json.dumps(policy_dict, ensure_ascii=False)
        with closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO cached_policy (id, version, policy_json, updated_at)
                VALUES (1, ?, ?, datetime('now'));
                """,
                (version, policy_json_str),
            )
            conn.commit()

    def load_policy(self) -> Optional[Dict[str, Any]]:
        """Đọc bản sao chính sách từ SQLite cục bộ khi Service khởi động."""
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT policy_json FROM cached_policy WHERE id = 1;").fetchone()
            if row and row[0]:
                return json.loads(row[0])
            return None

    # ------------------------------------------------------------------
    # Hàng đợi sự kiện Offline - Giai đoạn 2
    # ------------------------------------------------------------------
    def enqueue_event(self, event_dict: Dict[str, Any]):
        """Đẩy một sự kiện mới vào hàng đợi `offline_events_queue`."""
        event_json_str = json.dumps(event_dict, ensure_ascii=False, default=str)
        created_at = datetime.now().isoformat(timespec="seconds")
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO offline_events_queue (event_json, created_at) VALUES (?, ?);",
                (event_json_str, created_at),
            )
            conn.commit()

    def pop_pending_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Lấy tối đa `limit` sự kiện đang chờ trong `offline_events_queue` (cũ nhất trước).
        Mỗi phần tử trả về có thêm khóa `"id"` là mã dòng trong hàng đợi.
        LƯU Ý: Hàm này CHƯA xóa sự kiện. Chỉ khi Server trả về HTTP 200 OK mới gọi
        `delete_events_by_ids([...])` để xóa, tránh mất dữ liệu khi đứt mạng giữa chừng.
        """
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, event_json FROM offline_events_queue ORDER BY id ASC LIMIT ?;",
                (int(limit),),
            ).fetchall()

        events: List[Dict[str, Any]] = []
        for row_id, event_json_str in rows:
            try:
                event = json.loads(event_json_str)
            except (TypeError, json.JSONDecodeError):
                event = {"raw": event_json_str}
            if not isinstance(event, dict):
                event = {"value": event}
            event["id"] = row_id
            events.append(event)
        return events

    def delete_events_by_ids(self, ids: List[int]):
        """Xóa các sự kiện đã được Server xác nhận nhận thành công (HTTP 200 OK)."""
        if not ids:
            return
        with closing(self._connect()) as conn:
            conn.executemany(
                "DELETE FROM offline_events_queue WHERE id = ?;",
                [(int(i),) for i in ids],
            )
            conn.commit()

    def count_pending_events(self) -> int:
        """Đếm số sự kiện đang tồn đọng trong hàng đợi (phục vụ kiểm thử / hiển thị)."""
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM offline_events_queue;").fetchone()
            return int(row[0]) if row else 0

    # ------------------------------------------------------------------
    # Số giây đã sử dụng trong ngày - Giai đoạn 2
    # ------------------------------------------------------------------
    def save_daily_usage(self, date_str: str, used_seconds: int):
        """Lưu số giây đã dùng của ngày `date_str` (YYYY-MM-DD) để không mất khi khởi động lại máy."""
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO daily_usage_state (date_str, used_seconds) VALUES (?, ?);",
                (date_str, int(used_seconds)),
            )
            conn.commit()

    def load_daily_usage(self, date_str: str) -> int:
        """Đọc số giây đã dùng của ngày `date_str`; nếu chưa có (sang ngày mới) trả về 0."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT used_seconds FROM daily_usage_state WHERE date_str = ?;",
                (date_str,),
            ).fetchone()
            return int(row[0]) if row and row[0] is not None else 0
