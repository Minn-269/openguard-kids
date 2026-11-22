"""
FILE: ogk-agent/service/sync_client.py
PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 2 & Tuần 3
MỤC TIÊU: Đảm nhiệm 2 kênh truyền thông mạng giữa OGK-Agent và OGK-Server qua TLS 1.2+:
          1. Kênh Heartbeat định kỳ mỗi 60 giây (HTTPS POST) kèm đồng bộ bù khi mất mạng.
          2. Kênh WebSocket thời gian thực (< 2 giây) nhận lệnh khẩn cấp từ phụ huynh.
"""
import asyncio
from datetime import datetime
import logging
import os
import time
from typing import Any, Dict, List, Optional
import uuid

import httpx

logger = logging.getLogger("OGKSyncClient")


class AgentSyncClient:
    def __init__(self, server_url: str, device_id: int, agent_token: str, ca_cert_path: str, local_cache, policy_enforcer):
        self.server_url = server_url.rstrip("/")
        self.device_id = device_id
        self.agent_token = agent_token
        self.ca_cert_path = ca_cert_path
        self.local_cache = local_cache
        self.policy_enforcer = policy_enforcer
        self.last_server_sync_at: Optional[datetime] = None

    def _build_event_item(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Chuẩn hóa 1 bản ghi sự kiện từ `local_cache` thành gói tin gửi lên Server."""
        raw_key = row.get("idempotency_key")
        if isinstance(raw_key, str) and raw_key.strip():
            idem_key = raw_key.strip()
        elif row.get("id") is not None:
            # Khóa ổn định cho các bản ghi cũ chưa có UUID để retry không sinh khóa mới
            idem_key = f"local-{self.device_id}-{row['id']}-{row.get('occurred_at', '')}"
        else:
            idem_key = str(uuid.uuid4())

        occurred_at = row.get("occurred_at")
        if isinstance(occurred_at, datetime):
            occurred_at_str = occurred_at.isoformat()
        elif isinstance(occurred_at, str) and occurred_at.strip():
            occurred_at_str = occurred_at.strip()
        else:
            occurred_at_str = datetime.utcnow().isoformat()

        return {
            "idempotency_key": idem_key,
            "event_type": str(row.get("event_type") or "UNKNOWN"),
            "target_name": str(row.get("target_name") or "unknown"),
            "reason": str(row.get("reason") or ""),
            "duration_seconds": max(0, int(row.get("duration_seconds") or 0)),
            "occurred_at": occurred_at_str,
        }

    def send_heartbeat_once(self) -> bool:
        """
        TODO [SV2 - Tuần 2 & Tuần 3]: Gửi 1 gói tin Heartbeat qua HTTPS POST `/events/heartbeat`.
        Các bước thực hiện:
          1. Lấy danh sách sự kiện đang tồn đọng trong `self.local_cache.pop_pending_events()`.
          2. Đóng gói JSON `HeartbeatRequest` (gồm `device_id`, `current_policy_version`, `used_minutes_today`, `events_batch`).
          3. Dùng `httpx.Client(verify=self.ca_cert_path, timeout=10.0)` gửi POST kèm header:
             `X-Device-Id` và `X-Agent-Token`.
          4. Nếu thành công (HTTP 200):
             - Xóa các sự kiện đã gửi thành công khỏi hàng đợi SQLite cục bộ.
             - Kiểm tra trường `policy_updated` trong `HeartbeatResponse`: nếu `True`, lưu `latest_policy`
               vào `self.local_cache` và cập nhật nóng cho `self.policy_enforcer`.
          5. Nếu lỗi mạng (`httpx.RequestError`):
             - Giữ nguyên các sự kiện trong SQLite cục bộ để chu kỳ 60 giây tiếp theo tự động gửi bù (Offline Resilience).
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pending_rows: List[Dict[str, Any]] = []
        if self.local_cache is not None and hasattr(self.local_cache, "pop_pending_events"):
            pending_rows = self.local_cache.pop_pending_events(limit=50)

        sent_ids: List[int] = [
            int(row["id"]) for row in pending_rows if isinstance(row, dict) and row.get("id") is not None
        ]
        events_batch = [
            self._build_event_item(row) for row in pending_rows if isinstance(row, dict)
        ]

        current_policy = getattr(self.policy_enforcer, "current_policy", None) or {}
        current_policy_version = int(current_policy.get("version", 0))

        counter = getattr(self.policy_enforcer, "counter", None)
        used_seconds = getattr(counter, "used_seconds_today", 0) if counter is not None else 0
        used_minutes_today = max(0, int(used_seconds // 60))

        active_app: Optional[str] = None
        app_controller = getattr(self.policy_enforcer, "app_controller", None)
        if app_controller is not None and callable(getattr(app_controller, "get_active_foreground_app", None)):
            try:
                active_app = app_controller.get_active_foreground_app()
            except Exception:
                active_app = None

        payload = {
            "device_id": int(self.device_id),
            "current_policy_version": current_policy_version,
            "used_minutes_today": used_minutes_today,
            "active_app": active_app,
            "events_batch": events_batch,
        }

        headers = {
            "X-Device-Id": str(self.device_id),
            "X-Agent-Token": str(self.agent_token),
        }

        verify_ssl: Any = self.ca_cert_path if (self.ca_cert_path and os.path.exists(self.ca_cert_path)) else False
        if verify_ssl is False and self.server_url.startswith("https://"):
            logger.warning(
                f"[SyncClient] Không tìm thấy chứng chỉ TLS tại '{self.ca_cert_path}', tạm tắt verify SSL."
            )

        url = f"{self.server_url}/events/heartbeat"
        try:
            with httpx.Client(verify=verify_ssl, timeout=10.0) as client:
                response = client.post(url, json=payload, headers=headers)
        except httpx.RequestError as exc:
            logger.warning(
                f"[SyncClient] Mất kết nối tới Server ({exc}). "
                f"Giữ nguyên {len(sent_ids)} sự kiện trong SQLite cục bộ để gửi bù ở chu kỳ sau."
            )
            return False

        if response.status_code != 200:
            logger.warning(
                f"[SyncClient] Heartbeat bị Server từ chối (HTTP {response.status_code}): {response.text}"
            )
            return False

        # HTTP 200 OK -> xóa các sự kiện đã đồng bộ thành công khỏi hàng đợi cục bộ
        if sent_ids and self.local_cache is not None and hasattr(self.local_cache, "delete_events_by_ids"):
            self.local_cache.delete_events_by_ids(sent_ids)

        # Lưu mốc đồng bộ thành công cuối cùng (phục vụ kiểm tra hết hạn chính sách sau N=7 ngày)
        self.last_server_sync_at = datetime.now()
        if self.policy_enforcer is not None and callable(getattr(self.policy_enforcer, "mark_server_synced", None)):
            self.policy_enforcer.mark_server_synced(self.last_server_sync_at)

        try:
            resp_data = response.json()
        except ValueError as exc:
            logger.error(f"[SyncClient] Phản hồi Heartbeat không phải JSON hợp lệ: {exc}")
            return False

        if resp_data.get("policy_updated") and resp_data.get("latest_policy"):
            latest_policy = resp_data["latest_policy"]
            if self.policy_enforcer is not None and callable(getattr(self.policy_enforcer, "reload_policy", None)):
                reloaded = self.policy_enforcer.reload_policy(latest_policy)
                if reloaded:
                    logger.info(
                        f"[SyncClient] Đã đồng bộ chính sách mới v{latest_policy.get('version')} từ Server."
                    )
                else:
                    logger.error(
                        "[SyncClient] PolicyEnforcer từ chối chính sách mới từ Server (kiểm tra chữ ký HMAC)."
                    )
            elif self.local_cache is not None and hasattr(self.local_cache, "save_policy"):
                self.local_cache.save_policy(int(latest_policy.get("version", 1)), latest_policy)

        return True

    async def listen_websocket_commands(self):
        """
        TODO [SV2 - Tuần 3]: Kết nối WebSocket (`wss://.../commands/ws/{device_id}`) và tự động kết nối lại nếu đứt mạng.
        Các bước thực hiện:
          1. Đổi tiền tố `https://` của `self.server_url` thành `wss://`.
          2. Tạo `ssl_context = ssl.create_default_context(cafile=self.ca_cert_path)`.
          3. Dùng vòng lặp `while True:` bọc quanh `async with websockets.connect(ws_url, ssl=ssl_context, extra_headers=...) as ws:`.
          4. Khi nhận được gói tin JSON từ Server (`await ws.recv()`):
             - Nếu `command == "LOCK_NOW"`: bật cờ khóa khẩn và gọi `policy_enforcer.enforce_cycle()` ngay lập tức.
             - Nếu `command == "ADD_TIME"`: cộng số phút được duyệt vào `bonus_minutes_today` và báo cho Tray UI.
             - Nếu `command == "RELOAD_POLICY"`: gọi ngay `self.send_heartbeat_once()` để kéo Policy mới về.
          5. Nếu mất kết nối mạng, chờ `await asyncio.sleep(5)` rồi tự động kết nối lại (Exponential Backoff).
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass
