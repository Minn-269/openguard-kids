"""
FILE: ogk-agent/service/ipc_server.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 3
MỤC TIÊU: Máy chủ giao tiếp nội bộ (IPC) giữa Windows Service (quyền SYSTEM) và Tray UI (quyền User)
          qua cổng TCP `127.0.0.1:49152` có xác thực bằng `Local Token` và theo dõi nhịp tim
          của Tray UI để đáp ứng yêu cầu Chống lạm dụng (Anti-stalkerware - F5).
"""

import hmac
import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
from datetime import datetime
from typing import Any

_AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_ROOT_DIR = os.path.dirname(_AGENT_DIR)
for _path in (_AGENT_DIR, _ROOT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from service.config import LOCAL_TOKEN_FILE
from service.sync_client import should_trust_env_proxy

try:
    from shared import constants as _shared_constants
except ImportError:
    _shared_constants = None

logger = logging.getLogger("OGKIPCServer")

_MAX_IPC_MESSAGE_BYTES = 1024 * 1024  # Giới hạn 1 MB chống tràn bộ nhớ trên loopback
_FALLBACK_IPC_PORTS = (39152, 39153, 39154)  # Ngoài dải Ephemeral Port 49152-65535 của Windows


def _get_warning_thresholds():
    if _shared_constants is not None and hasattr(_shared_constants, "GRACE_PERIOD_SECONDS"):
        return list(getattr(_shared_constants, "WARNING_THRESHOLDS_MINUTES", [10, 5, 1]))
    return [10, 5, 1]


class LocalIPCServer:
    """
    Máy chủ TCP cục bộ tại `127.0.0.1:49152` xác thực mọi gói tin bằng `Local Token`
    lưu trong `./agent_data/ipc_token.txt`.
    Đồng thời ghi nhận mốc `self.last_tray_ping` mỗi khi Tray UI gửi yêu cầu hợp lệ
    để phát hiện nếu biểu tượng Tray UI bị ẩn/tắt trái phép (Chống lạm dụng F5).
    """

    def __init__(
        self,
        policy_enforcer,
        sync_client,
        host: str = "127.0.0.1",
        port: int = 49152,
        token_file_path: str = LOCAL_TOKEN_FILE,
        tray_timeout_seconds: float = 60.0,
        require_tray_ui: bool = False,
    ):
        self.policy_enforcer = policy_enforcer
        self.sync_client = sync_client
        self.host = host
        self.port = int(port)
        self.token_file_path = token_file_path
        self.tray_timeout_seconds = float(tray_timeout_seconds)
        self.require_tray_ui = bool(
            require_tray_ui or os.getenv("OGK_STRICT_TRAY_HEARTBEAT") == "1"
        )

        self.last_tray_ping: float | None = None
        self._started_at: float = time.monotonic()
        self._running: bool = False
        self._server_sock: socket.socket | None = None
        self.policy_change_history: list = []
        self._last_policy_snapshot: tuple | None = None
        self.local_token: str = self._init_local_token()

    def _init_local_token(self) -> str:
        """Sinh Local Token ngẫu nhiên 192-bit và ghi ra file cấu hình IPC cục bộ."""
        token = secrets.token_hex(24)
        token_dir = os.path.dirname(os.path.abspath(self.token_file_path))
        os.makedirs(token_dir, exist_ok=True)
        with open(self.token_file_path, "w", encoding="utf-8") as f:
            f.write(token)
        return token

    def is_tray_ui_alive(self, timeout_seconds: float | None = None) -> bool:
        """
        Kiểm tra Tray UI còn đang hiển thị và gửi nhịp tim đều đặn hay không (F5 - Chống lạm dụng):
          - Nếu Tray UI từng kết nối (`last_tray_ping` khác None): trả về False nếu quá `timeout_seconds`
            (mặc định 60 giây) không nhận được tín hiệu mới.
          - Nếu Tray UI chưa từng kết nối kể từ lúc Service khởi chạy:
            + Khi bật `require_tray_ui=True` (chế độ nghiêm ngặt Production): chỉ cho phép
              trong cửa sổ khởi động `timeout_seconds` đầu tiên, sau đó trả về False.
            + Khi `require_tray_ui=False` (chế độ debug/kiểm thử GĐ3 khi chưa chạy Tray UI):
              trả về True để không làm gián đoạn quá trình test Service độc lập.
        """
        timeout = self.tray_timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        now_mono = time.monotonic()
        if self.last_tray_ping is None:
            if self.require_tray_ui:
                return (now_mono - self._started_at) <= timeout
            return True
        return (now_mono - self.last_tray_ping) <= timeout

    def _drain_pending_ui_notifications(self, enforcer) -> list:
        """
        Rút toàn bộ thông báo phản hồi từ phụ huynh (`pending_ui_notifications` do WebSocket đẩy vào
        `PolicyEnforcer`) để chuyển sang `main_tray.py` hiển thị cho trẻ và lưu vào nhật ký minh bạch.
        """
        if enforcer is None:
            return []
        lock = getattr(enforcer, "_lock", None)
        drained = []
        if lock is not None:
            with lock:
                raw_queue = getattr(enforcer, "pending_ui_notifications", None)
                if isinstance(raw_queue, list) and raw_queue:
                    drained = list(raw_queue)
                    raw_queue.clear()
        else:
            raw_queue = getattr(enforcer, "pending_ui_notifications", None)
            if isinstance(raw_queue, list) and raw_queue:
                drained = list(raw_queue)
                raw_queue.clear()

        now_str = datetime.now().strftime("%H:%M:%S %d/%m")
        for item in drained:
            if isinstance(item, dict):
                action = str(item.get("title") or item.get("command") or "Phản hồi từ bố mẹ")
                note = item.get("parent_note") or item.get("message") or ""
                detail = str(note)
            else:
                action = "Thông báo từ bố mẹ"
                detail = str(item)
            self.policy_change_history.append({"time": now_str, "action": action, "detail": detail})

        if len(self.policy_change_history) > 30:
            self.policy_change_history = self.policy_change_history[-30:]
        return drained

    def _record_policy_snapshot_if_changed(self, policy: dict[str, Any]) -> None:
        """Ghi nhận nhật ký minh bạch hai chiều (NT5) mỗi khi phiên bản hoặc phút thưởng thay đổi."""
        snapshot = (
            int(policy.get("version", 1)),
            int(policy.get("weekday_quota_minutes", 120)),
            int(policy.get("weekend_quota_minutes", 180)),
            int(policy.get("bonus_minutes_today", 0)),
            bool(policy.get("is_emergency_locked", False)),
        )
        if self._last_policy_snapshot is None:
            self._last_policy_snapshot = snapshot
            return
        if snapshot != self._last_policy_snapshot:
            old_ver, _, _, old_bonus, old_lock = self._last_policy_snapshot
            new_ver, wd_q, we_q, new_bonus, new_lock = snapshot
            self._last_policy_snapshot = snapshot
            now_str = datetime.now().strftime("%H:%M:%S %d/%m")
            if new_bonus > old_bonus:
                action = f"Bố mẹ cộng thêm +{new_bonus - old_bonus} phút"
            elif new_lock != old_lock:
                action = "Bố mẹ khóa máy khẩn cấp" if new_lock else "Bố mẹ mở khóa máy"
            else:
                action = f"Cập nhật quy tắc v{old_ver} -> v{new_ver}"
            detail = f"Hạn mức {wd_q}p/{we_q}p, tổng thưởng hôm nay: +{new_bonus}p."
            self.policy_change_history.append({"time": now_str, "action": action, "detail": detail})
            if len(self.policy_change_history) > 30:
                self.policy_change_history = self.policy_change_history[-30:]

    def _handle_get_status(self) -> dict[str, Any]:
        """Xử lý action `GET_STATUS`: trả về số phút còn lại, cảnh báo mốc 10/5/1p, ân hạn và sự kiện chặn."""
        enforcer = self.policy_enforcer
        if enforcer is None:
            return {
                "ok": True,
                "remaining_minutes": 0,
                "used_minutes_today": 0,
                "bonus_minutes_today": 0,
                "policy_version": 0,
                "is_emergency_locked": False,
                "is_within_blocked_schedule": False,
                "in_grace_period": False,
                "grace_seconds_remaining": 0,
                "warning_thresholds": _get_warning_thresholds(),
                "active_warning": None,
                "recent_blocked_events": [],
                "latest_blocked_event": None,
                "pending_ui_notifications": [],
                "tray_ui_alive": self.is_tray_ui_alive(),
                "enforcement_paused": False,
            }

        policy = dict(getattr(enforcer, "current_policy", None) or {})
        self._record_policy_snapshot_if_changed(policy)
        remaining_minutes = enforcer.get_remaining_minutes_today()
        counter = getattr(enforcer, "counter", None)
        used_minutes_today = int(getattr(counter, "used_seconds_today", 0) // 60)
        is_blocked_schedule = enforcer.is_within_blocked_schedule(datetime.now())
        recent_events = list(getattr(enforcer, "recent_blocked_events", []) or [])
        latest_event = recent_events[-1] if recent_events else None
        pending_notifications = self._drain_pending_ui_notifications(enforcer)

        return {
            "ok": True,
            "remaining_minutes": remaining_minutes,
            "used_minutes_today": used_minutes_today,
            "bonus_minutes_today": int(policy.get("bonus_minutes_today", 0)),
            "policy_version": int(policy.get("version", 1)),
            "is_emergency_locked": bool(policy.get("is_emergency_locked", False)),
            "is_within_blocked_schedule": bool(is_blocked_schedule),
            "in_grace_period": bool(getattr(enforcer, "in_grace_period", False)),
            "grace_seconds_remaining": int(getattr(enforcer, "grace_seconds_remaining", 0)),
            "warning_thresholds": _get_warning_thresholds(),
            "active_warning": getattr(enforcer, "active_warning", None),
            "recent_blocked_events": recent_events,
            "latest_blocked_event": latest_event,
            "pending_ui_notifications": pending_notifications,
            "tray_ui_alive": self.is_tray_ui_alive(),
            "enforcement_paused": bool(getattr(enforcer, "enforcement_paused", False)),
        }

    def _handle_get_transparency_info(self) -> dict[str, Any]:
        """Xử lý action `GET_TRANSPARENCY_INFO`: cung cấp thông tin minh bạch cho Màn hình trẻ em."""
        enforcer = self.policy_enforcer
        policy = dict(getattr(enforcer, "current_policy", None) or {}) if enforcer else {}
        if policy:
            self._record_policy_snapshot_if_changed(policy)
        counter = getattr(enforcer, "counter", None) if enforcer else None
        used_minutes_today = int(getattr(counter, "used_seconds_today", 0) // 60)
        remaining_minutes = enforcer.get_remaining_minutes_today() if enforcer else 0

        last_sync = getattr(enforcer, "last_server_sync_at", None) if enforcer else None
        if isinstance(last_sync, datetime):
            last_sync_str = last_sync.isoformat(timespec="seconds")
        else:
            last_sync_str = str(last_sync) if last_sync is not None else None

        server_url = getattr(self.sync_client, "server_url", None) if self.sync_client else None
        device_id = getattr(self.sync_client, "device_id", None) if self.sync_client else None

        permanent_allowlist = list(
            getattr(
                _shared_constants,
                "PERMANENT_ALLOWLIST_DOMAINS",
                ["tongdai111.vn", "baovetreem.gov.vn", "moet.gov.vn", "hcmus.edu.vn"],
            )
        )
        for suffix in ("*.edu.vn", "*.gov.vn"):
            if suffix not in permanent_allowlist:
                permanent_allowlist.append(suffix)

        return {
            "ok": True,
            "managed_by": {
                "role": "Phụ huynh (OpenGuard Kids)",
                "device_id": device_id,
                "server_url": server_url,
                "server_connected": self.sync_client is not None,
                "last_server_sync_at": last_sync_str,
            },
            "quota": {
                "policy_version": int(policy.get("version", 1)),
                "weekday_quota_minutes": int(policy.get("weekday_quota_minutes", 120)),
                "weekend_quota_minutes": int(policy.get("weekend_quota_minutes", 180)),
                "bonus_minutes_today": int(policy.get("bonus_minutes_today", 0)),
                "used_minutes_today": used_minutes_today,
                "remaining_minutes": remaining_minutes,
                "blocked_hours": policy.get("blocked_hours", {}),
            },
            "restrictions": {
                "app_blacklist": list(policy.get("app_blacklist", [])),
                "app_blacklist_sha256_count": len(policy.get("app_blacklist_sha256", []) or []),
                "app_whitelist": list(policy.get("app_whitelist", [])),
                "dns_blacklist": list(policy.get("dns_blacklist", [])),
                "web_filter": dict(policy.get("web_filter") or {}),
                "safe_search_enabled": bool(policy.get("safe_search_enabled", True)),
            },
            "permanent_allowlist_domains": permanent_allowlist,
            "policy_change_history": list(self.policy_change_history),
            "privacy_commitment": (
                "OpenGuard Kids hoạt động hoàn toàn minh bạch: hệ thống chỉ gửi thống kê tổng thời gian "
                "sử dụng và tên ứng dụng/tên miền bị chặn về cho phụ huynh; KHÔNG chụp lén màn hình, "
                "KHÔNG ghi phím bấm (keylogger), KHÔNG đọc tin nhắn hay tệp cá nhân."
            ),
        }

    def _handle_submit_access_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Xử lý action `SUBMIT_ACCESS_REQUEST`: chuyển yêu cầu xin thêm giờ/mở khóa lên OGK-Server."""
        if not isinstance(payload, dict):
            return {"ok": False, "error": "Payload yêu cầu không hợp lệ."}

        request_type = str(payload.get("request_type", "MORE_TIME")).strip().upper()
        if request_type not in ("MORE_TIME", "UNLOCK_TARGET"):
            return {
                "ok": False,
                "error": "request_type phải là 'MORE_TIME' hoặc 'UNLOCK_TARGET'.",
            }

        child_reason = str(payload.get("child_reason", "")).strip()
        if len(child_reason) < 3:
            return {
                "ok": False,
                "error": "Vui lòng nhập lý do rõ ràng (tối thiểu 3 ký tự).",
            }

        try:
            requested_minutes = int(payload.get("requested_minutes", 15))
        except (TypeError, ValueError):
            return {"ok": False, "error": "requested_minutes phải là số nguyên."}
        if requested_minutes < 0 or requested_minutes > 240:
            return {"ok": False, "error": "requested_minutes nằm ngoài phạm vi hợp lệ (0-240)."}

        target_name = payload.get("target_name")
        if target_name is not None:
            target_name = str(target_name).strip() or None

        request_body = {
            "request_type": request_type,
            "requested_minutes": requested_minutes,
            "target_name": target_name,
            "child_reason": child_reason,
        }

        if self.sync_client is None:
            return {
                "ok": False,
                "error": "Thiết bị chưa ghép nối với máy chủ phụ huynh (chế độ cục bộ).",
            }

        # Nếu sync_client có sẵn phương thức chuyên biệt thì ưu tiên gọi
        if hasattr(self.sync_client, "submit_access_request"):
            try:
                result = self.sync_client.submit_access_request(request_body)
                if isinstance(result, dict):
                    return result
                return {"ok": True, "data": result}
            except Exception as exc:
                return {"ok": False, "error": f"Không gửi được yêu cầu lên máy chủ: {exc}"}

        # Gửi trực tiếp qua HTTPS POST /commands/{device_id}/request-access
        try:
            import httpx

            ca_cert = getattr(self.sync_client, "ca_cert_path", None)
            if callable(getattr(self.sync_client, "_get_httpx_verify", None)):
                verify_ssl = self.sync_client._get_httpx_verify()
            else:
                verify_ssl = ca_cert if (ca_cert and os.path.exists(ca_cert)) else False
            url = f"{self.sync_client.server_url}/commands/{self.sync_client.device_id}/request-access"
            headers = {
                "X-Device-Id": str(self.sync_client.device_id),
                "X-Agent-Token": str(self.sync_client.agent_token),
            }
            with httpx.Client(
                verify=verify_ssl,
                timeout=5.0,
                trust_env=should_trust_env_proxy(str(self.sync_client.server_url)),
            ) as client:
                resp = client.post(url, json=request_body, headers=headers)

            if 200 <= resp.status_code < 300:
                try:
                    server_data = resp.json()
                except ValueError:
                    server_data = {"raw": resp.text}
                return {
                    "ok": True,
                    "message": "Đã gửi yêu cầu tới phụ huynh thành công.",
                    "server_response": server_data,
                }
            return {
                "ok": False,
                "error": f"Máy chủ từ chối yêu cầu (HTTP {resp.status_code}): {resp.text}",
            }
        except Exception as exc:
            return {
                "ok": False,
                "error": f"Không thể kết nối máy chủ phụ huynh lúc này: {exc}",
            }

    def _handle_get_nt5_server_data(self, payload: dict[str, Any]) -> dict[str, Any]:
        """
        Xử lý action `GET_NT5_SERVER_DATA` (Nguyên tắc NT5 - Minh bạch hai chiều):
        Windows Service (quyền SYSTEM, đang giữ `agent_token`) gọi thay cho Tray UI (Standard User)
        hai endpoint chỉ đọc `child-view` trên OGK-Server:
          1. `GET /reports/{device_id}/summary`: bộ số liệu thống kê 7 ngày, Top 10 app/web.
          2. `GET /audit?device_id={device_id}&page=...&page_size=...`: nhật ký thay đổi luật của bố mẹ.
        Nhờ đó trẻ xem được đúng 100% số liệu & lịch sử như phụ huynh mà không cần lộ `agent_token`.
        """
        if self.sync_client is None:
            return {
                "ok": True,
                "online": False,
                "report_summary": None,
                "audit_logs": [],
                "error": "Thiết bị đang ở chế độ cục bộ (chưa ghép nối với máy chủ phụ huynh).",
            }

        try:
            page = max(1, int(payload.get("page", 1)))
        except (TypeError, ValueError):
            page = 1
        try:
            page_size = min(100, max(1, int(payload.get("page_size", 25))))
        except (TypeError, ValueError):
            page_size = 25

        server_url = str(getattr(self.sync_client, "server_url", "") or "").rstrip("/")
        device_id = getattr(self.sync_client, "device_id", None)
        agent_token = str(getattr(self.sync_client, "agent_token", "") or "")
        if not server_url or device_id is None or not agent_token:
            return {
                "ok": True,
                "online": False,
                "report_summary": None,
                "audit_logs": [],
                "error": "Thiếu thông tin kết nối máy chủ trong SyncClient.",
            }

        ca_cert = getattr(self.sync_client, "ca_cert_path", None)
        if callable(getattr(self.sync_client, "_get_httpx_verify", None)):
            verify_ssl: Any = self.sync_client._get_httpx_verify()
        else:
            verify_ssl = ca_cert if (ca_cert and os.path.exists(ca_cert)) else False
        headers = {
            "X-Device-Id": str(device_id),
            "X-Agent-Token": agent_token,
        }

        report_summary: dict[str, Any] | None = None
        audit_logs: list = []
        errors: list = []
        reached_server = False

        try:
            import httpx

            with httpx.Client(
                verify=verify_ssl,
                timeout=4.0,
                trust_env=should_trust_env_proxy(server_url),
            ) as client:
                # 1. Lấy báo cáo tổng hợp giống hệt trên Dashboard phụ huynh
                try:
                    r_rep = client.get(
                        f"{server_url}/reports/{device_id}/summary",
                        headers=headers,
                    )
                    if r_rep.status_code == 200:
                        reached_server = True
                        parsed_rep = r_rep.json()
                        if isinstance(parsed_rep, dict):
                            report_summary = parsed_rep
                    else:
                        errors.append(f"Báo cáo: HTTP {r_rep.status_code}")
                except Exception as exc:
                    errors.append(f"Báo cáo: {exc}")

                # 2. Lấy nhật ký kiểm toán thay đổi luật cho đúng thiết bị này
                try:
                    r_aud = client.get(
                        f"{server_url}/audit",
                        params={
                            "device_id": int(device_id),
                            "page": page,
                            "page_size": page_size,
                        },
                        headers=headers,
                    )
                    if r_aud.status_code == 200:
                        reached_server = True
                        parsed_aud = r_aud.json()
                        if isinstance(parsed_aud, dict) and isinstance(
                            parsed_aud.get("items"), list
                        ):
                            audit_logs = parsed_aud["items"]
                        elif isinstance(parsed_aud, list):
                            audit_logs = parsed_aud
                    else:
                        errors.append(f"Audit Log: HTTP {r_aud.status_code}")
                except Exception as exc:
                    errors.append(f"Audit Log: {exc}")
        except Exception as exc:
            errors.append(str(exc))

        return {
            "ok": True,
            "online": reached_server,
            "device_id": device_id,
            "report_summary": report_summary,
            "audit_logs": audit_logs,
            "synced_at": datetime.now().isoformat(timespec="seconds") if reached_server else None,
            "error": "; ".join(errors) if errors else None,
        }

    def handle_client_request(self, raw_message: str) -> str:
        """
        Xử lý chuỗi JSON yêu cầu từ Tray UI gửi sang:
          1. Kiểm tra định dạng JSON hợp lệ.
          2. Xác thực `req.get("token") == self.local_token` (trả lỗi `"Invalid IPC Token"` nếu sai).
          3. Cập nhật mốc `self.last_tray_ping = time.monotonic()` (nhịp tim chống lạm dụng F5).
          4. Định tuyến tới 4 action: `GET_STATUS`, `GET_TRANSPARENCY_INFO`,
             `SUBMIT_ACCESS_REQUEST`, và `GET_NT5_SERVER_DATA`.
        """
        try:
            req = json.loads(raw_message)
        except (TypeError, json.JSONDecodeError):
            return json.dumps({"ok": False, "error": "Invalid JSON payload"}, ensure_ascii=False)

        if not isinstance(req, dict):
            return json.dumps({"ok": False, "error": "Invalid JSON payload"}, ensure_ascii=False)

        provided_token = req.get("token")
        if not isinstance(provided_token, str) or not hmac.compare_digest(
            provided_token, self.local_token
        ):
            return json.dumps({"ok": False, "error": "Invalid IPC Token"}, ensure_ascii=False)

        # Ghi nhận Tray UI vẫn đang hoạt động công khai
        self.last_tray_ping = time.monotonic()

        action = req.get("action")
        payload = req.get("payload") or {}

        if action == "GET_STATUS":
            result = self._handle_get_status()
        elif action == "GET_TRANSPARENCY_INFO":
            result = self._handle_get_transparency_info()
        elif action == "SUBMIT_ACCESS_REQUEST":
            result = self._handle_submit_access_request(payload)
        elif action == "GET_NT5_SERVER_DATA":
            result = self._handle_get_nt5_server_data(payload)
        else:
            result = {"ok": False, "error": f"Unknown IPC action: {action}"}

        return json.dumps(result, ensure_ascii=False)

    def _handle_connection(self, conn: socket.socket, client_addr: tuple):
        """Đọc trọn vẹn 1 gói tin JSON trên kết nối TCP, xử lý và gửi trả phản hồi."""
        try:
            conn.settimeout(3.0)
            buffer = bytearray()
            while len(buffer) < _MAX_IPC_MESSAGE_BYTES:
                try:
                    chunk = conn.recv(4096)
                except TimeoutError:
                    break
                if not chunk:
                    break
                buffer.extend(chunk)
                if b"\n" in chunk:
                    break
                # Hỗ trợ cả client gửi JSON thô không kèm '\n' và không gọi shutdown(SHUT_WR)
                try:
                    json.loads(buffer.decode("utf-8"))
                    break
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue

            raw_message = buffer.decode("utf-8", errors="replace").strip()
            response_str = self.handle_client_request(raw_message)
            conn.sendall((response_str + "\n").encode("utf-8"))
        except OSError as exc:
            logger.debug(f"[IPCServer] Lỗi kết nối từ {client_addr}: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _persist_active_ipc_port(self) -> None:
        """Ghi cổng IPC thực tế ra `ipc_port.txt` cạnh `ipc_token.txt` để Tray UI tự đồng bộ."""
        try:
            token_dir = os.path.dirname(os.path.abspath(self.token_file_path))
            os.makedirs(token_dir, exist_ok=True)
            port_file = os.path.join(token_dir, "ipc_port.txt")
            with open(port_file, "w", encoding="utf-8") as f:
                f.write(str(self.port))
        except OSError:
            pass

    def start_background(self):
        """
        Mở TCP Socket lắng nghe tại `127.0.0.1:49152` và xử lý kết nối đa luồng.
        Nếu cổng mặc định `49152` bị Windows Ephemeral Port chiếm dụng, tự động chuyển
        sang dải cổng cố định `39152-39154` (ngoài dải động 49152-65535) và ghi vào `ipc_port.txt`.
        """
        candidate_ports = [self.port]
        if self.port == 49152:
            candidate_ports.extend(p for p in _FALLBACK_IPC_PORTS if p != self.port)

        server_sock: socket.socket | None = None
        last_err: OSError | None = None
        for candidate_port in candidate_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((self.host, candidate_port))
                self.port = sock.getsockname()[1]
                server_sock = sock
                if candidate_port != candidate_ports[0]:
                    logger.warning(
                        f"[IPCServer] Cổng mặc định {candidate_ports[0]} đang bận; "
                        f"đã chuyển an toàn sang cổng dự phòng {self.host}:{self.port}."
                    )
                break
            except OSError as exc:
                last_err = exc
                try:
                    sock.close()
                except OSError:
                    pass

        if server_sock is None:
            raise last_err if last_err is not None else OSError("Không thể mở cổng IPC.")

        self._persist_active_ipc_port()
        server_sock.listen(16)
        server_sock.settimeout(1.0)

        self._server_sock = server_sock
        self._running = True
        self._started_at = time.monotonic()
        logger.info(f"[IPCServer] Đang lắng nghe TCP IPC tại {self.host}:{self.port}")

        try:
            while self._running:
                try:
                    conn, addr = server_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if not self._running:
                        break
                    continue

                threading.Thread(
                    target=self._handle_connection,
                    args=(conn, addr),
                    daemon=True,
                ).start()
        finally:
            try:
                server_sock.close()
            except OSError:
                pass
            if self._server_sock is server_sock:
                self._server_sock = None

    def stop(self):
        """Dừng máy chủ IPC và đóng socket lắng nghe."""
        self._running = False
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
