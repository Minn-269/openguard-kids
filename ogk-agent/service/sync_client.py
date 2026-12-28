"""
FILE: ogk-agent/service/sync_client.py
PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 2 & Tuần 3
MỤC TIÊU: Đảm nhiệm 2 kênh truyền thông mạng giữa OGK-Agent và OGK-Server qua TLS 1.2+:
          1. Kênh Heartbeat định kỳ mỗi 60 giây (HTTPS POST) kèm đồng bộ bù khi mất mạng.
          2. Kênh WebSocket thời gian thực (< 2 giây) nhận lệnh khẩn cấp từ phụ huynh.
"""

import asyncio
import base64
import ctypes
import hashlib
import inspect
import ipaddress
import json
import logging
import os
import platform
import secrets
import socket
import ssl
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
import websockets

_SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
_AGENT_DIR = os.path.dirname(_SERVICE_DIR)
_ROOT_DIR = os.path.dirname(_AGENT_DIR)
for _path in (_AGENT_DIR, _ROOT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from service.config import AGENT_CONFIG_FILE, DATA_DIR, SERVER_CERT_PATH

try:
    from shared import constants as _shared_constants
except ImportError:
    _shared_constants = None

EVENT_CLOCK_TAMPERED = getattr(_shared_constants, "EVENT_CLOCK_TAMPERED", "CLOCK_TAMPERED")
EVENT_HEARTBEAT_USAGE = getattr(_shared_constants, "EVENT_HEARTBEAT_USAGE", "HEARTBEAT_USAGE")
CMD_PURGE_CACHE = getattr(_shared_constants, "CMD_PURGE_CACHE", "PURGE_CACHE")

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    HAS_AESGCM = True
except ImportError:
    AESGCM = None
    HAS_AESGCM = False

logger = logging.getLogger("OGKSyncClient")

ENC_PREFIX = "enc:aes256gcm:"
MASTER_KEY_FILENAME = "agent_master.key"
CLOCK_SKEW_THRESHOLD_SECONDS = 120.0
CLOCK_SKEW_COOLDOWN_SECONDS = 600.0
TOKEN_REFRESH_MARGIN_SECONDS = 120.0


def _read_windows_machine_guid() -> str | None:
    """
    Đọc `MachineGuid` cố định của hệ điều hành Windows từ Registry.
    Khác với địa chỉ MAC (`uuid.getnode()`), `MachineGuid` không bao giờ thay đổi khi trẻ
    chuyển đổi Wi-Fi / cáp LAN, bật Random Hardware Addresses hay cài thêm card mạng ảo VPN/WSL.
    """
    if os.name != "nt":
        return None
    try:
        import winreg

        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            access,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "MachineGuid")
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
    except OSError:
        pass
    return None


def compute_device_fingerprint() -> str:
    """Tính mã định danh thiết bị ổn định (SHA-256) phục vụ ghép đôi & làm mới Token (Mục 4.3 & F5)."""
    hw_id = _read_windows_machine_guid() or str(uuid.getnode())
    raw_ident = "|".join(
        [
            socket.gethostname().strip().lower(),
            platform.system().strip().lower(),
            platform.machine().strip().lower(),
            hw_id,
        ]
    )
    return hashlib.sha256(raw_ident.encode("utf-8")).hexdigest()


def _dpapi_protect(raw_bytes: bytes) -> bytes:
    """Bảo vệ khóa AES bằng Windows DPAPI (`CryptProtectData` ở phạm vi LocalMachine)."""

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
    in_blob = DATA_BLOB(len(raw_bytes), buf)
    out_blob = DATA_BLOB()
    # CRYPTPROTECT_UI_FORBIDDEN (0x01) | CRYPTPROTECT_LOCAL_MACHINE (0x04)
    flags = 0x01 | 0x04
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "OGKAgentKey",
        None,
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    ):
        raise OSError("CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(protected_bytes: bytes) -> bytes:
    """Giải mã khóa AES đã bảo vệ bằng Windows DPAPI (`CryptUnprotectData`)."""

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(protected_bytes, len(protected_bytes))
    in_blob = DATA_BLOB(len(protected_bytes), buf)
    out_blob = DATA_BLOB()
    flags = 0x01
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    ):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _get_or_create_aes_key(key_dir: str | None = None) -> bytes:
    """
    Lấy khóa 256-bit cho AES-GCM theo chuẩn F5 (Trang 9 PDF) — KHÔNG hardcode khóa trong mã nguồn:
      1. Ưu tiên đọc từ biến môi trường `OGK_CONFIG_SECRET_KEY`.
      2. Trên Windows: sinh khóa ngẫu nhiên 32-byte và bọc bằng Windows DPAPI lưu tại `agent_master.key`.
      3. Trên môi trường dev/lab phi Windows: sinh khóa ngẫu nhiên 32-byte lưu file quyền `0600`.
    """
    env_secret = os.getenv("OGK_CONFIG_SECRET_KEY", "").strip()
    if env_secret:
        return hashlib.sha256(env_secret.encode("utf-8")).digest()

    target_dir = os.path.abspath(key_dir or DATA_DIR)
    os.makedirs(target_dir, exist_ok=True)
    key_path = os.path.join(target_dir, MASTER_KEY_FILENAME)

    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            stored = f.read()
        if stored.startswith(b"DPAPI:"):
            return _dpapi_unprotect(stored[6:])
        if stored.startswith(b"RAW:"):
            raw_key = base64.b64decode(stored[4:])
            if len(raw_key) == 32:
                return raw_key

    raw_key = secrets.token_bytes(32)
    if os.name == "nt":
        try:
            blob = b"DPAPI:" + _dpapi_protect(raw_key)
        except OSError:
            blob = b"RAW:" + base64.b64encode(raw_key)
    else:
        blob = b"RAW:" + base64.b64encode(raw_key)

    with open(key_path, "wb") as f:
        f.write(blob)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return raw_key


def encrypt_sensitive_value(plaintext: str, key_dir: str | None = None) -> str:
    """Mã hóa chuỗi bí mật (Access/Refresh Token) bằng AES-256-GCM (F5 Trang 9 PDF)."""
    if not plaintext:
        return ""
    if plaintext.startswith(ENC_PREFIX):
        return plaintext
    if not HAS_AESGCM:
        raise RuntimeError("Thiếu thư viện `cryptography` để mã hóa AES-GCM.")

    key = _get_or_create_aes_key(key_dir=key_dir)
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), associated_data=b"ogk-agent-v1")
    b64_nonce = base64.urlsafe_b64encode(nonce).decode("ascii")
    b64_ct = base64.urlsafe_b64encode(ct).decode("ascii")
    return f"{ENC_PREFIX}{b64_nonce}:{b64_ct}"


def decrypt_sensitive_value(value: str, key_dir: str | None = None) -> str:
    """Giải mã chuỗi `enc:aes256gcm:...`; nếu là chuỗi rõ (tương thích test cũ) thì trả nguyên vẹn."""
    if not value or not isinstance(value, str):
        return ""
    if not value.startswith(ENC_PREFIX):
        return value
    if not HAS_AESGCM:
        raise RuntimeError("Thiếu thư viện `cryptography` để giải mã AES-GCM.")

    rest = value[len(ENC_PREFIX) :]
    b64_nonce, b64_ct = rest.split(":", 1)
    nonce = base64.urlsafe_b64decode(b64_nonce.encode("ascii"))
    ct = base64.urlsafe_b64decode(b64_ct.encode("ascii"))
    key = _get_or_create_aes_key(key_dir=key_dir)
    aesgcm = AESGCM(key)
    plain = aesgcm.decrypt(nonce, ct, associated_data=b"ogk-agent-v1")
    return plain.decode("utf-8")


def is_public_https_url(url: str) -> bool:
    """
    Nhận diện URL HTTPS trỏ tới tên miền công khai trên Internet (Cloudflare Tunnel
    `*.trycloudflare.com`, `*.ngrok-free.app`, Render/VPS/domain thật) thay vì IP LAN/localhost.
    Dùng để tự động xác thực bằng kho chứng chỉ CA chuẩn của hệ điều hành thay vì ghim `server.crt` tự ký.
    """
    raw = str(url or "").strip()
    if not raw.lower().startswith("https://"):
        return False
    try:
        host = (urlparse(raw).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return False
    if not host or host == "localhost" or "." not in host:
        return False
    if host.endswith((".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain")):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    except ValueError:
        return True


def should_trust_env_proxy(url: str) -> bool:
    """
    Tránh đẩy nhầm lưu lượng tới `OGK-Server` cục bộ/LAN (`127.0.0.1`, `192.168.x.y`, `10.x`,
    `172.16-31.x`, `.local`, `.lan`) đi vòng qua Windows System HTTP Proxy (Clash/V2Ray/Proxy trường).
    Giữ `trust_env=True` cho địa chỉ công cộng (trừ khi đặt `OGK_TRUST_ENV_PROXY=0`).
    """
    env_flag = os.getenv("OGK_TRUST_ENV_PROXY", "").strip().lower()
    if env_flag in ("0", "false", "no", "off"):
        return False
    if env_flag in ("1", "true", "yes", "on"):
        return True

    try:
        host = (urlparse(str(url or "").strip()).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return True
    if not host or host == "localhost" or "." not in host:
        return False
    if host.endswith((".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain")):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return False
    except ValueError:
        pass
    return True


def _parse_utc_naive(iso_str: str | None) -> datetime | None:
    """Chuyển chuỗi ISO 8601 sang `datetime` UTC không gắn tzinfo để so sánh nhất quán."""
    if not iso_str or not isinstance(iso_str, str):
        return None
    try:
        dt = datetime.fromisoformat(iso_str.strip().replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


class AgentSyncClient:
    def __init__(
        self,
        server_url: str,
        device_id: int,
        agent_token: str,
        ca_cert_path: str,
        local_cache,
        policy_enforcer,
        refresh_token: str | None = None,
        access_token_expires_at: str | None = None,
        device_fingerprint: str | None = None,
        config_path: str | None = None,
    ):
        self.server_url = server_url.rstrip("/")
        self.device_id = int(device_id)
        self.ca_cert_path = ca_cert_path
        self.local_cache = local_cache
        self.policy_enforcer = policy_enforcer
        resolved_cfg = config_path
        if not resolved_cfg:
            if os.path.exists(AGENT_CONFIG_FILE):
                resolved_cfg = AGENT_CONFIG_FILE
            elif local_cache is not None and getattr(local_cache, "db_path", None):
                candidate = os.path.join(
                    os.path.dirname(os.path.abspath(str(local_cache.db_path))),
                    "agent_config.json",
                )
                resolved_cfg = candidate if os.path.exists(candidate) else AGENT_CONFIG_FILE
            else:
                resolved_cfg = AGENT_CONFIG_FILE
        self.config_path = resolved_cfg
        self._key_dir = os.path.dirname(os.path.abspath(self.config_path)) or DATA_DIR

        # Giải mã token nếu đang ở định dạng mã hóa AES-256-GCM từ `agent_config.json`
        self.agent_token = decrypt_sensitive_value(str(agent_token or ""), key_dir=self._key_dir)

        disk_cfg = self._read_matching_disk_config()
        raw_refresh = refresh_token if refresh_token is not None else disk_cfg.get("refresh_token")
        self.refresh_token: str | None = (
            decrypt_sensitive_value(str(raw_refresh), key_dir=self._key_dir)
            if raw_refresh
            else None
        )
        raw_exp = (
            access_token_expires_at
            if access_token_expires_at is not None
            else disk_cfg.get("access_token_expires_at")
        )
        self.access_token_expires_at: datetime | None = _parse_utc_naive(raw_exp)
        self.device_fingerprint: str = (
            device_fingerprint or disk_cfg.get("device_fingerprint") or compute_device_fingerprint()
        )

        self.last_server_sync_at: datetime | None = None
        self.last_clock_skew_seconds: float = 0.0
        self._last_clock_tamper_reported_mono: float | None = None
        self._last_usage_sample_mono: float = time.monotonic()

        self._ws_stop_requested: bool = False
        self._active_ws: Any = None
        self._ws_loop: asyncio.AbstractEventLoop | None = None

    def _resolve_ca_cert_file(self) -> str | None:
        """
        Giải quyết đường dẫn chứng chỉ TLS ghim của Server một cách bền vững
        (kể cả khi Windows Service khởi chạy từ `C:\\Windows\\System32` với đường dẫn tương đối cũ).
        Nếu `ca_cert_path == "system"` hoặc kết nối HTTPS tới tên miền công khai không chỉ định file `.crt`,
        trả `None` để dùng kho chứng chỉ CA gốc của hệ điều hành (hỗ trợ chạy 2 máy khác mạng qua Internet).
        """
        raw_cert = str(self.ca_cert_path or "").strip()
        if raw_cert.lower() == "system":
            return None
        if not raw_cert and is_public_https_url(self.server_url):
            return None

        candidates: list[str] = []
        if raw_cert:
            candidates.append(raw_cert)
            candidates.append(os.path.join(_AGENT_DIR, raw_cert))
            candidates.append(os.path.join(_ROOT_DIR, raw_cert))
        if not is_public_https_url(self.server_url):
            if self._key_dir:
                candidates.append(os.path.join(self._key_dir, "server.crt"))
            if DATA_DIR:
                candidates.append(os.path.join(DATA_DIR, "server.crt"))
            if SERVER_CERT_PATH:
                candidates.append(SERVER_CERT_PATH)

        for path in candidates:
            if path and os.path.exists(path):
                resolved = os.path.abspath(path)
                self.ca_cert_path = resolved
                return resolved
        return None

    def _get_httpx_verify(self) -> Any:
        if str(self.ca_cert_path or "").strip().lower() == "system":
            return True
        cert_file = self._resolve_ca_cert_file()
        if cert_file:
            return cert_file
        if is_public_https_url(self.server_url):
            return True
        strict_tls = os.getenv("OGK_REQUIRE_TLS_VERIFY", "").strip().lower() in (
            "1",
            "true",
            "yes",
        ) or os.getenv("OGK_ENV", "").strip().lower() == "production"
        if strict_tls:
            return True
        return False
    def _read_matching_disk_config(self) -> dict[str, Any]:
        """Đọc thêm `refresh_token`, `access_token_expires_at` từ `agent_config.json` nếu khớp `device_id`."""
        if not self.config_path or not os.path.exists(self.config_path):
            return {}
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and int(data.get("device_id", -1)) == self.device_id:
                return data
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass
        return {}

    def _persist_refreshed_tokens(self):
        """Lưu lại Access Token mới (đã mã hóa AES-256-GCM) xuống `agent_config.json`."""
        if not self.config_path or not os.path.exists(self.config_path):
            return
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or int(data.get("device_id", -1)) != self.device_id:
                return
            data["agent_token"] = encrypt_sensitive_value(self.agent_token, key_dir=self._key_dir)
            if self.refresh_token:
                data["refresh_token"] = encrypt_sensitive_value(
                    self.refresh_token, key_dir=self._key_dir
                )
            if self.access_token_expires_at is not None:
                data["access_token_expires_at"] = self.access_token_expires_at.isoformat()
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception as exc:
            logger.debug(
                f"[SyncClient] Không thể cập nhật lại file cấu hình sau khi refresh token: {exc}"
            )

    def refresh_access_token(self) -> bool:
        """Gọi `POST /enroll/refresh` để lấy Access Token 15 phút mới bằng Refresh Token (F5)."""
        if not self.refresh_token:
            return False

        verify_ssl: Any = self._get_httpx_verify()
        url = f"{self.server_url}/enroll/refresh"
        body = {
            "device_id": int(self.device_id),
            "refresh_token": self.refresh_token,
            "device_fingerprint": self.device_fingerprint,
        }
        try:
            with httpx.Client(
                verify=verify_ssl,
                timeout=10.0,
                trust_env=should_trust_env_proxy(self.server_url),
            ) as client:
                resp = client.post(url, json=body)
        except httpx.RequestError as exc:
            logger.warning(f"[SyncClient] Lỗi mạng khi làm mới Access Token: {exc}")
            return False

        if resp.status_code != 200:
            logger.error(
                f"[SyncClient] Làm mới Access Token thất bại (HTTP {resp.status_code}): {resp.text}"
            )
            return False

        try:
            data = resp.json()
        except ValueError:
            return False

        new_token = data.get("access_token") or data.get("agent_token")
        if not new_token:
            return False

        self.agent_token = str(new_token)
        exp_dt = _parse_utc_naive(data.get("access_token_expires_at"))
        if exp_dt is None:
            exp_dt = datetime.utcnow() + timedelta(seconds=int(data.get("expires_in", 900)))
        self.access_token_expires_at = exp_dt
        self._persist_refreshed_tokens()
        logger.info(
            f"[SyncClient] Đã làm mới Access Token 15 phút thành công cho thiết bị #{self.device_id}."
        )
        return True

    def _ensure_valid_access_token(self):
        """Tự động làm mới Access Token trước khi hết hạn (< 120 giây còn lại)."""
        if not self.refresh_token or self.access_token_expires_at is None:
            return
        remaining_sec = (self.access_token_expires_at - datetime.utcnow()).total_seconds()
        if remaining_sec <= TOKEN_REFRESH_MARGIN_SECONDS:
            self.refresh_access_token()

    def _check_server_clock_skew(self, server_time_str: str | None):
        """
        Đối chiếu `server_time` (UTC) với đồng hồ hệ thống máy trẻ mỗi nhịp Heartbeat (M6 Trang 10 PDF):
        Nếu lệch quá 120 giây (VD: trẻ chỉnh lùi giờ trong BIOS trước khi bật máy), ghi sự kiện `CLOCK_TAMPERED`.
        """
        server_utc = _parse_utc_naive(server_time_str)
        if server_utc is None:
            return

        local_utc = datetime.utcnow()
        skew_sec = abs((local_utc - server_utc).total_seconds())
        self.last_clock_skew_seconds = skew_sec

        if skew_sec <= CLOCK_SKEW_THRESHOLD_SECONDS:
            return

        now_mono = time.monotonic()
        if (
            self._last_clock_tamper_reported_mono is not None
            and (now_mono - self._last_clock_tamper_reported_mono) < CLOCK_SKEW_COOLDOWN_SECONDS
        ):
            return
        self._last_clock_tamper_reported_mono = now_mono

        reason = (
            f"Đồng hồ máy trẻ lệch {round(skew_sec)} giây so với giờ chuẩn máy chủ "
            f"(ngưỡng cảnh báo {int(CLOCK_SKEW_THRESHOLD_SECONDS)} giây - M6)"
        )
        logger.warning(f"[SECURITY][M6] {reason}")

        if self.policy_enforcer is not None and callable(
            getattr(self.policy_enforcer, "record_violation_event", None)
        ):
            self.policy_enforcer.record_violation_event(
                event_type=EVENT_CLOCK_TAMPERED,
                target_name="SYSTEM_CLOCK",
                reason=reason,
                duration_seconds=0,
            )
        elif self.local_cache is not None and hasattr(self.local_cache, "enqueue_event"):
            self.local_cache.enqueue_event(
                {
                    "idempotency_key": str(uuid.uuid4()),
                    "event_type": EVENT_CLOCK_TAMPERED,
                    "target_name": "SYSTEM_CLOCK",
                    "reason": reason,
                    "duration_seconds": 0,
                    "occurred_at": server_utc.isoformat(),
                }
            )

    def _build_event_item(self, row: dict[str, Any]) -> dict[str, Any]:
        """Chuẩn hóa 1 bản ghi sự kiện từ `local_cache` thành gói tin gửi lên Server."""
        raw_key = row.get("idempotency_key")
        if isinstance(raw_key, str) and raw_key.strip():
            idem_key = raw_key.strip()
        elif row.get("id") is not None:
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
        Gửi gói tin Heartbeat định kỳ qua HTTPS POST `/events/heartbeat`:
          1. Tự động kiểm tra/làm mới Access Token 15 phút nếu sắp hết hạn.
          2. Gom sự kiện từ `local_cache` + đính kèm thống kê thời lượng ứng dụng đang mở (`HEARTBEAT_USAGE`).
          3. Nếu HTTP 200: xóa hàng đợi đã gửi, đối chiếu `server_time` phát hiện lệch giờ BIOS (M6)
             và cập nhật nóng Policy mới (có kiểm tra chữ ký HMAC).
          4. Nếu lỗi mạng: giữ nguyên hàng đợi trong SQLite để chu kỳ sau gửi bù.
        """
        self._ensure_valid_access_token()

        pending_rows: list[dict[str, Any]] = []
        if self.local_cache is not None and hasattr(self.local_cache, "pop_pending_events"):
            pending_rows = self.local_cache.pop_pending_events(limit=50)

        sent_ids: list[int] = [
            int(row["id"])
            for row in pending_rows
            if isinstance(row, dict) and row.get("id") is not None
        ]
        events_batch = [
            self._build_event_item(row) for row in pending_rows if isinstance(row, dict)
        ]

        current_policy = getattr(self.policy_enforcer, "current_policy", None) or {}
        current_policy_version = int(current_policy.get("version", 0))

        counter = getattr(self.policy_enforcer, "counter", None)
        used_seconds = getattr(counter, "used_seconds_today", 0) if counter is not None else 0
        used_minutes_today = max(0, int(used_seconds // 60))

        active_app: str | None = None
        app_controller = getattr(self.policy_enforcer, "app_controller", None)
        if app_controller is not None and callable(
            getattr(app_controller, "get_active_foreground_app", None)
        ):
            try:
                active_app = app_controller.get_active_foreground_app()
            except Exception:
                active_app = None

        # Ghi nhận thời lượng ứng dụng hợp lệ đang mở (`HEARTBEAT_USAGE`) phục vụ biểu đồ Top 10 ứng dụng (F3)
        now_mono = time.monotonic()
        elapsed_sample = max(1, min(120, round(now_mono - self._last_usage_sample_mono)))
        self._last_usage_sample_mono = now_mono
        session_active = True
        if counter is not None and callable(getattr(counter, "is_user_session_active", None)):
            try:
                session_active = bool(counter.is_user_session_active())
            except Exception:
                session_active = True

        if active_app and session_active:
            events_batch.append(
                {
                    "idempotency_key": str(uuid.uuid4()),
                    "event_type": EVENT_HEARTBEAT_USAGE,
                    "target_name": str(active_app).strip(),
                    "reason": "Thống kê thời lượng sử dụng ứng dụng định kỳ",
                    "duration_seconds": elapsed_sample,
                    "occurred_at": datetime.utcnow().isoformat(),
                }
            )

        payload = {
            "device_id": int(self.device_id),
            "current_policy_version": current_policy_version,
            "used_minutes_today": used_minutes_today,
            "active_app": active_app,
            "events_batch": events_batch,
        }
        feeds = getattr(getattr(self.policy_enforcer, "dns_proxy", None), "feeds", None)
        if feeds is not None:
            payload["feed_status"] = {
                key: {"count": len(names), "updated_at": int(feeds.updated.get(key, 0))}
                for key, names in feeds.domains.copy().items()
            }

        verify_ssl: Any = self._get_httpx_verify()
        if verify_ssl is False and self.server_url.startswith("https://"):
            logger.warning(
                f"[SyncClient] Không tìm thấy chứng chỉ TLS tại '{self.ca_cert_path}', tạm tắt verify SSL."
            )

        url = f"{self.server_url}/events/heartbeat"
        try:
            with httpx.Client(
                verify=verify_ssl,
                timeout=10.0,
                trust_env=should_trust_env_proxy(self.server_url),
            ) as client:
                headers = {
                    "X-Device-Id": str(self.device_id),
                    "X-Agent-Token": str(self.agent_token),
                }
                response = client.post(url, json=payload, headers=headers)
                # Nếu Access Token hết hạn 15 phút -> tự động gọi /enroll/refresh và gửi lại ngay 1 lần
                if (
                    response.status_code == 401
                    and self.refresh_token
                    and self.refresh_access_token()
                ):
                    headers["X-Agent-Token"] = str(self.agent_token)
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
        if (
            sent_ids
            and self.local_cache is not None
            and hasattr(self.local_cache, "delete_events_by_ids")
        ):
            self.local_cache.delete_events_by_ids(sent_ids)

        # Lưu mốc đồng bộ thành công cuối cùng (phục vụ kiểm tra hết hạn chính sách sau N=7 ngày)
        self.last_server_sync_at = datetime.now()
        if self.policy_enforcer is not None and callable(
            getattr(self.policy_enforcer, "mark_server_synced", None)
        ):
            self.policy_enforcer.mark_server_synced(self.last_server_sync_at)

        try:
            resp_data = response.json()
        except ValueError as exc:
            logger.error(f"[SyncClient] Phản hồi Heartbeat không phải JSON hợp lệ: {exc}")
            return False

        # Đối chiếu giờ chuẩn máy chủ `server_time` phát hiện chỉnh lùi giờ trong BIOS/OS (M6)
        self._check_server_clock_skew(resp_data.get("server_time"))

        if resp_data.get("policy_updated") and resp_data.get("latest_policy"):
            latest_policy = resp_data["latest_policy"]
            if self.policy_enforcer is not None and callable(
                getattr(self.policy_enforcer, "reload_policy", None)
            ):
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

    def submit_access_request(self, request_payload: dict[str, Any]) -> dict[str, Any]:
        """
        Gửi yêu cầu 'Xin thêm giờ' hoặc 'Em nghĩ trang này bị chặn nhầm' từ trẻ (Tray UI -> IPC)
        lên OGK-Server qua HTTPS POST `/commands/{device_id}/request-access` (NT3).
        """
        self._ensure_valid_access_token()
        verify_ssl: Any = self._get_httpx_verify()
        if verify_ssl is False and self.server_url.startswith("https://"):
            logger.warning(
                f"[SyncClient] Không tìm thấy chứng chỉ TLS tại '{self.ca_cert_path}', tạm tắt verify SSL."
            )

        url = f"{self.server_url}/commands/{self.device_id}/request-access"
        try:
            with httpx.Client(
                verify=verify_ssl,
                timeout=10.0,
                trust_env=should_trust_env_proxy(self.server_url),
            ) as client:
                headers = {
                    "X-Device-Id": str(self.device_id),
                    "X-Agent-Token": str(self.agent_token),
                }
                response = client.post(url, json=request_payload, headers=headers)
                if (
                    response.status_code == 401
                    and self.refresh_token
                    and self.refresh_access_token()
                ):
                    headers["X-Agent-Token"] = str(self.agent_token)
                    response = client.post(url, json=request_payload, headers=headers)
        except httpx.RequestError as exc:
            logger.warning(f"[SyncClient] Không thể gửi yêu cầu xin thêm giờ/mở khóa: {exc}")
            return {
                "ok": False,
                "error": f"Không thể kết nối máy chủ phụ huynh lúc này: {exc}",
            }

        if 200 <= response.status_code < 300:
            try:
                server_data = response.json()
            except ValueError:
                server_data = {"raw": response.text}
            return {
                "ok": True,
                "message": "Đã gửi yêu cầu tới phụ huynh thành công.",
                "server_response": server_data,
            }

        return {
            "ok": False,
            "error": f"Máy chủ từ chối yêu cầu (HTTP {response.status_code}): {response.text}",
        }

    def _build_ws_ssl_context(self, ws_url: str) -> ssl.SSLContext | None:
        """Tạo SSLContext ghim chứng chỉ LAN (server.crt) hoặc dùng kho CA hệ thống cho tên miền Internet."""
        if not ws_url.startswith("wss://"):
            return None
        if str(self.ca_cert_path or "").strip().lower() == "system":
            return ssl.create_default_context()
        cert_file = self._resolve_ca_cert_file()
        if cert_file:
            return ssl.create_default_context(cafile=cert_file)
        if is_public_https_url(self.server_url):
            return ssl.create_default_context()
        strict_tls = os.getenv("OGK_REQUIRE_TLS_VERIFY", "").strip().lower() in (
            "1",
            "true",
            "yes",
        ) or os.getenv("OGK_ENV", "").strip().lower() == "production"
        if strict_tls:
            return ssl.create_default_context()
        logger.warning(
            f"[WS] Không tìm thấy chứng chỉ TLS tại '{self.ca_cert_path}', tạm tắt xác thực chứng chỉ."
        )
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _build_ws_connect_kwargs(self, ws_url: str) -> dict[str, Any]:
        """
        Tự động tương thích giữa `websockets>=14` (`additional_headers`)
        và `websockets 12-13` (`extra_headers`), đồng thời bật keepalive ping/pong 20s
        để giữ vững kết nối WebSocket xuyên qua Cloudflare Tunnel / NAT 4G.
        """
        headers = {
            "X-Agent-Token": str(self.agent_token),
            "X-Device-Id": str(self.device_id),
        }
        kwargs: dict[str, Any] = {}
        try:
            params = inspect.signature(websockets.connect).parameters
        except (TypeError, ValueError):
            params = {}

        if "additional_headers" in params:
            kwargs["additional_headers"] = headers
        else:
            kwargs["extra_headers"] = headers

        if "ping_interval" in params:
            kwargs["ping_interval"] = 20
        if "ping_timeout" in params:
            kwargs["ping_timeout"] = 20
        if "close_timeout" in params:
            kwargs["close_timeout"] = 10

        ssl_context = self._build_ws_ssl_context(ws_url)
        if ssl_context is not None:
            kwargs["ssl"] = ssl_context

        return kwargs

    def purge_local_cache(self) -> int:
        """Xóa sạch hàng đợi sự kiện cục bộ trong `LocalCacheDB` khi nhận lệnh `PURGE_CACHE` (F3)."""
        purged = 0
        if (
            self.local_cache is not None
            and hasattr(self.local_cache, "pop_pending_events")
            and hasattr(self.local_cache, "delete_events_by_ids")
        ):
            for _ in range(100):
                rows = self.local_cache.pop_pending_events(limit=500)
                if not rows:
                    break
                ids = [
                    int(r["id"]) for r in rows if isinstance(r, dict) and r.get("id") is not None
                ]
                if not ids:
                    break
                self.local_cache.delete_events_by_ids(ids)
                purged += len(ids)
        return purged

    def stop_websocket(self):
        """Yêu cầu dừng vòng lặp WebSocket an toàn khi Service tắt."""
        self._ws_stop_requested = True
        ws = self._active_ws
        loop = self._ws_loop
        if ws is not None and loop is not None and loop.is_running():
            try:
                asyncio.run_coroutine_threadsafe(ws.close(), loop)
            except Exception as exc:
                logger.debug(f"[WS] Lỗi khi đóng socket WebSocket lúc dừng: {exc}")

    async def listen_websocket_commands(self):
        """
        Kết nối WebSocket (`wss://.../commands/ws/{device_id}`) và tự động kết nối lại
        theo cơ chế Exponential Backoff nếu đứt mạng.
        """
        self._ws_stop_requested = False
        self._ws_loop = asyncio.get_running_loop()
        ws_url = (
            self.server_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
            + f"/commands/ws/{self.device_id}"
        )

        backoff = 2
        while not self._ws_stop_requested:
            try:
                await asyncio.to_thread(self._ensure_valid_access_token)
                connect_kwargs = self._build_ws_connect_kwargs(ws_url)
                async with websockets.connect(ws_url, **connect_kwargs) as ws:
                    self._active_ws = ws
                    backoff = 2
                    logger.info(f"[WS] Đã kết nối kênh lệnh khẩn cấp tới {ws_url}")

                    async for raw_msg in ws:
                        if self._ws_stop_requested:
                            break
                        try:
                            cmd_data = json.loads(raw_msg)
                        except (TypeError, json.JSONDecodeError) as parse_err:
                            logger.warning(f"[WS] Bỏ qua gói tin JSON không hợp lệ: {parse_err}")
                            continue

                        if not isinstance(cmd_data, dict):
                            logger.warning("[WS] Bỏ qua gói tin không phải JSON object.")
                            continue

                        if self.policy_enforcer is not None and callable(
                            getattr(self.policy_enforcer, "apply_emergency_command", None)
                        ):
                            await asyncio.to_thread(
                                self.policy_enforcer.apply_emergency_command, cmd_data
                            )
                        elif str(cmd_data.get("command") or "").strip().upper() == CMD_PURGE_CACHE:
                            await asyncio.to_thread(self.purge_local_cache)
                        elif cmd_data.get("command") == "RELOAD_POLICY":
                            await asyncio.to_thread(self.send_heartbeat_once)

                        ack_payload = {
                            "ack": cmd_data.get("command"),
                            "device_id": int(self.device_id),
                            "received_at": datetime.utcnow().isoformat(),
                        }
                        await ws.send(json.dumps(ack_payload))
            except asyncio.CancelledError:
                break
            except Exception as exc:
                if self._ws_stop_requested:
                    break
                if "1008" in str(exc) and self.refresh_token:
                    await asyncio.to_thread(self.refresh_access_token)
                logger.warning(f"[WS] Mất kết nối ({exc}), thử nối lại sau {backoff}s...")
                steps = max(1, int(backoff * 2))
                for _ in range(steps):
                    if self._ws_stop_requested:
                        break
                    await asyncio.sleep(0.5)
                backoff = min(backoff * 2, 30)
            finally:
                self._active_ws = None

        self._ws_loop = None
