"""
FILE: ogk-server/core/rate_limit.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 1 & Giai đoạn 5 (Chuẩn hóa Bảo mật F5)
MỤC TIÊU:
  1. Sliding Window Rate Limiter theo địa chỉ IP để chống quá tải và dò mật khẩu brute-force.
  2. Cơ chế khóa tạm tài khoản (Account Lockout) đúng chuẩn F5 (Trang 8 PDF):
     nếu đăng nhập sai 5 lần liên tiếp, khóa tạm tài khoản đó trong 15 phút (`locked_until`).
"""

import math
import os
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from fastapi import HTTPException, Request, status

from core.config import settings

# Bộ nhớ đệm lưu thời điểm gọi request theo địa chỉ IP: {ip: [timestamp1, timestamp2, ...]}
_request_history = defaultdict(list)
_rate_limit_lock = threading.Lock()

# Bộ nhớ theo dõi số lần đăng nhập sai liên tiếp & mốc khóa tạm theo username:
# {username_lower: {"failed_attempts": int, "locked_until": Optional[datetime]}}
_account_lockouts: dict[str, dict[str, Any]] = {}
_lockout_lock = threading.Lock()


def extract_client_ip(request: Request | None) -> str:
    """
    Lấy IP nguồn thực tế của client:
      - Tin `CF-Connecting-IP` / `X-Forwarded-For` khi request đi qua reverse proxy cục bộ
        (`127.0.0.1` / `::1`, ví dụ Cloudflare Tunnel / Nginx) hoặc môi trường Cloud Reverse Proxy
        (`RENDER=true` hoặc `OGK_TRUST_PROXY=true`).
    """
    direct_ip = request.client.host if (request is not None and request.client is not None) else "unknown"
    trust_proxy = (
        direct_ip in ("127.0.0.1", "::1")
        or os.getenv("RENDER", "").strip().lower() == "true"
        or os.getenv("OGK_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes", "on")
    )
    if request is not None and trust_proxy:
        cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
        if cf_ip:
            return cf_ip
        xff = (request.headers.get("x-forwarded-for") or "").strip()
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            if first_hop:
                return first_hop
    return direct_ip


def check_rate_limit(
    request: Request,
    max_requests: int = 10,
    window_seconds: int = 60,
    scope: str | None = None,
) -> None:
    """
    Thực thi thuật toán Sliding Window Rate Limiter an toàn đa luồng theo IP nguồn (kèm `scope` tùy chọn).
    Khi truyền `scope` (ví dụ `refresh:<device_id>`), các máy con đứng sau cùng một IP NAT gia đình / trường học
    không bị chặn chéo nhau khi làm mới Access Token định kỳ.
    """
    client_ip = extract_client_ip(request)
    bucket_key = f"{client_ip}:{scope}" if scope else client_ip
    now = time.monotonic()
    cutoff = now - window_seconds

    with _rate_limit_lock:
        history = [ts for ts in _request_history[bucket_key] if ts > cutoff]
        _request_history[bucket_key] = history

        if len(history) >= max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Quá nhiều yêu cầu từ địa chỉ IP này, vui lòng thử lại sau.",
                headers={"Retry-After": str(int(window_seconds))},
            )

        _request_history[bucket_key].append(now)


def _normalize_username(username: str) -> str:
    """Chuẩn hóa tên đăng nhập để khóa tài khoản không phân biệt hoa/thường hay khoảng trắng thừa."""
    return (username or "").strip().lower()


def check_account_lockout(username: str) -> None:
    """
    Kiểm tra tài khoản `username` hiện có đang bị khóa tạm 15 phút do nhập sai mật khẩu quá 5 lần không.
    - Nếu còn trong thời gian khóa: ném HTTP 423 Locked kèm header `Retry-After`.
    - Nếu đã quá mốc `locked_until`: tự động mở khóa và đặt lại bộ đếm về 0.
    """
    key = _normalize_username(username)
    if not key:
        return

    now = datetime.utcnow()
    with _lockout_lock:
        state = _account_lockouts.get(key)
        if not state:
            return
        locked_until: datetime | None = state.get("locked_until")
        if locked_until is None:
            return
        if locked_until <= now:
            _account_lockouts.pop(key, None)
            return

        remaining_seconds = max(1, math.ceil((locked_until - now).total_seconds()))
        remaining_minutes = max(1, math.ceil(remaining_seconds / 60))

    raise HTTPException(
        status_code=status.HTTP_423_LOCKED,
        detail=(
            f"Tài khoản đang bị khóa tạm thời do đăng nhập sai quá "
            f"{settings.MAX_FAILED_LOGIN_ATTEMPTS} lần liên tiếp. "
            f"Vui lòng thử lại sau khoảng {remaining_minutes} phút "
            f"(hết khóa lúc {locked_until.strftime('%H:%M:%S')} UTC)."
        ),
        headers={"Retry-After": str(remaining_seconds)},
    )


def record_failed_login(
    username: str,
    max_attempts: int | None = None,
    lockout_minutes: int | None = None,
) -> tuple[int, datetime | None]:
    """
    Ghi nhận 1 lần nhập sai mật khẩu cho tài khoản `username`.
    Khi số lần sai liên tiếp đạt `max_attempts` (mặc định 5), đặt `locked_until = utcnow() + 15 phút`.
    Trả về `(failed_attempts, locked_until)`.
    """
    key = _normalize_username(username)
    if not key:
        return 0, None

    limit = settings.MAX_FAILED_LOGIN_ATTEMPTS if max_attempts is None else int(max_attempts)
    lock_mins = (
        settings.ACCOUNT_LOCKOUT_MINUTES if lockout_minutes is None else int(lockout_minutes)
    )
    now = datetime.utcnow()

    with _lockout_lock:
        state = _account_lockouts.get(key)
        if state is None:
            state = {"failed_attempts": 0, "locked_until": None}
            _account_lockouts[key] = state
        elif state.get("locked_until") is not None and state["locked_until"] <= now:
            state["failed_attempts"] = 0
            state["locked_until"] = None

        state["failed_attempts"] = int(state.get("failed_attempts", 0)) + 1
        if state["failed_attempts"] >= limit:
            state["locked_until"] = now + timedelta(minutes=lock_mins)

        return state["failed_attempts"], state["locked_until"]


def reset_failed_logins(username: str) -> None:
    """Xóa bộ đếm lần sai và trạng thái khóa tạm khi tài khoản đăng nhập đúng mật khẩu."""
    key = _normalize_username(username)
    if not key:
        return
    with _lockout_lock:
        _account_lockouts.pop(key, None)


def get_lockout_status(username: str) -> dict[str, Any]:
    """Trả về trạng thái khóa tạm hiện tại của tài khoản (phục vụ kiểm thử & quản trị)."""
    key = _normalize_username(username)
    now = datetime.utcnow()
    with _lockout_lock:
        state = _account_lockouts.get(key)
        if not state:
            return {
                "is_locked": False,
                "failed_attempts": 0,
                "locked_until": None,
                "remaining_seconds": 0,
            }
        locked_until: datetime | None = state.get("locked_until")
        if locked_until is not None and locked_until <= now:
            _account_lockouts.pop(key, None)
            return {
                "is_locked": False,
                "failed_attempts": 0,
                "locked_until": None,
                "remaining_seconds": 0,
            }
        remaining = (
            max(1, math.ceil((locked_until - now).total_seconds()))
            if locked_until is not None
            else 0
        )
        return {
            "is_locked": locked_until is not None,
            "failed_attempts": int(state.get("failed_attempts", 0)),
            "locked_until": locked_until,
            "remaining_seconds": remaining,
        }


def clear_account_lockouts() -> None:
    """Xóa toàn bộ trạng thái khóa tạm tài khoản (chỉ dùng trong kiểm thử tự động)."""
    with _lockout_lock:
        _account_lockouts.clear()
