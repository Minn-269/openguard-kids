"""
FILE: ogk-agent/installer/uninstall_cli.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 5 (Gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh - F4)
MỤC TIÊU:
  - Không cho phép trẻ hoặc người không có quyền tự ý gỡ OGK-Agent Service.
  - Yêu cầu nhập tài khoản & mật khẩu phụ huynh và xác thực trực tiếp với OGK-Server
    qua HTTPS POST `/auth/verify-uninstall`.
  - Server xác thực thành công sẽ thu hồi `agent_token` của thiết bị và ghi nhận sự kiện
    `AGENT_UNINSTALLED` vào Nhật ký kiểm toán (Audit Log).
  - Sau khi được Server phê duyệt, công cụ mới tắt cơ chế tự khởi động lại của SCM,
    dừng và gỡ bỏ dịch vụ `OGKAgentService` cùng các tệp cấu hình cục bộ.
"""

import argparse
import getpass
import json
import os
import socket
import subprocess
import sys
from collections.abc import Callable
from typing import Any

import httpx

# Đảm bảo import được `service.config` dù chạy từ thư mục gốc hay thư mục `ogk-agent/`
_INSTALLER_DIR = os.path.dirname(os.path.abspath(__file__))
_AGENT_DIR = os.path.dirname(_INSTALLER_DIR)
_ROOT_DIR = os.path.dirname(_AGENT_DIR)
for _path in (_AGENT_DIR, _ROOT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

from service.config import AGENT_CONFIG_FILE, SERVER_CERT_PATH
from service.network_guard import restore_system_dns_on_uninstall
from service.sync_client import should_trust_env_proxy

DEFAULT_SERVICE_NAME = "OGKAgentService"
PROGRAM_DATA_CONFIG_FILE = r"C:\ProgramData\OpenGuardKids\agent_config.json"


def load_agent_config(config_path: str | None = None) -> dict[str, Any]:
    """
    Đọc cấu hình ghép nối (`server_url`, `device_id`, `ca_cert_path`) từ `agent_config.json`.
    Tự động dò theo thứ tự: đường dẫn truyền vào -> `AGENT_CONFIG_FILE` -> `C:\\ProgramData\\OpenGuardKids`.
    """
    candidates: list[str] = []
    if config_path:
        candidates.append(config_path)
    candidates.extend([AGENT_CONFIG_FILE, PROGRAM_DATA_CONFIG_FILE])

    for path in candidates:
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    data["_resolved_config_path"] = os.path.abspath(path)
                    return data
            except (OSError, json.JSONDecodeError):
                continue
    return {}


def verify_parent_uninstall(
    server_url: str,
    username: str,
    password: str,
    device_id: int | None = None,
    ca_cert_path: str | None = None,
    reason: str = "Phụ huynh chủ động gỡ cài đặt OGK-Agent",
    timeout: float = 10.0,
) -> tuple[bool, str, dict[str, Any]]:
    """
    Gửi yêu cầu HTTPS POST tới `{server_url}/auth/verify-uninstall` để xác thực phụ huynh
    và ghi sự kiện `AGENT_UNINSTALLED` vào Audit Log phía máy chủ.
    Trả về `(authorized, message, response_data)`.
    """
    clean_url = (server_url or "").strip().rstrip("/")
    if not clean_url:
        return False, "Thiếu địa chỉ OGK-Server (--server hoặc agent_config.json).", {}

    verify_ssl: Any = ca_cert_path if (ca_cert_path and os.path.exists(ca_cert_path)) else False
    payload = {
        "username": username.strip(),
        "password": password,
        "device_id": int(device_id) if device_id is not None else None,
        "device_hostname": socket.gethostname(),
        "reason": reason.strip() or "Phụ huynh chủ động gỡ cài đặt OGK-Agent",
    }

    try:
        with httpx.Client(
            verify=verify_ssl,
            timeout=timeout,
            trust_env=should_trust_env_proxy(clean_url),
        ) as client:
            resp = client.post(f"{clean_url}/auth/verify-uninstall", json=payload)
    except httpx.RequestError as exc:
        return False, f"Không thể kết nối tới OGK-Server để xác thực gỡ cài đặt: {exc}", {}

    try:
        data = resp.json()
    except ValueError:
        data = {"raw": resp.text}

    if resp.status_code == 200 and isinstance(data, dict) and data.get("authorized") is True:
        msg = str(data.get("message") or "Xác thực phụ huynh thành công.")
        return True, msg, data

    detail = (
        data.get("detail")
        if isinstance(data, dict) and data.get("detail")
        else f"Máy chủ từ chối gỡ cài đặt (HTTP {resp.status_code})."
    )
    return False, str(detail), data if isinstance(data, dict) else {}


def stop_and_remove_service(
    service_name: str = DEFAULT_SERVICE_NAME,
    dry_run: bool = False,
    command_runner: Callable[..., Any] = subprocess.run,
) -> list[tuple[str, int]]:
    """
    Thực thi trình tự dừng và gỡ bỏ Windows Service an toàn sau khi phụ huynh đã xác thực:
      1. Vô hiệu hóa cơ chế SCM Recovery (`sc.exe failure ... reset= 0 actions= ""`)
         để dịch vụ không tự khởi động lại khi ta dừng hợp pháp.
      2. Dừng dịch vụ bằng `sc.exe stop OGKAgentService`.
      3. Gỡ đăng ký dịch vụ khỏi Windows SCM bằng `sc.exe delete OGKAgentService`.
    """
    win_service_script = os.path.join(_AGENT_DIR, "service", "win_service.py")
    commands = [
        (
            ["sc.exe", "failure", service_name, "reset=", "0", "actions=", ""],
            "Tắt SCM auto-restart",
        ),
        (["sc.exe", "stop", service_name], f"Dừng dịch vụ {service_name}"),
        (
            [sys.executable, win_service_script, "remove"],
            f"Gỡ dịch vụ qua pywin32 ({service_name})",
        ),
        (["sc.exe", "delete", service_name], f"Xóa đăng ký SCM ({service_name})"),
    ]

    results: list[tuple[str, int]] = []
    for cmd, desc in commands:
        if dry_run:
            print(f"[Uninstall][DRY-RUN] {desc}: {' '.join(cmd)}")
            results.append((desc, 0))
            continue

        print(f"[Uninstall] {desc}...")
        try:
            proc = command_runner(cmd, capture_output=True, text=True, check=False)
            code = int(getattr(proc, "returncode", 0))
            results.append((desc, code))
        except OSError as exc:
            print(f"[Uninstall] Cảnh báo khi chạy '{desc}': {exc}")
            results.append((desc, 1))

    return results


def cleanup_local_files(
    config_path: str | None,
    purge_data: bool = False,
    dry_run: bool = False,
) -> list[str]:
    """Xóa tệp cấu hình Token (`agent_config.json`, `ipc_token.txt`) và tùy chọn xóa `agent_cache.db`."""
    if not config_path:
        return []

    data_dir = os.path.dirname(os.path.abspath(config_path))
    targets = [
        os.path.join(data_dir, "agent_config.json"),
        os.path.join(data_dir, "ipc_token.txt"),
        os.path.join(data_dir, "ipc_port.txt"),
        os.path.join(data_dir, "dns_backup.json"),
    ]
    if purge_data:
        targets.extend(
            [
                os.path.join(data_dir, "agent_cache.db"),
                os.path.join(data_dir, "agent_cache.db-wal"),
                os.path.join(data_dir, "agent_cache.db-shm"),
            ]
        )

    removed: list[str] = []
    for path in targets:
        if not os.path.exists(path):
            continue
        if dry_run:
            print(f"[Uninstall][DRY-RUN] Sẽ xóa tệp cục bộ: {path}")
            removed.append(path)
            continue
        try:
            os.remove(path)
            print(f"[Uninstall] Đã xóa tệp cục bộ: {path}")
            removed.append(path)
        except OSError as exc:
            print(f"[Uninstall] Không thể xóa '{path}': {exc}")
    return removed


def run_uninstall(
    server_url: str | None = None,
    device_id: int | None = None,
    ca_cert_path: str | None = None,
    config_path: str | None = None,
    username: str | None = None,
    password: str | None = None,
    reason: str = "Phụ huynh chủ động gỡ cài đặt OGK-Agent",
    service_name: str = DEFAULT_SERVICE_NAME,
    purge_data: bool = False,
    dry_run: bool = False,
) -> int:
    """Điều phối trọn vẹn quy trình gỡ cài đặt hợp pháp có xác thực phụ huynh và Audit Log."""
    config = load_agent_config(config_path)
    resolved_server = server_url or config.get("server_url")
    resolved_device_id = device_id if device_id is not None else config.get("device_id")
    resolved_cert = ca_cert_path or config.get("ca_cert_path") or SERVER_CERT_PATH
    resolved_config_path = config_path or config.get("_resolved_config_path")

    if not resolved_server:
        print("[Uninstall] Lỗi: Không tìm thấy URL máy chủ. Hãy truyền --server https://<ip>:8443")
        return 1

    print("======================================================================")
    print("  OpenGuard Kids — Gỡ cài đặt hợp pháp (Yêu cầu mật khẩu Phụ huynh)  ")
    print("======================================================================")
    print(f"  Máy chủ xác thực : {resolved_server}")
    print(
        f"  Device ID        : {resolved_device_id if resolved_device_id is not None else '(chưa rõ)'}"
    )

    parent_user = (username or "").strip()
    if not parent_user:
        parent_user = input("Nhập tên đăng nhập Phụ huynh: ").strip()

    parent_pass = password if password is not None else getpass.getpass("Nhập mật khẩu Phụ huynh: ")
    if not parent_user or not parent_pass:
        print("[Uninstall] Hủy bỏ: Tên đăng nhập và mật khẩu không được để trống.")
        return 1

    authorized, message, _ = verify_parent_uninstall(
        server_url=resolved_server,
        username=parent_user,
        password=parent_pass,
        device_id=resolved_device_id,
        ca_cert_path=resolved_cert,
        reason=reason,
    )
    if not authorized:
        print(f"[Uninstall] XÁC THỰC THẤT BẠI: {message}")
        print("[Uninstall] Dịch vụ OGKAgentService KHÔNG bị thay đổi.")
        return 2

    print(f"[Uninstall] {message}")
    stop_and_remove_service(service_name=service_name, dry_run=dry_run)
    uninstall_data_dir = (
        os.path.dirname(os.path.abspath(resolved_config_path)) if resolved_config_path else None
    )
    restore_system_dns_on_uninstall(data_dir=uninstall_data_dir, dry_run=dry_run)
    cleanup_local_files(
        config_path=resolved_config_path,
        purge_data=purge_data,
        dry_run=dry_run,
    )
    print("[Uninstall] Hoàn tất quy trình gỡ cài đặt hợp pháp OpenGuard Kids Agent.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Gỡ cài đặt hợp pháp OGK-Agent Service (yêu cầu mật khẩu phụ huynh & ghi Audit Log)."
    )
    parser.add_argument(
        "--server", default=None, help="URL OGK-Server (VD: https://192.168.1.10:8443)"
    )
    parser.add_argument("--device-id", type=int, default=None, help="ID thiết bị cần gỡ cài đặt")
    parser.add_argument("--cert", default=None, help="Đường dẫn chứng chỉ TLS của OGK-Server")
    parser.add_argument("--config", default=None, help="Đường dẫn tệp agent_config.json")
    parser.add_argument(
        "--username", default=None, help="Tên đăng nhập phụ huynh (bỏ trống để nhập tay)"
    )
    parser.add_argument(
        "--reason",
        default="Phụ huynh chủ động gỡ cài đặt OGK-Agent",
        help="Lý do gỡ cài đặt sẽ ghi vào Audit Log",
    )
    parser.add_argument(
        "--purge-data",
        action="store_true",
        help="Xóa luôn cơ sở dữ liệu cục bộ agent_cache.db sau khi gỡ Service",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Chỉ xác thực với Server và mô phỏng lệnh dừng/gỡ Service (phục vụ kiểm thử)",
    )
    args = parser.parse_args()

    exit_code = run_uninstall(
        server_url=args.server,
        device_id=args.device_id,
        ca_cert_path=args.cert,
        config_path=args.config,
        username=args.username,
        reason=args.reason,
        purge_data=args.purge_data,
        dry_run=args.dry_run,
    )
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
