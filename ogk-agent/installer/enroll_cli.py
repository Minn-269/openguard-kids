"""
FILE: ogk-agent/installer/enroll_cli.py
PHỤ TRÁCH: Minh Nhật - Giai đoạn 1 & Giai đoạn 5
MỤC TIÊU:
  - Công cụ dòng lệnh ghép đôi máy tính của trẻ với OGK-Server qua mã 8 ký tự (hạn 10 phút).
  - Gửi kèm `device_fingerprint` định danh thiết bị (Mục 4.3 PDF).
  - Nhận cặp Access Token (15 phút) + Refresh Token dài hạn và mã hóa trên đĩa bằng
    AES-256-GCM (khóa bảo vệ bởi Windows DPAPI / biến môi trường — F5 Trang 9 PDF).
"""

import argparse
import json
import os
import shutil
import socket
import sys

_INSTALLER_DIR = os.path.dirname(os.path.abspath(__file__))
_AGENT_DIR = os.path.dirname(_INSTALLER_DIR)
_ROOT_DIR = os.path.dirname(_AGENT_DIR)
for _path in (_AGENT_DIR, _ROOT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import httpx
from service.config import AGENT_CONFIG_FILE, SERVER_CERT_PATH
from service.sync_client import (
    compute_device_fingerprint,
    encrypt_sensitive_value,
    is_public_https_url,
    should_trust_env_proxy,
)


def _resolve_enroll_cert_path(ca_cert_path: str | None) -> str | None:
    """Tìm đường dẫn chứng chỉ TLS hợp lệ (hỗ trợ cả chạy từ thư mục gốc lẫn `ogk-agent/`)."""
    candidates: list[str] = []
    if ca_cert_path:
        candidates.append(ca_cert_path)
        candidates.append(os.path.join(_AGENT_DIR, ca_cert_path))
        candidates.append(os.path.join(_INSTALLER_DIR, ca_cert_path))
    candidates.append(os.path.join(_ROOT_DIR, "certs", "server.crt"))
    if SERVER_CERT_PATH:
        candidates.append(SERVER_CERT_PATH)

    for path in candidates:
        if path and os.path.exists(path):
            return os.path.abspath(path)
    return None


def enroll_device(
    server_url: str,
    enrollment_code: str,
    ca_cert_path: str,
    config_file_path: str | None = None,
):
    """
    Gửi yêu cầu HTTPS POST tới `/enroll/verify` kèm `device_fingerprint`,
    nhận cặp Access/Refresh Token và lưu ở dạng mã hóa AES-256-GCM vào `agent_config.json`.
    """
    hostname = socket.gethostname()
    fingerprint = compute_device_fingerprint()
    clean_url = server_url.rstrip("/")
    target_config_file = config_file_path or AGENT_CONFIG_FILE

    print(f"[Enroll] Đang ghép đôi thiết bị '{hostname}' với máy chủ {clean_url}...")

    raw_cert_arg = (ca_cert_path or "").strip()
    use_system_ca = raw_cert_arg.lower() == "system" or (
        is_public_https_url(clean_url) and raw_cert_arg in ("", "../certs/server.crt")
    )

    resolved_cert = None if use_system_ca else _resolve_enroll_cert_path(raw_cert_arg)
    strict_tls = os.getenv("OGK_REQUIRE_TLS_VERIFY", "").strip().lower() in (
        "1",
        "true",
        "yes",
    ) or os.getenv("OGK_ENV", "").strip().lower() == "production"

    if use_system_ca:
        verify_ssl: str | bool = True
        print("[Enroll] Đang xác thực HTTPS công khai bằng kho chứng chỉ CA hệ thống (xuyên mạng Internet).")
    else:
        verify_ssl = resolved_cert if resolved_cert else (True if strict_tls else False)
        if verify_ssl is False and clean_url.startswith("https://"):
            print(
                f"[Enroll] Cảnh báo: Không tìm thấy file chứng chỉ '{ca_cert_path}', "
                "tạm tắt kiểm tra SSL trong chế độ phát triển."
            )

    try:
        with httpx.Client(
            verify=verify_ssl,
            timeout=10.0,
            trust_env=should_trust_env_proxy(clean_url),
        ) as client:
            resp = client.post(
                f"{clean_url}/enroll/verify",
                json={
                    "enrollment_code": enrollment_code.strip().upper(),
                    "device_hostname": hostname,
                    "device_fingerprint": fingerprint,
                },
            )
    except httpx.RequestError as exc:
        print(f"[Enroll] Lỗi kết nối tới máy chủ: {exc}")
        sys.exit(1)

    if resp.status_code != 200:
        print(f"[Enroll] Ghép đôi thất bại (HTTP {resp.status_code}): {resp.text}")
        sys.exit(1)

    data = resp.json()
    key_dir = os.path.dirname(os.path.abspath(target_config_file))
    os.makedirs(key_dir, exist_ok=True)

    raw_access = str(data.get("access_token") or data["agent_token"])
    raw_refresh = str(data.get("refresh_token") or "")
    raw_hmac = str(data.get("policy_hmac_secret") or "")

    encrypted_access = encrypt_sensitive_value(raw_access, key_dir=key_dir)
    encrypted_refresh = (
        encrypt_sensitive_value(raw_refresh, key_dir=key_dir) if raw_refresh else None
    )
    encrypted_hmac = (
        encrypt_sensitive_value(raw_hmac, key_dir=key_dir) if raw_hmac else None
    )

    # Sao chép chứng chỉ ghim cho mạng LAN; riêng tên miền HTTPS công khai lưu `"system"` để dùng CA hệ thống.
    if use_system_ca:
        persisted_cert_path = "system"
    else:
        persisted_cert_path = resolved_cert or (os.path.abspath(ca_cert_path) if ca_cert_path else "")
        if resolved_cert:
            local_cert_copy = os.path.join(key_dir, "server.crt")
            try:
                if os.path.normcase(os.path.abspath(resolved_cert)) != os.path.normcase(
                    os.path.abspath(local_cert_copy)
                ):
                    shutil.copy2(resolved_cert, local_cert_copy)
                persisted_cert_path = os.path.abspath(local_cert_copy)
            except OSError:
                persisted_cert_path = os.path.abspath(resolved_cert)

    config_data = {
        "server_url": clean_url,
        "device_id": data["device_id"],
        "child_id": data.get("child_id"),
        "device_fingerprint": fingerprint,
        "agent_token": encrypted_access,
        "refresh_token": encrypted_refresh,
        "policy_hmac_secret": encrypted_hmac,
        "access_token_expires_at": data.get("access_token_expires_at"),
        "encryption": "AES-256-GCM+DPAPI" if os.name == "nt" else "AES-256-GCM",
        "ca_cert_path": persisted_cert_path,
    }

    with open(target_config_file, "w", encoding="utf-8") as f:
        json.dump(config_data, f, indent=2, ensure_ascii=False)

    print(
        f"[Enroll] Ghép đôi thành công! Device ID = {data['device_id']} "
        f"(Trẻ: {data.get('child_name', '')}, child_id={data.get('child_id')})"
    )
    print(f"[Enroll] Đã mã hóa AES-256-GCM và lưu cấu hình tại: {target_config_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Ghép đôi OGK-Agent với OGK-Server")
    parser.add_argument(
        "--server", required=True, help="URL máy chủ HTTPS, ví dụ: https://192.168.1.10:8443"
    )
    parser.add_argument(
        "--code", required=True, help="Mã ghép đôi 8 ký tự (hạn 10 phút) từ Dashboard phụ huynh"
    )
    parser.add_argument(
        "--cert", default="../certs/server.crt", help="Đường dẫn chứng chỉ TLS của Server"
    )
    args = parser.parse_args()
    enroll_device(args.server, args.code, args.cert)
