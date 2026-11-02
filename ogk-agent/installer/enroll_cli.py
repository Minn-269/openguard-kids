"""
FILE: ogk-agent/installer/enroll_cli.py
PHỤ TRÁCH: Sinh viên 2 & Sinh viên 3 - Tuần 1
MỤC TIÊU: Công cụ dòng lệnh chạy 1 lần lúc cài đặt để ghép nối máy của trẻ với OGK-Server.
"""
import argparse
import socket
import argparse
import json
import os
import socket
import sys
import httpx

from service.config import AGENT_CONFIG_FILE

def enroll_device(server_url: str, enrollment_code: str, ca_cert_path: str):
    """
    TODO [SV2 - Tuần 1]: Gửi yêu cầu HTTPS POST tới `/enroll/verify` để lấy `agent_token`.
    Các bước thực hiện:
      1. Lấy tên máy tính hiện tại bằng `socket.gethostname()`.
      2. Sử dụng `httpx.Client(verify=ca_cert_path)` gửi POST tới `{server_url}/enroll/verify`
         với JSON `{"enrollment_code": enrollment_code, "device_hostname": hostname}`.
      3. Nhận về `device_id` và `agent_token` từ Server.
      4. Lưu cấu hình (`server_url`, `device_id`, `agent_token`) vào file cấu hình bảo mật
         của Agent (hoặc vào bảng config trong `local_cache.py`).
    """
    hostname = socket.gethostname()
    clean_url = server_url.rstrip("/")
    print(f"[Enroll] Đang ghép nối thiết bị '{hostname}' với máy chủ {clean_url}...")

    verify_ssl = ca_cert_path if os.path.exists(ca_cert_path) else False

    try:
        with httpx.Client(verify=verify_ssl, timeout=10.0) as client:
            resp = client.post(
                f"{clean_url}/enroll/verify",
                json={
                    "enrollment_code": enrollment_code.strip().upper(),
                    "device_hostname": hostname,
                },
            )
    except httpx.RequestError as exc:
        print(f"[Enroll] Lỗi kết nối tới máy chủ: {exc}")
        sys.exit(1)

    if resp.status_code != 200:
        print(f"[Enroll] Ghép nối thất bại (HTTP {resp.status_code}): {resp.text}")
        sys.exit(1)

    data = resp.json()
    os.makedirs(os.path.dirname(os.path.abspath(AGENT_CONFIG_FILE)), exist_ok=True)

    config_data = {
        "server_url": clean_url,
        "device_id": data["device_id"],
        "agent_token": data["agent_token"],
        "ca_cert_path": os.path.abspath(ca_cert_path),
    }

    with open(AGENT_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(config_data, f, indent=2, ensure_ascii=False)

    print(f"[Enroll] Ghép nối thành công! Device ID = {data['device_id']} (Trẻ: {data.get('child_name', '')})")
    print(f"[Enroll] Đã lưu cấu hình bảo mật tại: {AGENT_CONFIG_FILE}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Ghép nối OGK-Agent với OGK-Server")
    parser.add_argument("--server", required=True, help="URL máy chủ HTTPS, ví dụ: https://192.168.1.10:8443")
    parser.add_argument("--code", required=True, help="Mã ghép nối 6 ký tự từ Dashboard phụ huynh")
    parser.add_argument("--cert", default="../certs/server.crt", help="Đường dẫn chứng chỉ TLS của Server")
    args = parser.parse_args()
    enroll_device(args.server, args.code, args.cert)
