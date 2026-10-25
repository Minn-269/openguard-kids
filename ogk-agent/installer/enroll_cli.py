"""
FILE: ogk-agent/installer/enroll_cli.py
PHỤ TRÁCH: Sinh viên 2 & Sinh viên 3 - Tuần 1
MỤC TIÊU: Công cụ dòng lệnh chạy 1 lần lúc cài đặt để ghép nối máy của trẻ với OGK-Server.
"""
import argparse
import socket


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
    print(f"[Enroll] Đang ghép nối thiết bị '{hostname}' với máy chủ {server_url}...")
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Ghép nối OGK-Agent với OGK-Server")
    parser.add_argument("--server", required=True, help="URL máy chủ HTTPS, ví dụ: https://192.168.1.10:8443")
    parser.add_argument("--code", required=True, help="Mã ghép nối 6 ký tự từ Dashboard phụ huynh")
    parser.add_argument("--cert", default="../certs/server.crt", help="Đường dẫn chứng chỉ TLS của Server")
    args = parser.parse_args()
    enroll_device(args.server, args.code, args.cert)
