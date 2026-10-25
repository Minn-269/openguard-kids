#!/usr/bin/env bash
# ==============================================================================
# FILE: certs/generate_certs.sh
# PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 1
# MỤC TIÊU: Sinh cặp khóa (Private Key) và Chứng chỉ số tự ký (Self-Signed Certificate)
#           hỗ trợ TLS 1.2+ kèm Subject Alternative Name (SAN) cho IP LAN và localhost.
# ==============================================================================

set -e

echo "[OGK-Certs] Bắt đầu khởi tạo chứng chỉ TLS cho OGK-Server..."

# TODO [SV2 - Tuần 1]: Sử dụng công cụ `openssl` để sinh `server.key` và `server.crt`
# Yêu cầu cần làm:
#   1. Tạo khóa RSA 2048-bit hoặc 4096-bit không đặt mật khẩu (để Uvicorn tự khởi động).
#   2. Tạo chứng chỉ X.509 có thời hạn 365 ngày (-days 365).
#   3. QUAN TRỌNG (Kiến thức mạng): Trình duyệt và thư viện `httpx`/`websockets` đời mới
#      bắt buộc kiểm tra trường Subject Alternative Name (SAN). Hãy thêm cờ:
#      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:<IP_LAN_MAY_CHU>"
#
# Các bước thực hiện:
#   Bước 1: Xác định địa chỉ IP LAN của máy chạy OGK-Server (hoặc cho phép truyền qua biến $1).
#   Bước 2: Gọi lệnh `openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt ...`
#   Bước 3: Kiểm tra lại thông tin chứng chỉ bằng lệnh `openssl x509 -in server.crt -text -noout`.

# --- VIẾT CODE CỦA BẠN Ở ĐÂY ---


echo "[OGK-Certs] Hoàn tất! Hãy copy file server.crt sang máy Agent để xác thực HTTPS."
